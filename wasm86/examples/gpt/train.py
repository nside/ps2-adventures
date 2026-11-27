#!/usr/bin/env python3
"""Train a tiny Llama/GPT model (RMSNorm, split-half RoPE, Causal MHA, SwiGLU,
tied embeddings) and export it to a compact row-split Q8_0 or Q4_0 `.gpt8`
binary (v1 raw-byte or v2 with BPE-256 and/or Q4_0) for wasm86's 8086 GPT.COM.

Usage:
    uv run --with torch python3 train.py --data tinyshakespeare.txt \\
        --bpe 256 --quant q4 --layers 2 --dim 32 --heads 4 --hidden 32 \\
        --seq 128 --steps 3500 --out shakespeare.gpt8
"""

import argparse
import math
import os
import struct
import time

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

MAGIC = b"GPT8"
VERSION_V1 = 1
VERSION_V2 = 2
FLAG_TIED_EMB = 1
FLAG_Q4 = 1
FLAG_BPE = 2
HEADER_SIZE = 64
BLOCK_SIZE = 32
MAX_TOK_LEN = 16
MAX_TOK_BUF = 1024


def fake_quant_q4_ste(w: torch.Tensor) -> torch.Tensor:
    """Straight-through estimator for row-split Q4_0 (block size 32, Q0.16 scale)."""
    m, k = w.shape
    nb = k // BLOCK_SIZE
    blocks = w.view(m, nb, BLOCK_SIZE)
    amax = blocks.abs().amax(dim=2, keepdim=True)
    sw = torch.clamp(torch.round((amax / 7.0) * 65536.0), 0.0, 65535.0)
    scale = sw / 65536.0
    inv = torch.where(scale > 0.0, 1.0 / scale, torch.zeros_like(scale))
    q = torch.clamp(torch.round(blocks * inv), -7.0, 7.0)
    wq = (q * scale).view(m, k)
    return w + (wq - w).detach()


class RMSNorm(nn.Module):
    def __init__(self, dim: int, eps: float = 1e-5):
        super().__init__()
        self.eps = eps
        self.weight = nn.Parameter(torch.ones(dim))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        norm = torch.rsqrt(x.pow(2).mean(dim=-1, keepdim=True) + self.eps)
        return x * norm * self.weight


def precompute_rope(head_dim: int, max_seq: int, theta: float = 10000.0):
    half = head_dim // 2
    inv_freq = 1.0 / (theta ** (torch.arange(0, half, dtype=torch.float64) * 2.0 / head_dim))
    pos = torch.arange(max_seq, dtype=torch.float64)
    angles = torch.outer(pos, inv_freq)
    return torch.cos(angles).float(), torch.sin(angles).float()


def apply_rope(x: torch.Tensor, cos: torch.Tensor, sin: torch.Tensor) -> torch.Tensor:
    # x: [B, H, T, hd]; split-half NeoX/Qwen3/llm.asm style
    half = x.shape[-1] // 2
    x1 = x[..., :half]
    x2 = x[..., half:]
    c = cos[: x.shape[2]].unsqueeze(0).unsqueeze(0)
    s = sin[: x.shape[2]].unsqueeze(0).unsqueeze(0)
    return torch.cat([x1 * c - x2 * s, x2 * c + x1 * s], dim=-1)


class QLinear(nn.Linear):
    """Linear layer with optional Q4_0 STE fake quantization during QAT."""

    def __init__(self, in_features: int, out_features: int):
        super().__init__(in_features, out_features, bias=False)

    def forward(self, x: torch.Tensor, qat_q4: bool = False) -> torch.Tensor:
        w = fake_quant_q4_ste(self.weight) if qat_q4 else self.weight
        return F.linear(x, w)


class Block(nn.Module):
    def __init__(self, dim: int, n_heads: int, hidden_dim: int):
        super().__init__()
        self.n_heads = n_heads
        self.head_dim = dim // n_heads
        self.ln1 = RMSNorm(dim)
        self.wq = QLinear(dim, dim)
        self.wk = QLinear(dim, dim)
        self.wv = QLinear(dim, dim)
        self.wo = QLinear(dim, dim)
        self.ln2 = RMSNorm(dim)
        self.wgate = QLinear(dim, hidden_dim)
        self.wup = QLinear(dim, hidden_dim)
        self.wdown = QLinear(hidden_dim, dim)

    def forward(
        self,
        x: torch.Tensor,
        cos: torch.Tensor,
        sin: torch.Tensor,
        mask: torch.Tensor,
        qat_q4: bool = False,
    ) -> torch.Tensor:
        b, t, d = x.shape
        h = self.ln1(x)
        q = self.wq(h, qat_q4).view(b, t, self.n_heads, self.head_dim).transpose(1, 2)
        k = self.wk(h, qat_q4).view(b, t, self.n_heads, self.head_dim).transpose(1, 2)
        v = self.wv(h, qat_q4).view(b, t, self.n_heads, self.head_dim).transpose(1, 2)
        q = apply_rope(q, cos, sin)
        k = apply_rope(k, cos, sin)
        att = (q @ k.transpose(-2, -1)) * (1.0 / math.sqrt(self.head_dim))
        att = att.masked_fill(mask[:t, :t] == 0, float("-inf"))
        att = F.softmax(att, dim=-1)
        out = (att @ v).transpose(1, 2).contiguous().view(b, t, d)
        x = x + self.wo(out, qat_q4)
        h2 = self.ln2(x)
        x = x + self.wdown(F.silu(self.wgate(h2, qat_q4)) * self.wup(h2, qat_q4), qat_q4)
        return x


class MiniGPT(nn.Module):
    def __init__(self, vocab: int, dim: int, n_layers: int, n_heads: int, hidden_dim: int, max_seq: int):
        super().__init__()
        self.vocab = vocab
        self.dim = dim
        self.n_layers = n_layers
        self.n_heads = n_heads
        self.head_dim = dim // n_heads
        self.hidden_dim = hidden_dim
        self.max_seq = max_seq

        self.tok_emb = nn.Embedding(vocab, dim)
        self.blocks = nn.ModuleList([Block(dim, n_heads, hidden_dim) for _ in range(n_layers)])
        self.final_ln = RMSNorm(dim)

        cos, sin = precompute_rope(self.head_dim, max_seq)
        self.register_buffer("rope_cos", cos)
        self.register_buffer("rope_sin", sin)
        self.register_buffer("causal_mask", torch.tril(torch.ones(max_seq, max_seq)))

        self._init_weights()

    def _init_weights(self):
        nn.init.normal_(self.tok_emb.weight, mean=0.0, std=0.02)
        resid_std = 0.02 / math.sqrt(2.0 * self.n_layers)
        for blk in self.blocks:
            for m in (blk.wq, blk.wk, blk.wv, blk.wgate, blk.wup):
                nn.init.normal_(m.weight, mean=0.0, std=0.02)
            for m in (blk.wo, blk.wdown):
                nn.init.normal_(m.weight, mean=0.0, std=resid_std)

    def forward(self, idx: torch.Tensor, qat_q4: bool = False) -> torch.Tensor:
        emb_w = fake_quant_q4_ste(self.tok_emb.weight) if qat_q4 else self.tok_emb.weight
        x = F.embedding(idx, emb_w)
        for blk in self.blocks:
            x = blk(x, self.rope_cos, self.rope_sin, self.causal_mask, qat_q4=qat_q4)
        x = self.final_ln(x)
        # Tied embeddings: logits = x @ tok_emb.weight.T
        return F.linear(x, emb_w)


def train_bpe(raw: bytes, target_vocab: int) -> tuple[list[bytes], np.ndarray]:
    """Fast byte-level BPE trainer.

    Always retains every unique single byte present in `raw` first, then
    iteratively merges the most frequent adjacent pair until `target_vocab`
    tokens (capping each token at `MAX_TOK_LEN` bytes and total table at
    `MAX_TOK_BUF` bytes).
    """
    uniq = sorted(set(raw))
    assert target_vocab <= 256, "target_vocab must be <= 256"
    assert len(uniq) <= target_vocab, f"corpus has {len(uniq)} unique bytes > target_vocab {target_vocab}"

    vocab_tokens = [bytes([b]) for b in uniq]
    byte_to_id = {b: i for i, b in enumerate(uniq)}
    ids = np.fromiter((byte_to_id[b] for b in raw), dtype=np.int32, count=len(raw))
    total_tok_bytes = len(vocab_tokens)

    t0 = time.time()
    while len(vocab_tokens) < target_vocab:
        v = len(vocab_tokens)
        keys = ids[:-1].astype(np.int64) * v + ids[1:]
        counts = np.bincount(keys, minlength=v * v)

        # Pick the highest-frequency valid pair (len <= MAX_TOK_LEN, table <= MAX_TOK_BUF).
        best_pair = None
        best_cnt = 0
        # Sort only the top candidates to avoid scanning all v*v pairs in Python.
        top_k = min(64, len(counts))
        top_idx = np.argpartition(counts, -top_k)[-top_k:]
        top_idx = top_idx[np.argsort(counts[top_idx])[::-1]]
        for key in top_idx.tolist():
            cnt = int(counts[key])
            if cnt < 2:
                break
            a, b = divmod(key, v)
            new_len = len(vocab_tokens[a]) + len(vocab_tokens[b])
            if new_len <= MAX_TOK_LEN and total_tok_bytes + new_len <= MAX_TOK_BUF:
                best_pair = (a, b)
                best_cnt = cnt
                break
        if best_pair is None or best_cnt < 2:
            break

        a, b = best_pair
        new_id = len(vocab_tokens)
        new_tok = vocab_tokens[a] + vocab_tokens[b]
        vocab_tokens.append(new_tok)
        total_tok_bytes += len(new_tok)

        matches = np.flatnonzero((ids[:-1] == a) & (ids[1:] == b))
        if a == b and len(matches) > 1:
            keep = []
            last = -2
            for idx in matches.tolist():
                if idx >= last + 2:
                    keep.append(idx)
                    last = idx
            matches = np.array(keep, dtype=np.int64)
        ids[matches] = new_id
        mask = np.ones(len(ids), dtype=bool)
        mask[matches + 1] = False
        ids = ids[mask]

    ratio = len(raw) / max(1, len(ids))
    print(
        f"BPE-{len(vocab_tokens)}: {len(raw):,} bytes -> {len(ids):,} tokens "
        f"({ratio:.2f} ch/tok, vocab table {total_tok_bytes} B, {time.time() - t0:.2f}s)"
    )
    return vocab_tokens, ids.astype(np.int64)


def encode_greedy(vocab_tokens: list[bytes], text: bytes) -> list[int]:
    """Greedy longest-match encoder matching GPT.COM's `State::encode_prompt`."""
    out = []
    i = 0
    n = len(text)
    while i < n:
        best_id = -1
        best_len = 0
        for tid, tok in enumerate(vocab_tokens):
            tl = len(tok)
            if tl > best_len and i + tl <= n and text[i : i + tl] == tok:
                best_len = tl
                best_id = tid
        if best_len > 0:
            out.append(best_id)
            i += best_len
        else:
            i += 1
    return out


def decode_tokens(vocab_tokens: list[bytes], ids: list[int]) -> str:
    return b"".join(vocab_tokens[i] for i in ids).decode("latin-1")


def quantize_q8_0_row_split(w: np.ndarray) -> bytes:
    """Row-split Q8_0 (block size 32): each row is [K i8 in -127..127][K/32 u16 scales].
    Each scale encodes round((amax / 127.0) * 2^20), covering amax up to 7.937.
    """
    assert w.ndim == 2
    m, k = w.shape
    assert k % BLOCK_SIZE == 0, f"K={k} must be a multiple of {BLOCK_SIZE}"
    nb = k // BLOCK_SIZE
    blocks = w.reshape(m, nb, BLOCK_SIZE).astype(np.float32, copy=False)
    amax = np.max(np.abs(blocks), axis=2)
    assert float(amax.max()) < 7.93, f"weight block amax {amax.max():.3f} exceeds Q8_0 scale range (7.93)"
    sw_u16 = np.clip(np.rint((amax / 127.0) * float(1 << 20)), 0, 65535).astype(np.uint16)
    scale_eff = sw_u16.astype(np.float32) / float(1 << 20)
    inv_scale = np.where(scale_eff > 0.0, 1.0 / scale_eff, 0.0).astype(np.float32)
    q = np.clip(np.rint(blocks * inv_scale[:, :, None]), -127, 127).astype(np.int8)
    q_flat = q.reshape(m, k).view(np.uint8)
    s_bytes = sw_u16.astype("<u2").view(np.uint8).reshape(m, nb * 2)
    packed = np.concatenate([q_flat, s_bytes], axis=1)
    assert packed.shape == (m, k + nb * 2)
    return packed.tobytes()


def quantize_q4_0_row_split(w: np.ndarray) -> bytes:
    """Row-split Q4_0 (block size 32): each row is [K/2 nibble bytes][K/32 u16 Q0.16 scales].
    Nibbles pack pair (2i, 2i+1) as lo = w0 + 8, hi = w1 + 8 with w in [-7, +7].
    Each scale encodes round((amax / 7.0) * 2^16), covering amax up to 6.999.
    """
    assert w.ndim == 2
    m, k = w.shape
    assert k % BLOCK_SIZE == 0, f"K={k} must be a multiple of {BLOCK_SIZE}"
    nb = k // BLOCK_SIZE
    blocks = w.reshape(m, nb, BLOCK_SIZE).astype(np.float32, copy=False)
    amax = np.max(np.abs(blocks), axis=2)
    assert float(amax.max()) < 6.99, f"weight block amax {amax.max():.3f} exceeds Q4_0 scale range (6.99)"
    sw_u16 = np.clip(np.rint((amax / 7.0) * 65536.0), 0, 65535).astype(np.uint16)
    scale_eff = sw_u16.astype(np.float32) / 65536.0
    inv_scale = np.where(scale_eff > 0.0, 1.0 / scale_eff, 0.0).astype(np.float32)
    q = np.clip(np.rint(blocks * inv_scale[:, :, None]), -7, 7).astype(np.int16)
    nib = (q + 8).astype(np.uint8).reshape(m, k // 2, 2)
    packed_w = nib[:, :, 0] | (nib[:, :, 1] << 4)
    s_bytes = sw_u16.astype("<u2").view(np.uint8).reshape(m, nb * 2)
    packed = np.concatenate([packed_w, s_bytes], axis=1)
    assert packed.shape == (m, k // 2 + nb * 2)
    return packed.tobytes()


def quantize_norm_q4_12(w: np.ndarray) -> bytes:
    """1D RMSNorm weights stored as signed i16 in Q4.12 (range [-8.0, +7.9997])."""
    assert w.ndim == 1
    assert float(np.max(np.abs(w))) < 7.99, f"norm weight {np.max(np.abs(w)):.3f} exceeds Q4.12"
    q = np.clip(np.rint(w.astype(np.float32) * 4096.0), -32768, 32767).astype("<i2")
    return q.tobytes()


def export_gpt8(
    model: MiniGPT,
    vocab_tokens: list[bytes],
    out_path: str,
    quant: str = "q8",
    is_bpe: bool = False,
    theta: float = 10000.0,
) -> bytes:
    state = {k: v.detach().cpu().numpy() for k, v in model.state_dict().items()}
    vocab = model.vocab
    dim = model.dim
    hidden_dim = model.hidden_dim
    n_layers = model.n_layers
    n_heads = model.n_heads
    head_dim = model.head_dim
    max_seq = model.max_seq
    half_dim = head_dim // 2

    is_q4 = quant == "q4"
    q_fn = quantize_q4_0_row_split if is_q4 else quantize_q8_0_row_split
    if is_q4 or is_bpe:
        version = VERSION_V2
        flags = (FLAG_Q4 if is_q4 else 0) | (FLAG_BPE if is_bpe else 0)
    else:
        version = VERSION_V1
        flags = FLAG_TIED_EMB

    buf = bytearray(HEADER_SIZE)
    if is_bpe:
        total_tok_bytes = sum(len(t) for t in vocab_tokens)
        assert total_tok_bytes <= MAX_TOK_BUF, f"BPE vocab {total_tok_bytes} B > {MAX_TOK_BUF}"
        for tok in vocab_tokens:
            assert 1 <= len(tok) <= MAX_TOK_LEN
            buf.append(len(tok))
            buf.extend(tok)
    else:
        for tok in vocab_tokens:
            assert len(tok) == 1
            buf.extend(tok)

    def pad16():
        rem = len(buf) & 15
        if rem:
            buf.extend(b"\x00" * (16 - rem))

    pad16()
    off_rope_freq = len(buf)
    # RoPE frequencies in Q8.24 turns: angle_u16 = ((pos * freq) >> 8) & 0xFFFF
    for i in range(half_dim):
        inv_f = 1.0 / (theta ** ((2.0 * i) / head_dim))
        freq_q24 = int(round((inv_f / (2.0 * math.pi)) * float(1 << 24)))
        buf.extend(struct.pack("<I", freq_q24))

    pad16()
    off_tok_emb = len(buf)
    buf.extend(q_fn(state["tok_emb.weight"]))

    pad16()
    off_layers = len(buf)
    layer_stride = 0
    for l in range(n_layers):
        l_start = len(buf)
        buf.extend(quantize_norm_q4_12(state[f"blocks.{l}.ln1.weight"]))
        wqkv = np.concatenate(
            [
                state[f"blocks.{l}.wq.weight"],
                state[f"blocks.{l}.wk.weight"],
                state[f"blocks.{l}.wv.weight"],
            ],
            axis=0,
        )
        buf.extend(q_fn(wqkv))
        buf.extend(q_fn(state[f"blocks.{l}.wo.weight"]))
        buf.extend(quantize_norm_q4_12(state[f"blocks.{l}.ln2.weight"]))
        wgu = np.concatenate(
            [
                state[f"blocks.{l}.wgate.weight"],
                state[f"blocks.{l}.wup.weight"],
            ],
            axis=0,
        )
        buf.extend(q_fn(wgu))
        buf.extend(q_fn(state[f"blocks.{l}.wdown.weight"]))
        pad16()
        stride = len(buf) - l_start
        if l == 0:
            layer_stride = stride
        else:
            assert stride == layer_stride

    off_final_ln = len(buf)
    buf.extend(quantize_norm_q4_12(state["final_ln.weight"]))
    pad16()
    total_bytes = len(buf)

    struct.pack_into(
        "<4sHHHHHHHHiIIIIII",
        buf,
        0,
        MAGIC,
        version,
        flags,
        vocab,
        dim,
        hidden_dim,
        n_layers,
        n_heads,
        max_seq,
        1,  # rms_eps_q16 (~1.5e-5)
        off_tok_emb,
        off_layers,
        layer_stride,
        off_final_ln,
        total_bytes,
        off_rope_freq,
    )

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(buf)
    return bytes(buf)


def load_dequant_gpt8(blob: bytes) -> tuple[MiniGPT, list[bytes], bool, bool]:
    """Load and dequantize a `.gpt8` v1 or v2 binary back into a PyTorch MiniGPT."""
    (
        magic,
        ver,
        raw_flags,
        vocab,
        dim,
        hidden_dim,
        n_layers,
        n_heads,
        max_seq,
        _rms_eps_q16,
        off_tok_emb,
        off_layers,
        layer_stride,
        off_final_ln,
        total_bytes,
        _off_rope_freq,
    ) = struct.unpack_from("<4sHHHHHHHHiIIIIII", blob, 0)
    assert magic == MAGIC and ver in (VERSION_V1, VERSION_V2) and total_bytes == len(blob)
    is_q4 = ver == VERSION_V2 and bool(raw_flags & FLAG_Q4)
    is_bpe = ver == VERSION_V2 and bool(raw_flags & FLAG_BPE)

    vocab_tokens: list[bytes] = []
    if is_bpe:
        p = HEADER_SIZE
        for _ in range(vocab):
            tlen = blob[p]
            p += 1
            vocab_tokens.append(blob[p : p + tlen])
            p += tlen
    else:
        for i in range(vocab):
            vocab_tokens.append(blob[HEADER_SIZE + i : HEADER_SIZE + i + 1])

    def row_bytes(k: int) -> int:
        nb = k // BLOCK_SIZE
        return (k // 2 + nb * 2) if is_q4 else (k + nb * 2)

    def read_mat(off: int, m: int, k: int) -> np.ndarray:
        nb = k // BLOCK_SIZE
        rs = row_bytes(k)
        out = np.empty((m, k), dtype=np.float32)
        for r in range(m):
            p = off + r * rs
            if is_q4:
                raw_b = np.frombuffer(blob, dtype=np.uint8, count=k // 2, offset=p)
                q = np.empty(k, dtype=np.float32)
                q[0::2] = (raw_b & 0x0F).astype(np.int16) - 8
                q[1::2] = (raw_b >> 4).astype(np.int16) - 8
                s = np.frombuffer(blob, dtype="<u2", count=nb, offset=p + k // 2).astype(np.float32) / 65536.0
            else:
                q = np.frombuffer(blob, dtype=np.int8, count=k, offset=p).astype(np.float32)
                s = (
                    np.frombuffer(blob, dtype="<u2", count=nb, offset=p + k).astype(np.float32)
                    / float(1 << 20)
                )
            out[r] = (q.reshape(nb, BLOCK_SIZE) * s[:, None]).reshape(k)
        return out

    def read_norm(off: int, d: int) -> np.ndarray:
        return np.frombuffer(blob, dtype="<i2", count=d, offset=off).astype(np.float32) / 4096.0

    q_model = MiniGPT(vocab, dim, n_layers, n_heads, hidden_dim, max_seq)
    d_row = row_bytes(dim)
    with torch.no_grad():
        q_model.tok_emb.weight.copy_(torch.from_numpy(read_mat(off_tok_emb, vocab, dim)))
        for l in range(n_layers):
            p = off_layers + l * layer_stride
            q_model.blocks[l].ln1.weight.copy_(torch.from_numpy(read_norm(p, dim)))
            p += dim * 2
            qkv = read_mat(p, 3 * dim, dim)
            p += 3 * dim * d_row
            q_model.blocks[l].wq.weight.copy_(torch.from_numpy(qkv[0:dim]))
            q_model.blocks[l].wk.weight.copy_(torch.from_numpy(qkv[dim : 2 * dim]))
            q_model.blocks[l].wv.weight.copy_(torch.from_numpy(qkv[2 * dim : 3 * dim]))
            q_model.blocks[l].wo.weight.copy_(torch.from_numpy(read_mat(p, dim, dim)))
            p += dim * d_row
            q_model.blocks[l].ln2.weight.copy_(torch.from_numpy(read_norm(p, dim)))
            p += dim * 2
            gu = read_mat(p, 2 * hidden_dim, dim)
            p += 2 * hidden_dim * d_row
            q_model.blocks[l].wgate.weight.copy_(torch.from_numpy(gu[0:hidden_dim]))
            q_model.blocks[l].wup.weight.copy_(torch.from_numpy(gu[hidden_dim : 2 * hidden_dim]))
            q_model.blocks[l].wdown.weight.copy_(torch.from_numpy(read_mat(p, dim, hidden_dim)))
        q_model.final_ln.weight.copy_(torch.from_numpy(read_norm(off_final_ln, dim)))

    return q_model, vocab_tokens, is_q4, is_bpe


def dequant_gpt8_verify(blob: bytes, model: MiniGPT, prompt_ids: list[int]) -> tuple[float, MiniGPT]:
    """Compare FP32 model logits against quantized `.gpt8` logits on `prompt_ids`."""
    q_model, _, _, _ = load_dequant_gpt8(blob)
    inp = torch.tensor([prompt_ids], dtype=torch.long)
    with torch.no_grad():
        l_fp32 = model(inp)[0, -1]
        l_q = q_model(inp)[0, -1]
        cos = F.cosine_similarity(l_fp32.unsqueeze(0), l_q.unsqueeze(0)).item()
    return cos, q_model


@torch.no_grad()
def sample_model(
    model: MiniGPT,
    vocab_tokens: list[bytes],
    prompt: str,
    n_tokens: int,
    temp: float,
    seed: int = 42,
) -> str:
    g = torch.Generator().manual_seed(seed)
    ids = encode_greedy(vocab_tokens, prompt.encode("latin-1"))
    if not ids:
        ids = [0]
    out = list(ids)
    for _ in range(n_tokens):
        ctx = torch.tensor([out[-model.max_seq :]], dtype=torch.long)
        logits = model(ctx)[0, -1]
        if temp <= 0.0:
            nxt = int(torch.argmax(logits).item())
        else:
            probs = F.softmax(logits / temp, dim=-1)
            # Match GPT.COM's min-p (max_p / 16) cutoff.
            cutoff = probs.max() / 16.0
            probs = torch.where(probs >= cutoff, probs, torch.zeros_like(probs))
            probs = probs / probs.sum()
            nxt = int(torch.multinomial(probs, 1, generator=g).item())
        out.append(nxt)
    return decode_tokens(vocab_tokens, out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="UTF-8/ASCII text corpus")
    ap.add_argument("--bpe", type=int, default=0, help="Target BPE vocab size (e.g. 256); 0 = raw bytes")
    ap.add_argument("--quant", choices=["q8", "q4"], default="q8", help="Weight quantization format")
    ap.add_argument(
        "--qat-start",
        type=float,
        default=None,
        help="Fraction of steps after which Q4_0 STE QAT is enabled (default: 0.3 for q4, 1.0 for q8)",
    )
    ap.add_argument("--layers", type=int, default=2)
    ap.add_argument("--dim", type=int, default=32)
    ap.add_argument("--heads", type=int, default=4)
    ap.add_argument("--hidden", type=int, default=64)
    ap.add_argument("--seq", type=int, default=64)
    ap.add_argument("--batch", type=int, default=64)
    ap.add_argument("--steps", type=int, default=3000)
    ap.add_argument("--lr", type=float, default=6e-3)
    ap.add_argument("--wd", type=float, default=0.05)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", required=True, help="Output .gpt8 file path")
    ap.add_argument("--prompt", default="ROMEO:\\n")
    ap.add_argument("--sample-tokens", type=int, default=100)
    ap.add_argument("--temp", type=float, default=0.7)
    args = ap.parse_args()

    torch.manual_seed(args.seed)
    np.random.seed(args.seed)

    raw = open(args.data, "rb").read()
    is_bpe = args.bpe > 0
    if is_bpe:
        vocab_tokens, encoded = train_bpe(raw, args.bpe)
    else:
        uniq = sorted(set(raw))
        vocab_tokens = [bytes([b]) for b in uniq]
        byte_to_id = {b: i for i, b in enumerate(uniq)}
        encoded = np.fromiter((byte_to_id[b] for b in raw), dtype=np.int64, count=len(raw))

    vocab = len(vocab_tokens)
    split = int(len(encoded) * 0.9)
    train_data = torch.from_numpy(encoded[:split])
    val_data = torch.from_numpy(encoded[split:])

    model = MiniGPT(vocab, args.dim, args.layers, args.heads, args.hidden, args.seq)
    n_params = sum(p.numel() for p in model.parameters())
    qat_start_frac = args.qat_start if args.qat_start is not None else (0.3 if args.quant == "q4" else 1.0)
    qat_step = int(args.steps * qat_start_frac) if args.quant == "q4" else args.steps + 1
    kv_bytes = args.layers * args.seq * args.heads * ((args.dim // args.heads) + 4) * 2
    print(
        f"MiniGPT: L={args.layers} D={args.dim} H={args.heads} FF={args.hidden} "
        f"T={args.seq} V={vocab} quant={args.quant} bpe={is_bpe} "
        f"params={n_params:,} kv={kv_bytes:,} B"
        + (f" qat_step={qat_step}" if args.quant == "q4" else "")
    )

    decay_params = [p for n, p in model.named_parameters() if p.ndim >= 2]
    nodecay_params = [p for n, p in model.named_parameters() if p.ndim < 2]
    opt = torch.optim.AdamW(
        [
            {"params": decay_params, "weight_decay": args.wd},
            {"params": nodecay_params, "weight_decay": 0.0},
        ],
        lr=args.lr,
        betas=(0.9, 0.95),
    )

    warmup = max(50, args.steps // 15)
    t0 = time.time()

    def get_batch(src: torch.Tensor):
        ix = torch.randint(0, len(src) - args.seq - 1, (args.batch,))
        x = torch.stack([src[i : i + args.seq] for i in ix])
        y = torch.stack([src[i + 1 : i + 1 + args.seq] for i in ix])
        return x, y

    @torch.no_grad()
    def eval_loss(src: torch.Tensor, qat_q4: bool, batches: int = 16) -> float:
        model.eval()
        total = 0.0
        for _ in range(batches):
            x, y = get_batch(src)
            logits = model(x, qat_q4=qat_q4)
            total += F.cross_entropy(logits.view(-1, vocab), y.view(-1)).item()
        model.train()
        return total / batches

    model.train()
    for step in range(args.steps):
        if step < warmup:
            lr = args.lr * (step + 1) / warmup
        else:
            prog = (step - warmup) / max(1, args.steps - warmup)
            lr = args.lr * (0.05 + 0.475 * (1.0 + math.cos(math.pi * prog)))
        for pg in opt.param_groups:
            pg["lr"] = lr

        use_qat = step >= qat_step
        x, y = get_batch(train_data)
        logits = model(x, qat_q4=use_qat)
        loss = F.cross_entropy(logits.view(-1, vocab), y.view(-1))
        opt.zero_grad(set_to_none=True)
        loss.backward()
        torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
        opt.step()

        if (step + 1) % max(1, args.steps // 10) == 0 or step == 0:
            vl = eval_loss(val_data, qat_q4=use_qat)
            dt = time.time() - t0
            tag = " [QAT]" if use_qat else ""
            print(
                f"step {step+1:5d}/{args.steps} | train={loss.item():.4f} val={vl:.4f} "
                f"lr={lr:.5f} ({dt:.1f}s){tag}"
            )

    blob = export_gpt8(model, vocab_tokens, args.out, quant=args.quant, is_bpe=is_bpe)
    prompt_str = args.prompt.replace("\\n", "\n")
    prompt_ids = encode_greedy(vocab_tokens, prompt_str.encode("latin-1"))
    cos, q_model = dequant_gpt8_verify(blob, model, prompt_ids)
    # Also evaluate validation loss of the actual exported quantized model!
    q_model.eval()
    with torch.no_grad():
        q_vl = 0.0
        for _ in range(16):
            x, y = get_batch(val_data)
            q_vl += F.cross_entropy(q_model(x).view(-1, vocab), y.view(-1)).item()
        q_vl /= 16.0

    print(
        f"Exported {args.out}: {len(blob):,} bytes (model+KV={(len(blob)+kv_bytes)/1024:.1f} KB) | "
        f"{args.quant.upper()} vs FP32 logit cos={cos:.6f} | quant val={q_vl:.4f}"
    )
    print(f"Prompt tokens ({len(prompt_ids)}): {[vocab_tokens[i].decode('latin-1') for i in prompt_ids]}")
    print("--- Sample (Quantized, temp=%.2f) ---" % args.temp)
    print(sample_model(q_model, vocab_tokens, prompt_str, args.sample_tokens, args.temp))
    print("--- Sample (Quantized, greedy) ---")
    print(sample_model(q_model, vocab_tokens, prompt_str, args.sample_tokens, 0.0))


if __name__ == "__main__":
    main()
