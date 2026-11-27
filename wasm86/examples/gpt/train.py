#!/usr/bin/env python3
"""Train a tiny character-level Llama/GPT model (same architecture as llm.asm's
03-minigpt-train: RMSNorm, split-half RoPE, Causal MHA, SwiGLU, tied embeddings)
and export it to a compact row-split Q8_0 .gpt8 binary for wasm86's 8086 GPT.COM.

Usage:
    uv run --with torch python3 train.py --data tinyshakespeare.txt \\
        --layers 2 --dim 32 --heads 4 --hidden 64 --seq 64 \\
        --steps 3000 --out model.gpt8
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
VERSION = 1
FLAG_TIED_EMB = 1
HEADER_SIZE = 64
BLOCK_SIZE = 32


def align16(n: int) -> int:
    return (n + 15) & ~15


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


class Block(nn.Module):
    def __init__(self, dim: int, n_heads: int, hidden_dim: int):
        super().__init__()
        self.n_heads = n_heads
        self.head_dim = dim // n_heads
        self.ln1 = RMSNorm(dim)
        self.wq = nn.Linear(dim, dim, bias=False)
        self.wk = nn.Linear(dim, dim, bias=False)
        self.wv = nn.Linear(dim, dim, bias=False)
        self.wo = nn.Linear(dim, dim, bias=False)
        self.ln2 = RMSNorm(dim)
        self.wgate = nn.Linear(dim, hidden_dim, bias=False)
        self.wup = nn.Linear(dim, hidden_dim, bias=False)
        self.wdown = nn.Linear(hidden_dim, dim, bias=False)

    def forward(self, x: torch.Tensor, cos: torch.Tensor, sin: torch.Tensor, mask: torch.Tensor) -> torch.Tensor:
        b, t, d = x.shape
        h = self.ln1(x)
        q = self.wq(h).view(b, t, self.n_heads, self.head_dim).transpose(1, 2)
        k = self.wk(h).view(b, t, self.n_heads, self.head_dim).transpose(1, 2)
        v = self.wv(h).view(b, t, self.n_heads, self.head_dim).transpose(1, 2)
        q = apply_rope(q, cos, sin)
        k = apply_rope(k, cos, sin)
        att = (q @ k.transpose(-2, -1)) * (1.0 / math.sqrt(self.head_dim))
        att = att.masked_fill(mask[:t, :t] == 0, float("-inf"))
        att = F.softmax(att, dim=-1)
        out = (att @ v).transpose(1, 2).contiguous().view(b, t, d)
        x = x + self.wo(out)
        h2 = self.ln2(x)
        x = x + self.wdown(F.silu(self.wgate(h2)) * self.wup(h2))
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

    def forward(self, idx: torch.Tensor) -> torch.Tensor:
        x = self.tok_emb(idx)
        for blk in self.blocks:
            x = blk(x, self.rope_cos, self.rope_sin, self.causal_mask)
        x = self.final_ln(x)
        # Tied embeddings: logits = x @ tok_emb.weight.T
        return F.linear(x, self.tok_emb.weight)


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


def quantize_norm_q4_12(w: np.ndarray) -> bytes:
    """1D RMSNorm weights stored as signed i16 in Q4.12 (range [-8.0, +7.9997])."""
    assert w.ndim == 1
    assert float(np.max(np.abs(w))) < 7.99, f"norm weight {np.max(np.abs(w)):.3f} exceeds Q4.12"
    q = np.clip(np.rint(w.astype(np.float32) * 4096.0), -32768, 32767).astype("<i2")
    return q.tobytes()


def export_gpt8(model: MiniGPT, id_to_byte: bytes, out_path: str, theta: float = 10000.0) -> bytes:
    state = {k: v.detach().cpu().numpy() for k, v in model.state_dict().items()}
    vocab = model.vocab
    dim = model.dim
    hidden_dim = model.hidden_dim
    n_layers = model.n_layers
    n_heads = model.n_heads
    head_dim = model.head_dim
    max_seq = model.max_seq
    half_dim = head_dim // 2

    buf = bytearray(HEADER_SIZE)
    # Vocab table at offset 64
    buf.extend(id_to_byte)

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
    buf.extend(quantize_q8_0_row_split(state["tok_emb.weight"]))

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
        buf.extend(quantize_q8_0_row_split(wqkv))
        buf.extend(quantize_q8_0_row_split(state[f"blocks.{l}.wo.weight"]))
        buf.extend(quantize_norm_q4_12(state[f"blocks.{l}.ln2.weight"]))
        wgu = np.concatenate(
            [
                state[f"blocks.{l}.wgate.weight"],
                state[f"blocks.{l}.wup.weight"],
            ],
            axis=0,
        )
        buf.extend(quantize_q8_0_row_split(wgu))
        buf.extend(quantize_q8_0_row_split(state[f"blocks.{l}.wdown.weight"]))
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
        VERSION,
        FLAG_TIED_EMB,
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


def dequant_gpt8_verify(blob: bytes, model: MiniGPT, prompt_ids: list[int]) -> float:
    """Compare FP32 model logits against Q8_0 dequantized model logits on prompt_ids."""
    (
        magic,
        ver,
        flags,
        vocab,
        dim,
        hidden_dim,
        n_layers,
        n_heads,
        max_seq,
        rms_eps_q16,
        off_tok_emb,
        off_layers,
        layer_stride,
        off_final_ln,
        total_bytes,
        off_rope_freq,
    ) = struct.unpack_from("<4sHHHHHHHHiIIIIII", blob, 0)
    assert magic == MAGIC and ver == VERSION and total_bytes == len(blob)

    def read_q8(off: int, m: int, k: int) -> np.ndarray:
        nb = k // BLOCK_SIZE
        row_stride = k + nb * 2
        out = np.empty((m, k), dtype=np.float32)
        for r in range(m):
            p = off + r * row_stride
            q = np.frombuffer(blob, dtype=np.int8, count=k, offset=p).astype(np.float32)
            s = np.frombuffer(blob, dtype="<u2", count=nb, offset=p + k).astype(np.float32) / float(1 << 20)
            out[r] = (q.reshape(nb, BLOCK_SIZE) * s[:, None]).reshape(k)
        return out

    def read_norm(off: int, d: int) -> np.ndarray:
        return np.frombuffer(blob, dtype="<i2", count=d, offset=off).astype(np.float32) / 4096.0

    q_model = MiniGPT(vocab, dim, n_layers, n_heads, hidden_dim, max_seq)
    with torch.no_grad():
        q_model.tok_emb.weight.copy_(torch.from_numpy(read_q8(off_tok_emb, vocab, dim)))
        for l in range(n_layers):
            p = off_layers + l * layer_stride
            q_model.blocks[l].ln1.weight.copy_(torch.from_numpy(read_norm(p, dim)))
            p += dim * 2
            qkv = read_q8(p, 3 * dim, dim)
            p += 3 * dim * (dim + (dim // 32) * 2)
            q_model.blocks[l].wq.weight.copy_(torch.from_numpy(qkv[0:dim]))
            q_model.blocks[l].wk.weight.copy_(torch.from_numpy(qkv[dim : 2 * dim]))
            q_model.blocks[l].wv.weight.copy_(torch.from_numpy(qkv[2 * dim : 3 * dim]))
            q_model.blocks[l].wo.weight.copy_(torch.from_numpy(read_q8(p, dim, dim)))
            p += dim * (dim + (dim // 32) * 2)
            q_model.blocks[l].ln2.weight.copy_(torch.from_numpy(read_norm(p, dim)))
            p += dim * 2
            gu = read_q8(p, 2 * hidden_dim, dim)
            p += 2 * hidden_dim * (dim + (dim // 32) * 2)
            q_model.blocks[l].wgate.weight.copy_(torch.from_numpy(gu[0:hidden_dim]))
            q_model.blocks[l].wup.weight.copy_(torch.from_numpy(gu[hidden_dim : 2 * hidden_dim]))
            q_model.blocks[l].wdown.weight.copy_(torch.from_numpy(read_q8(p, dim, hidden_dim)))
        q_model.final_ln.weight.copy_(torch.from_numpy(read_norm(off_final_ln, dim)))

    inp = torch.tensor([prompt_ids], dtype=torch.long)
    with torch.no_grad():
        l_fp32 = model(inp)[0, -1]
        l_q8 = q_model(inp)[0, -1]
        cos = F.cosine_similarity(l_fp32.unsqueeze(0), l_q8.unsqueeze(0)).item()
    return cos


@torch.no_grad()
def sample_fp32(model: MiniGPT, id_to_byte: bytes, byte_to_id: dict, prompt: str, n_tokens: int, temp: float) -> str:
    ids = [byte_to_id[b] for b in prompt.encode("latin-1") if b in byte_to_id]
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
            nxt = int(torch.multinomial(probs, 1).item())
        out.append(nxt)
    return bytes(id_to_byte[i] for i in out).decode("latin-1")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="UTF-8/ASCII text corpus")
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
    ap.add_argument("--prompt", default="ROMEO:\n")
    ap.add_argument("--sample-tokens", type=int, default=160)
    ap.add_argument("--temp", type=float, default=0.7)
    args = ap.parse_args()

    torch.manual_seed(args.seed)
    np.random.seed(args.seed)

    raw = open(args.data, "rb").read()
    uniq = sorted(set(raw))
    id_to_byte = bytes(uniq)
    byte_to_id = {b: i for i, b in enumerate(uniq)}
    vocab = len(uniq)
    encoded = np.fromiter((byte_to_id[b] for b in raw), dtype=np.int64, count=len(raw))
    split = int(len(encoded) * 0.9)
    train_data = torch.from_numpy(encoded[:split])
    val_data = torch.from_numpy(encoded[split:])

    model = MiniGPT(vocab, args.dim, args.layers, args.heads, args.hidden, args.seq)
    n_params = sum(p.numel() for p in model.parameters())
    print(
        f"MiniGPT: L={args.layers} D={args.dim} H={args.heads} FF={args.hidden} "
        f"T={args.seq} V={vocab} params={n_params:,}"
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
    def eval_loss(src: torch.Tensor, batches: int = 16) -> float:
        model.eval()
        total = 0.0
        for _ in range(batches):
            x, y = get_batch(src)
            logits = model(x)
            total += F.cross_entropy(logits.view(-1, vocab), y.view(-1)).item()
        model.train()
        return total / batches

    model.train()
    for step in range(args.steps):
        if step < warmup:
            lr = args.lr * (step + 1) / warmup
        else:
            prog = (step - warmup) / max(1, args.steps - warmup)
            lr = args.lr * (0.1 + 0.45 * (1.0 + math.cos(math.pi * prog)))
        for pg in opt.param_groups:
            pg["lr"] = lr

        x, y = get_batch(train_data)
        logits = model(x)
        loss = F.cross_entropy(logits.view(-1, vocab), y.view(-1))
        opt.zero_grad(set_to_none=True)
        loss.backward()
        torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
        opt.step()

        if (step + 1) % max(1, args.steps // 10) == 0 or step == 0:
            vl = eval_loss(val_data)
            dt = time.time() - t0
            print(f"step {step+1:5d}/{args.steps} | train={loss.item():.4f} val={vl:.4f} lr={lr:.5f} ({dt:.1f}s)")

    blob = export_gpt8(model, id_to_byte, args.out)
    prompt_str = args.prompt.replace("\\n", "\n")
    prompt_ids = [byte_to_id[b] for b in prompt_str.encode("latin-1") if b in byte_to_id]
    cos = dequant_gpt8_verify(blob, model, prompt_ids)
    print(f"Exported {args.out}: {len(blob):,} bytes | Q8_0 vs FP32 logit cosine = {cos:.6f}")
    print("--- Sample (FP32, temp=%.2f) ---" % args.temp)
    print(sample_fp32(model, id_to_byte, byte_to_id, prompt_str, args.sample_tokens, args.temp))
    print("--- Sample (FP32, greedy) ---")
    print(sample_fp32(model, id_to_byte, byte_to_id, prompt_str, args.sample_tokens, 0.0))


if __name__ == "__main__":
    main()
