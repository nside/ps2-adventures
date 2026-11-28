NASM       := /opt/homebrew/bin/nasm
MCOPY      := /opt/homebrew/bin/mcopy
EMULATOR   := /Applications/86Box.app/Contents/MacOS/86Box
CARGO      := $(HOME)/.cargo/bin/cargo
BUILD_DIR  := build
VM_DIR     := $(CURDIR)/vm

HELLO_COM  := $(BUILD_DIR)/hello.com
BACKUP_COM := $(BUILD_DIR)/backup25.com
BOOT_BIN   := $(BUILD_DIR)/boot.bin
LPT_PROBE  := $(BUILD_DIR)/lpt_probe.bin
LPT_LOADER := $(BUILD_DIR)/lpt_loader.bin
FLOPPY     := $(CURDIR)/$(BUILD_DIR)/hello_floppy.img
HDD_IMG    := $(VM_DIR)/ps2_20mb.img
HDD_PART   := $(HDD_IMG)@@8704
UPLINK_BIN := uplink/target/release/ps2-uplink
MON25_COM  := $(BUILD_DIR)/mon25.com
IMGBOOT_COM := $(BUILD_DIR)/imgboot.com
MCP_BIN    := uplink/target/release/ps2-mcp
MON_BIN    := uplink/target/release/ps2-mon
SLIP_BIN   := slip/target/release/serial-nat
WASM86_BIN := wasm86/target/release/wasm86
UPLINK_SRC := uplink/Cargo.toml uplink/src/main.rs \
              $(shell find uplink/ps2-link uplink/ps2-mcp -name '*.rs' -o -name '*.asm' -o -name Cargo.toml)
SLIP_SRC   := slip/Cargo.toml $(shell find slip/src slip/tests -name '*.rs')
WASM86_SRC := $(shell find wasm86/compiler wasm86/sdk wasm86/examples -name target -prune -o \( -name '*.rs' -o -name '*.toml' \) -print)
RUST_DEMOS := hello sysinfo fire snake chip8 gpt train86 raycast mandel selftest gfx_demo
RUST_COMS  := $(RUST_DEMOS:%=$(BUILD_DIR)/wasm86/%.com)
ELKS_WEB   := $(BUILD_DIR)/elks/web
ELKS_SSH86 := $(BUILD_DIR)/elks/ssh86
ELKS_CHAT86 := $(BUILD_DIR)/elks/chat86
ELKS_GPT   := $(BUILD_DIR)/elks/gpt
ELKS_DASH  := $(BUILD_DIR)/elks/dash86
# Python with the `unicorn` package, for the off-hardware DOS/ELKS harness
UNICORN_PY ?= python3

.PHONY: all hdd sync-hdd uplink run run-floppy clean mon25 imgboot test-imgboot slip test-slip demos rust-demos rust-selftest web86 ssh86 chat86 elks-gpt elks-dash elks-bins test-web86 test-ssh86 test-chat86 test-elks-dash test-elks mcp test e2e emu-start emu-stop emu-status

all: $(HELLO_COM) $(BACKUP_COM) $(MON25_COM) $(IMGBOOT_COM) $(UPLINK_BIN) $(SLIP_BIN) sync-hdd

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(HELLO_COM): src/hello.asm | $(BUILD_DIR)
	$(NASM) -f bin $< -o $@

$(BACKUP_COM): src/backup25.asm | $(BUILD_DIR)
	$(NASM) -f bin $< -o $@

$(BOOT_BIN): src/boot.asm | $(BUILD_DIR)
	$(NASM) -f bin $< -o $@

$(LPT_PROBE): src/lpt_probe.asm | $(BUILD_DIR)
	$(NASM) -f bin $< -o $@

$(LPT_LOADER): src/lpt_loader.asm | $(BUILD_DIR)
	$(NASM) -f bin $< -o $@

.PHONY: lpt-probe
lpt-probe: $(LPT_PROBE) $(LPT_LOADER)

# MON25: the resident serial monitor (see docs/ps2-mcp.md)
$(MON25_COM): src/mon25.asm | $(BUILD_DIR)
	$(NASM) -f bin $< -o $@

mon25: $(MON25_COM)

# IMGBOOT: universal 8086 DOS HDD-backed floppy chainloader (see docs/imgboot.md)
$(IMGBOOT_COM): src/imgboot.asm | $(BUILD_DIR)
	$(NASM) -f bin $< -o $@

imgboot: $(IMGBOOT_COM)

test-imgboot: $(IMGBOOT_COM)
	$(UNICORN_PY) scripts/test_imgboot.py

# serial-nat: zero-sudo userspace RFC 1055 SLIP IPv4/ICMP/UDP/TCP NAT bridge (see docs/elks-linux.md)
$(SLIP_BIN): $(SLIP_SRC)
	$(CARGO) build --release --manifest-path slip/Cargo.toml

slip: $(SLIP_BIN)

test-slip:
	$(CARGO) test --manifest-path slip/Cargo.toml

# Demos (src/demos/NAME.asm -> build/NAME.com)
$(BUILD_DIR)/%.com: src/demos/%.asm | $(BUILD_DIR)
	$(NASM) -f bin $< -o $@

demos: $(BUILD_DIR)/plasma.com $(BUILD_DIR)/banner.com

# #![no_std] Rust demos (wasm86/examples/NAME -> build/wasm86/NAME.com);
# needs `rustup target add wasm32v1-none`. See wasm86/README.md.
$(WASM86_BIN): $(WASM86_SRC)
	$(CARGO) build --release --manifest-path wasm86/Cargo.toml

$(RUST_COMS): $(BUILD_DIR)/wasm86/%.com: $(WASM86_BIN) $(WASM86_SRC)
	NASM=$(NASM) $(WASM86_BIN) -q wasm86/examples/$* -o $@

rust-demos: $(RUST_COMS)

# Runs the selftest example under Unicorn and compares it with the same checks
# run natively; any difference is a wasm86 miscompile.
rust-selftest:
	NASM=$(NASM) $(MAKE) -C wasm86 selftest CARGO=$(CARGO) UNICORN_PY=$(UNICORN_PY)

# On-device 8086 ELKS Linux-8086 Rust Internet & AI suite (web86, ssh86, chat86, gpt)
$(ELKS_WEB): $(WASM86_BIN)
	mkdir -p $(BUILD_DIR)/elks
	NASM=$(NASM) $(WASM86_BIN) --format elks --no-mem-bounds web86/elks-bin -o $@

$(ELKS_SSH86): $(WASM86_BIN)
	mkdir -p $(BUILD_DIR)/elks
	NASM=$(NASM) $(WASM86_BIN) --format elks --no-mem-bounds web86/ssh86 -o $@

$(ELKS_CHAT86): $(WASM86_BIN)
	mkdir -p $(BUILD_DIR)/elks
	NASM=$(NASM) $(WASM86_BIN) --format elks --no-mem-bounds web86/chat86 -o $@

$(ELKS_GPT): $(WASM86_BIN)
	mkdir -p $(BUILD_DIR)/elks
	NASM=$(NASM) $(WASM86_BIN) --format elks wasm86/examples/elks_gpt -o $@

$(ELKS_DASH): $(WASM86_BIN)
	mkdir -p $(BUILD_DIR)/elks
	NASM=$(NASM) $(WASM86_BIN) --format elks wasm86/examples/elks_dash -o $@

web86: $(ELKS_WEB)
ssh86: $(ELKS_SSH86)
chat86: $(ELKS_CHAT86)
elks-gpt: $(ELKS_GPT)
elks-dash: $(ELKS_DASH)
elks-bins: $(ELKS_WEB) $(ELKS_SSH86) $(ELKS_CHAT86) $(ELKS_GPT) $(ELKS_DASH)

test-web86: $(ELKS_WEB)
	$(UNICORN_PY) scripts/test_web86_elks.py

test-ssh86: $(ELKS_SSH86)
	$(UNICORN_PY) scripts/test_ssh86_elks.py

test-chat86: $(ELKS_CHAT86)
	$(UNICORN_PY) scripts/test_chat86_elks.py

test-elks-dash: $(ELKS_DASH)
	$(UNICORN_PY) scripts/test_elks_dash.py

test-elks: elks-bins test-web86 test-ssh86 test-chat86 test-elks-dash
	$(UNICORN_PY) wasm86/tools/elks-emu.py --stats $(ELKS_GPT) -- -n 16 -t 7 -s 42

# One cargo workspace builds ps2-uplink, ps2-mon and ps2-mcp together
$(UPLINK_BIN) $(MCP_BIN) $(MON_BIN): $(UPLINK_SRC)
	NASM=$(NASM) $(CARGO) build --release --manifest-path uplink/Cargo.toml

uplink: $(UPLINK_BIN)

mcp: $(MCP_BIN) $(MON25_COM)

test:
	NASM=$(NASM) $(CARGO) test --manifest-path uplink/Cargo.toml
	$(CARGO) test --manifest-path slip/Cargo.toml

# 86Box with COM1 on a pty and MON25 resident, for the MCP server
emu-start: mcp
	NASM=$(NASM) scripts/emu.sh start

emu-stop:
	scripts/emu.sh stop

# End-to-end test through the MCP server; needs the emulator booted (emu-start)
e2e: mcp
	python3 scripts/mcp_e2e.py

emu-status:
	scripts/emu.sh status

$(FLOPPY): $(BOOT_BIN) $(HELLO_COM)
	dd if=/dev/zero of=$@ bs=1024 count=720 status=none
	dd if=$(BOOT_BIN) of=$@ bs=512 count=1 conv=notrunc status=none
	dd if=$(HELLO_COM) of=$@ bs=512 seek=1 conv=notrunc status=none

$(HDD_IMG): scripts/build_hdd.py $(HELLO_COM)
	python3 scripts/build_hdd.py

hdd: $(HDD_IMG)

# Copy compiled .COM binaries directly into C:\ASSIST2 on the 20MB PC-DOS 3.30 HDD
sync-hdd: $(HDD_IMG) $(HELLO_COM) $(BACKUP_COM) $(MON25_COM) $(IMGBOOT_COM) demos
	$(MCOPY) -o -i "$(HDD_PART)" $(HELLO_COM) ::/ASSIST2/HELLO.COM
	$(MCOPY) -o -i "$(HDD_PART)" $(BACKUP_COM) ::/ASSIST2/BACKUP25.COM
	$(MCOPY) -o -i "$(HDD_PART)" $(IMGBOOT_COM) ::/ASSIST2/IMGBOOT.COM
	$(MCOPY) -o -i "$(HDD_PART)" $(BUILD_DIR)/banner.com ::/ASSIST2/BANNER.COM
	$(MCOPY) -o -i "$(HDD_PART)" $(BUILD_DIR)/plasma.com ::/ASSIST2/PLASMA.COM
	$(MCOPY) -o -i "$(HDD_PART)" $(MON25_COM) ::/MON25.COM

# Boot the 20MB IBM PC-DOS 3.30 Hard Drive (matching physical PS/2 Model 25)
run: all
	$(EMULATOR) -P "$(VM_DIR)" -V "IBM PS/2 Model 25 - PC-DOS 3.30 (20MB HDD)" "$(VM_DIR)/86box.cfg"

# Optional: Boot the standalone bare-metal floppy image
run-floppy: $(FLOPPY)
	$(EMULATOR) -P "$(VM_DIR)" -V "IBM PS/2 Model 25 (Bare-Metal Floppy)" -I "a:$(FLOPPY)" "$(VM_DIR)/86box.cfg"

clean:
	@scripts/emu.sh stop >/dev/null
	rm -rf $(BUILD_DIR)
