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
MCP_BIN    := uplink/target/release/ps2-mcp
MON_BIN    := uplink/target/release/ps2-mon
CC_BIN     := uplink/target/release/ps2-cc
UPLINK_SRC := uplink/Cargo.toml uplink/src/main.rs \
              $(shell find uplink/ps2-link uplink/ps2-mcp uplink/ps2-cc -name '*.rs' -o -name '*.asm' -o -name Cargo.toml)
RUST_SRC   := $(shell find rust-dos -path rust-dos/target -prune -o \( -name '*.rs' -o -name '*.toml' \) -print)
RUST_DEMOS := rusthi fire selftest
RUST_COMS  := $(RUST_DEMOS:%=$(BUILD_DIR)/%.com)
# Python with the `unicorn` package, for the off-hardware DOS harness
UNICORN_PY ?= python3

.PHONY: all hdd sync-hdd uplink run run-floppy clean mon25 demos rust-demos rust-selftest mcp test e2e emu-start emu-stop emu-status

all: $(HELLO_COM) $(BACKUP_COM) $(MON25_COM) $(UPLINK_BIN) sync-hdd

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

# Demos (src/demos/NAME.asm -> build/NAME.com)
$(BUILD_DIR)/%.com: src/demos/%.asm | $(BUILD_DIR)
	$(NASM) -f bin $< -o $@

demos: $(BUILD_DIR)/plasma.com $(BUILD_DIR)/banner.com

# #![no_std] Rust demos (rust-dos/bins/NAME -> build/NAME.com) via ps2-cc;
# needs `rustup target add wasm32v1-none`
$(RUST_COMS): $(BUILD_DIR)/%.com: $(CC_BIN) $(RUST_SRC) | $(BUILD_DIR)
	NASM=$(NASM) $(CC_BIN) rust-dos --bin $* -o $@

rust-demos: $(RUST_COMS)

# Runs SELFTEST.COM in tools/dosemu.py and compares it with the same checks
# compiled for this Mac; any difference is a ps2-cc miscompile.
rust-selftest: $(BUILD_DIR)/selftest.com
	rustc -O --edition 2021 tools/selftest-host.rs -o $(BUILD_DIR)/selftest-host
	$(BUILD_DIR)/selftest-host > $(BUILD_DIR)/selftest.expected
	$(UNICORN_PY) tools/dosemu.py $< 2>/dev/null | tr -d '\r' | grep . > $(BUILD_DIR)/selftest.actual
	diff $(BUILD_DIR)/selftest.expected $(BUILD_DIR)/selftest.actual && echo "ps2-cc selftest: OK"

# One cargo workspace builds ps2-uplink, ps2-mon, ps2-mcp and ps2-cc together
$(UPLINK_BIN) $(MCP_BIN) $(MON_BIN) $(CC_BIN): $(UPLINK_SRC)
	NASM=$(NASM) $(CARGO) build --release --manifest-path uplink/Cargo.toml

uplink: $(UPLINK_BIN)

mcp: $(MCP_BIN) $(MON25_COM)

test:
	NASM=$(NASM) $(CARGO) test --manifest-path uplink/Cargo.toml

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
sync-hdd: $(HDD_IMG) $(HELLO_COM) $(BACKUP_COM) $(MON25_COM) demos
	$(MCOPY) -o -i "$(HDD_PART)" $(HELLO_COM) ::/ASSIST2/HELLO.COM
	$(MCOPY) -o -i "$(HDD_PART)" $(BACKUP_COM) ::/ASSIST2/BACKUP25.COM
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
