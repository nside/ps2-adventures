CARGO      ?= cargo
# Python with the `unicorn` package, for `make selftest`
UNICORN_PY ?= python3
OUT_DIR    ?= target/dos
EXAMPLES   := hello sysinfo fire snake chip8 gpt train86 raycast mandel selftest
WASM86     := target/release/wasm86

.PHONY: all build test selftest emulated lint fmt examples check clean

all: build examples

build:
	$(CARGO) build --release

# Unit and end-to-end tests (need nasm and the wasm32v1-none target)
test:
	$(CARGO) test

# Runs the selftest example under Unicorn and compares it with the same checks run natively
selftest:
	WASM86_PYTHON=$(UNICORN_PY) $(CARGO) test --test compile emulated_selftest -- --ignored

# Runs all Unicorn emulation tests (.COM, .EXE, >64 KB .EXE, Q4_0 matmul, GPT, train86)
emulated:
	WASM86_PYTHON=$(UNICORN_PY) $(CARGO) test --test compile -- --ignored

lint:
	$(CARGO) fmt --check
	cd examples && $(CARGO) fmt --check
	$(CARGO) clippy --all-targets -- -D warnings
	cd examples && $(CARGO) clippy --release -- -D warnings
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --no-deps

fmt:
	$(CARGO) fmt
	cd examples && $(CARGO) fmt

examples: build
	@mkdir -p $(OUT_DIR)
	@for e in $(EXAMPLES); do $(WASM86) examples/$$e -o $(OUT_DIR)/$$e.com || exit 1; done

check: lint test selftest

clean:
	$(CARGO) clean
	cd examples && $(CARGO) clean
