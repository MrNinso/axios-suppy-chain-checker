# ============================================
# CONFIG
# ============================================
SRC=index.ts
OUT_DIR=build
APP_NAME=axios-check

# ============================================
# TARGETS
# ============================================
LINUX_X64=$(OUT_DIR)/$(APP_NAME).linux.x64
LINUX_ARM64=$(OUT_DIR)/$(APP_NAME).linux.arm64
WINDOWS_X64=$(OUT_DIR)/$(APP_NAME).windows.x64.exe
MACOS_X64=$(OUT_DIR)/$(APP_NAME).macos.x64
MACOS_ARM64=$(OUT_DIR)/$(APP_NAME).macos.arm64

# ============================================
# DEFAULT
# ============================================
all: clean build

# ============================================
# BUILD ALL
# ============================================
build: build-linux-x64 build-linux-arm64 build-windows-x64 build-macos-x64 build-macos-arm64

# ============================================
# INDIVIDUAL BUILDS
# ============================================

build-linux-x64:
	bun build --compile --outfile=$(LINUX_X64) --production --target bun-linux-x64 $(SRC)

build-linux-arm64:
	bun build --compile --outfile=$(LINUX_ARM64) --production --target bun-linux-arm64 $(SRC)

build-windows-x64:
	bun build --compile --outfile=$(WINDOWS_X64) --production --target bun-windows-x64 $(SRC)

build-macos-x64:
	bun build --compile --outfile=$(MACOS_X64) --production --target bun-darwin-x64 $(SRC)

build-macos-arm64:
	bun build --compile --outfile=$(MACOS_ARM64) --production --target bun-darwin-arm64 $(SRC)

# ============================================
# CLEAN
# ============================================
clean:
	@if exist $(OUT_DIR) rmdir /s /q $(OUT_DIR) || true
	@mkdir $(OUT_DIR) 2>nul || true

# ============================================
# HELP
# ============================================
help:
	@echo Targets disponíveis:
	@echo make build                - build completo
	@echo make build-linux-x64
	@echo make build-linux-arm64
	@echo make build-windows-x64
	@echo make build-macos-x64
	@echo make build-macos-arm64
	@echo make clean