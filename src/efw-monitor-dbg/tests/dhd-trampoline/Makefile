# SPDX-License-Identifier: GPL-2.0
SHELL := /bin/bash
.SHELLFLAGS := -eo pipefail -c

PYTHON ?= python3
QEMU ?= qemu-aarch64-static
RUNS ?= 20
BASE_REF ?= main
DHD_KO ?= /tmp/a20-dhd.ko

AARCH64_CC ?= aarch64-linux-gnu-gcc
AARCH64_NM ?= aarch64-linux-gnu-nm
AARCH64_OBJDUMP ?= aarch64-linux-gnu-objdump
ARM_CC ?= arm-linux-gnueabi-gcc
AARCH64_TOOLCHAIN_LIB ?=
ARM_TOOLCHAIN_LIB ?=

ifneq ($(strip $(AARCH64_TOOLCHAIN_LIB)),)
AARCH64_ENV = LD_LIBRARY_PATH="$(AARCH64_TOOLCHAIN_LIB):$${LD_LIBRARY_PATH:-}"
endif
ifneq ($(strip $(ARM_TOOLCHAIN_LIB)),)
ARM_ENV = LD_LIBRARY_PATH="$(ARM_TOOLCHAIN_LIB):$${LD_LIBRARY_PATH:-}"
endif

MODULE_SOURCE := $(abspath ../../src/efw_monitor_dbg.c)
REPO_ROOT := $(abspath ../../../..)
BUILD := $(CURDIR)/build
TEST_CFLAGS ?= -O2 -fno-strict-aliasing -Wall -Wextra -Werror
HOST_CC ?= cc
READINESS_CFLAGS ?= -std=c99 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare

.PHONY: all validate check aarch64 arm32 arm32-template readiness check-dhd clean
all: validate
validate: check check-dhd
check: aarch64 arm32 arm32-template readiness

$(BUILD):
	mkdir -p "$@"

$(BUILD)/tramp_snippet.h: extract_snippet.py $(MODULE_SOURCE) | $(BUILD)
	$(PYTHON) extract_snippet.py --source "$(MODULE_SOURCE)" --arch arm64 --output "$@"

$(BUILD)/arm32_snippet.h: extract_snippet.py $(MODULE_SOURCE) | $(BUILD)
	$(PYTHON) extract_snippet.py --source "$(MODULE_SOURCE)" --arch arm32 --output "$@"

$(BUILD)/tramp_test.o: tramp_test.c $(BUILD)/tramp_snippet.h
	$(AARCH64_ENV) $(AARCH64_CC) $(TEST_CFLAGS) -I"$(BUILD)" -c -o "$@" "$<"

$(BUILD)/tramp_targets.o: tramp_targets.c
	$(AARCH64_ENV) $(AARCH64_CC) $(TEST_CFLAGS) -c -o "$@" "$<"

$(BUILD)/tramp_test: $(BUILD)/tramp_test.o $(BUILD)/tramp_targets.o
	$(AARCH64_ENV) $(AARCH64_CC) -static -o "$@" $^

aarch64: $(BUILD)/tramp_test
	@$(QEMU) "$<" | tee "$(BUILD)/run1.out"
	@for i in $$(seq 2 $(RUNS)); do \
		$(QEMU) "$<" > "$(BUILD)/run.out"; \
		cmp "$(BUILD)/run1.out" "$(BUILD)/run.out"; \
	done
	@printf 'PASS: %s identical AArch64 QEMU runs\n' "$(RUNS)"

$(BUILD)/arm32_compile.o: arm32_compile.c $(BUILD)/arm32_snippet.h
	$(ARM_ENV) $(ARM_CC) -marm $(TEST_CFLAGS) -I"$(BUILD)" -c -o "$@" "$<"

arm32: $(BUILD)/arm32_compile.o
	@printf 'PASS: ARM32 trampoline compiles with -Werror\n'

$(BUILD)/readiness_snippet.h: extract_readiness.py $(MODULE_SOURCE) | $(BUILD)
	$(PYTHON) extract_readiness.py --source "$(MODULE_SOURCE)" --output "$@"

$(BUILD)/readiness_test: readiness_test.c $(BUILD)/readiness_snippet.h
	$(HOST_CC) $(READINESS_CFLAGS) -I"$(BUILD)" -o "$@" "$<"

readiness: $(BUILD)/readiness_test
	@"$(BUILD)/readiness_test" | tee "$(BUILD)/readiness.out"

arm32-template: check_arm32_template.py $(MODULE_SOURCE)
	@$(PYTHON) check_arm32_template.py --repo-root "$(REPO_ROOT)" \
		--source "$(MODULE_SOURCE)" --base-ref "$(BASE_REF)"

check-dhd: check_dhd.py
	@$(AARCH64_ENV) $(PYTHON) check_dhd.py --nm "$(AARCH64_NM)" \
		--objdump "$(AARCH64_OBJDUMP)" "$(DHD_KO)"

clean:
	rm -rf "$(BUILD)"
