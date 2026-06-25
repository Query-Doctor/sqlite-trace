VM ?= ebpf
PROJECT_DIR := $(CURDIR)

BUILD ?= $(CURDIR)/build
ARCH := $(shell uname -m | sed 's/x86_64/x86/; s/aarch64/arm64/')

CLANG ?= clang
BPFTOOL ?= bpftool

SRC := src

VMLINUX := $(BUILD)/vmlinux.h
BTF_DIR := $(BUILD)/btf

DETECT := $(BUILD)/detect_version
MERGE := $(BUILD)/merge_btf
SQL_BPF_OBJ := $(BUILD)/sqlite_trace.bpf.o
SQL_SKEL := $(BUILD)/sqlite_trace.skel.h
SQL_TRACE := $(BUILD)/sqlite_trace

# SQLite has two number encodings: the amalgamation DOWNLOAD number used in
# sqlite.org URLs/paths (e.g. 3400000), and the runtime VERSION number returned
# by sqlite3_libversion_number (e.g. 3040000). BTF blobs are named by the
# version number (what the loader detects); libs/sources use the download number.
SQLITE_SRC := /tmp/sqlite-btf-build
SQLITE_DEFS := -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_RTREE
LIB_VERSIONS := 3400000 3460100

CFLAGS := -g -O2 -Wall
BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -I$(BUILD) -I$(SRC)

# Mirror DEFAULT_BTF_DIR in src/sqlite_trace.c — where the loader looks for
# sqlite-<ver>.btf blobs when neither --btf-dir nor $SQLITE_TRACE_BTF_DIR is set.
INSTALL_BTF_DIR ?= /usr/share/sqlite-trace/btf

.PHONY: all detect resolve trace merge btf install-btf libs test test-prereqs \
	clean vm-create vm-start vm-stop vm-delete vm-shell vm-test

all: $(SQL_TRACE)

detect: $(DETECT)
trace: $(SQL_TRACE)
merge: $(MERGE)
btf:
	OUT_DIR=$(BTF_DIR) ./gen_btf.sh

$(BUILD):
	mkdir -p $(BUILD)

$(VMLINUX): | $(BUILD)
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

# The `btf` phony target above always runs gen_btf.sh so a newly-released SQLite
# version gets picked up; the script is idempotent (it skips versions whose blob
# already exists), so a rerun only builds the new ones. This file-target exists
# only to satisfy order-only prerequisites (libs, test-prereqs) when the dir is
# missing — it does NOT re-poll for new versions; run `make btf` for that.
$(BTF_DIR): gen_btf.sh
	OUT_DIR=$(BTF_DIR) ./gen_btf.sh

# Copy the built blobs to the loader's compiled-in default dir so the tracer
# resolves them without --btf-dir / $SQLITE_TRACE_BTF_DIR. Run inside the VM.
install-btf: $(BTF_DIR)
	mkdir -p $(INSTALL_BTF_DIR)
	cp $(BTF_DIR)/sqlite-*.btf $(INSTALL_BTF_DIR)/
	@echo "installed $$(ls $(BTF_DIR)/sqlite-*.btf | wc -l) blobs to $(INSTALL_BTF_DIR)"

$(DETECT): $(SRC)/detect_version.c $(SRC)/resolve_step.c | $(BUILD)
	$(CC) $(CFLAGS) -DDETECT_MAIN $(SRC)/detect_version.c $(SRC)/resolve_step.c -lelf -o $@

RESOLVE := $(BUILD)/resolve_step
$(RESOLVE): $(SRC)/resolve_step.c | $(BUILD)
	$(CC) $(CFLAGS) -DRESOLVE_MAIN $(SRC)/resolve_step.c -lelf -o $@
resolve: $(RESOLVE)

$(MERGE): $(SRC)/merge_btf.c | $(BUILD)
	$(CC) $(CFLAGS) $< -lbpf -lelf -lz -o $@

$(SQL_BPF_OBJ): $(SRC)/sqlite_trace.bpf.c $(SRC)/sqlite_trace.h $(VMLINUX)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(SQL_SKEL): $(SQL_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< > $@

TRACE_HELPERS := $(SRC)/detect_version.c $(SRC)/resolve_step.c $(SRC)/target_resolve.c \
	$(SRC)/btf_merge.c $(SRC)/app_context.c

$(SQL_TRACE): $(SRC)/sqlite_trace.c $(SRC)/sqlite_trace.h $(TRACE_HELPERS) $(SQL_SKEL)
	$(CC) $(CFLAGS) -I$(BUILD) -I$(SRC) $(SRC)/sqlite_trace.c $(TRACE_HELPERS) \
		-lbpf -lelf -lz -o $@

# Real per-version shared lib + a demo linked against it, so tests can attach to
# a process actually running that SQLite version.
libs: $(foreach v,$(LIB_VERSIONS),$(BUILD)/libsqlite3-$(v).so $(BUILD)/sqlite_demo_$(v))

$(BUILD)/libsqlite3-%.so: | $(BUILD) $(BTF_DIR)
	$(CC) -O2 -fPIC -shared $(SQLITE_SRC)/sqlite-amalgamation-$*/sqlite3.c \
		-o $@ $(SQLITE_DEFS) -lpthread -ldl -lm

$(BUILD)/sqlite_demo_%: $(SRC)/sqlite_demo.c $(BUILD)/libsqlite3-%.so
	$(CC) $(CFLAGS) $(SRC)/sqlite_demo.c -I$(SQLITE_SRC)/sqlite-amalgamation-$* \
		-L$(BUILD) -l:libsqlite3-$*.so -Wl,-rpath,$(BUILD) -o $@

# Fixture that runs a SQL statement well over 256 bytes, linked against 3.46.
$(BUILD)/longq_demo: $(SRC)/longq_demo.c $(BUILD)/libsqlite3-3460100.so
	$(CC) $(CFLAGS) $(SRC)/longq_demo.c -I$(SQLITE_SRC)/sqlite-amalgamation-3460100 \
		-L$(BUILD) -l:libsqlite3-3460100.so -Wl,-rpath,$(BUILD) -o $@

test-prereqs: $(SQL_TRACE) $(DETECT) $(BTF_DIR) libs $(BUILD)/longq_demo

test: test-prereqs run_tests.sh
	./run_tests.sh

clean:
	rm -rf $(BUILD)

# --- VM lifecycle (run from the macOS host) ---
vm-create:
	limactl start --name $(VM) $(PROJECT_DIR)/ebpf.yaml
vm-start:
	limactl start $(VM)
vm-stop:
	limactl stop $(VM)
vm-delete:
	limactl delete $(VM)
vm-shell:
	limactl shell --workdir $(PROJECT_DIR) $(VM)
vm-test:
	limactl shell --workdir $(PROJECT_DIR) $(VM) -- make test
