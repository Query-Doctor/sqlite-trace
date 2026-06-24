#!/usr/bin/env python3
"""Locate sqlite3_step's file offset in a stripped, statically-linked aarch64
ELF, using only arithmetic instruction decoding (no disassembler).

This is the prototype for the build-DB-miss fallback: when an embedder (fossil,
a Go binary using mattn/go-sqlite3, ...) statically links SQLite and is stripped,
there is no sqlite3_step symbol to attach by name and no precompiled offset in
the build DB. This resolver recovers the offset from the binary's structure so a
uprobe can attach by file offset. Once validated it will be ported to C and wired
into detect_version as the fallback path.

Strategy:
  1. Parse ELF: find .text / .rodata file offsets + vaddrs, so vaddr<->file-offset
     is exact (handles both PIE, delta 0, and EXEC, delta = load base).
  2. Decode adrp+add/ldr to recover string cross-references arithmetically.
  3. Decode bl to recover call edges; the bl-target set gives exact function
     entries (every directly-called function is some bl's target). paciasp sites
     are deliberately NOT treated as entries: functions call paciasp-signed
     inlined helpers, so a paciasp mid-function creates a false boundary that
     misattributes string xrefs.
  4. Score each function by how many unique VDBE-interpreter error strings it
     references. The opcode interpreter (sqlite3VdbeExec) emits a fixed, unique
     set of literals; whichever function references the most is the interpreter
     -- or sqlite3_step itself when the compiler inlined exec into it (gcc -O2
     does this for fossil and authelia).
  5. Emit an ordered candidate list rather than guessing:
       1. the exec-string winner       (correct when exec is inlined into step)
       2. the single bl-caller of it    (correct when exec is a separate func;
                                         that caller is sqlite3Step/sqlite3_step)
     Runtime verification picks the real one: the candidate whose arg0->+zSql
     reads a valid SQL string (it takes a Vdbe*), confirmed by the uprobe firing
     1:1 with result rows.

Validated against: fossil (PIE, exec inlined), authelia v4.39.20 (PIE, exec
inlined), and Go mattn/go-sqlite3 default and -O2 builds (EXEC, exec separate).
In every case the ground-truth sqlite3_step is in the top two candidates.

Currently aarch64-only (the instruction decoders are AArch64). x86-64 needs a
parallel set of decoders (lea/mov rip-relative for string xrefs, call rel32 for
edges); the structure above is identical.
"""
import struct, sys, bisect
from collections import defaultdict

# Strings the VDBE opcode interpreter (sqlite3VdbeExec) references. Stable across
# builds because they are source literals tied to that one function.
VDBE_EXEC_STRINGS = [
    b"statement aborts at %d",
    b"FOREIGN KEY constraint failed",
    b"cannot open savepoint - SQL statements in progress",
    b"abort due to ROLLBACK",
    b"cannot commit transaction - SQL statements in progress",
    b"cannot rollback - no transaction is active",
    b"string or blob too big",
]

# Strings tied to the sqlite3_step / public-statement-API path specifically.
STEP_API_STRINGS = [
    b"another row available",
    b"API called with finalized prepared statement",
    b"API called with NULL prepared statement",
]


def parse_elf(path):
    data = open(path, "rb").read()
    assert data[:4] == b"\x7fELF"
    is64 = data[4] == 2
    assert is64
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3a)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3c)[0]
    e_shstrndx = struct.unpack_from("<H", data, 0x3e)[0]
    # section header string table
    sh = e_shoff + e_shstrndx * e_shentsize
    strtab_off = struct.unpack_from("<Q", data, sh + 0x18)[0]
    secs = {}
    for i in range(e_shnum):
        b = e_shoff + i * e_shentsize
        name_off = struct.unpack_from("<I", data, b + 0)[0]
        addr = struct.unpack_from("<Q", data, b + 0x10)[0]
        off = struct.unpack_from("<Q", data, b + 0x18)[0]
        size = struct.unpack_from("<Q", data, b + 0x20)[0]
        end = data.index(b"\x00", strtab_off + name_off)
        name = data[strtab_off + name_off:end].decode()
        secs[name] = {"addr": addr, "off": off, "size": size}
    return data, secs


class Bin:
    def __init__(self, path):
        self.data, self.secs = parse_elf(path)
        t = self.secs[".text"]
        r = self.secs[".rodata"]
        self.text = self.data[t["off"]:t["off"] + t["size"]]
        self.text_va = t["addr"]            # vaddr of .text[0]
        self.text_off = t["off"]            # file offset of .text[0]
        self.ro = self.data[r["off"]:r["off"] + r["size"]]
        self.ro_va = r["addr"]
        # work in VADDR space internally; convert to file offset at the end.
        self.delta = self.text_va - self.text_off   # vaddr - file_off, for .text

    def va_to_off(self, va):
        return va - self.delta

    def W(self, idx):  # word at byte index idx into .text
        return struct.unpack_from("<I", self.text, idx)[0]

    def iter_words(self):
        for i in range(0, len(self.text) - 4, 4):
            yield i, self.text_va + i, struct.unpack_from("<I", self.text, i)[0]


def adrp_page(pc, w):
    immlo = (w >> 29) & 3
    immhi = (w >> 5) & 0x7ffff
    imm = (immhi << 2 | immlo)
    if imm & (1 << 20):
        imm -= (1 << 21)
    return (pc & ~0xfff) + (imm << 12)


def build_indexes(b):
    """Return (entries sorted, bl_to: target_va -> [callsite_va]).

    Function entries are the BL-target set: every directly-called function is the
    target of some bl, so this set is exact and noise-free. paciasp sites are NOT
    used as entries -- many functions call paciasp-signed inlined helpers, so a
    paciasp mid-function would create a false boundary that misattributes string
    xrefs (this was the bug that mislocated step in inlined builds)."""
    bl_to = defaultdict(list)
    lo, hi = b.text_va, b.text_va + len(b.text)
    for i, va, w in b.iter_words():
        if (w & 0xfc000000) == 0x94000000:  # BL
            imm = w & 0x03ffffff
            if imm & (1 << 25):
                imm -= (1 << 26)
            tgt = va + imm * 4
            if lo <= tgt < hi:
                bl_to[tgt].append(va)
    entries = sorted(bl_to.keys())
    return entries, bl_to


def func_of(entries, va):
    k = bisect.bisect_right(entries, va) - 1
    return entries[k] if k >= 0 else None


def str_va(b, needle):
    p = b.ro.find(needle)
    return b.ro_va + p if p >= 0 else None


def xrefs_to(b, target_va):
    """All .text vaddrs whose adrp(+add/ldr) computes target_va."""
    res = []
    n = len(b.text)
    for i in range(0, n - 8, 4):
        w1 = b.W(i)
        if (w1 & 0x9f000000) != 0x90000000:  # ADRP
            continue
        pc = b.text_va + i
        page = adrp_page(pc, w1)
        rd = w1 & 0x1f
        for j in range(1, 6):
            w2 = b.W(i + 4 * j)
            # ADD (imm) Rd,Rd,#imm12
            if (w2 & 0xff800000) == 0x91000000 and (w2 & 0x1f) == rd and ((w2 >> 5) & 0x1f) == rd:
                if page + ((w2 >> 10) & 0xfff) == target_va:
                    res.append(pc)
                break
            # LDR (unsigned imm) Rt,[Rd,#imm12*8] — Rt may differ from Rd
            if (w2 & 0xffc00000) == 0xf9400000 and ((w2 >> 5) & 0x1f) == rd:
                if page + (((w2 >> 10) & 0xfff) << 3) == target_va:
                    res.append(pc)
                break
    return res


def score_by_strings(b, entries, strings):
    score = defaultdict(int)
    refs = defaultdict(list)
    for s in strings:
        va = str_va(b, s)
        if va is None:
            continue
        for cs in set(xrefs_to(b, va)):
            f = func_of(entries, cs)
            if f:
                score[f] += 1
                refs[f].append(s.decode(errors="replace")[:30])
    return score, refs


def resolve(path):
    b = Bin(path)
    entries, bl_to = build_indexes(b)
    print(f"[*] {path}")
    print(f"    .text va=0x{b.text_va:x} off=0x{b.text_off:x} size={len(b.text)}  "
          f"vaddr->off delta=0x{b.delta:x}")
    print(f"    {len(entries)} function entries, {len(bl_to)} bl targets")

    exec_score, exec_refs = score_by_strings(b, entries, VDBE_EXEC_STRINGS)
    step_score, step_refs = score_by_strings(b, entries, STEP_API_STRINGS)

    exec_rank = sorted(exec_score.items(), key=lambda kv: -kv[1])
    step_rank = sorted(step_score.items(), key=lambda kv: -kv[1])
    print("    VdbeExec-string ranking:",
          [(f"0x{f:x}", c) for f, c in exec_rank[:4]])
    print("    step-API-string ranking:",
          [(f"0x{f:x}", c) for f, c in step_rank[:4]])

    if not exec_rank:
        print("    !! no VdbeExec strings found; cannot anchor")
        return None
    vdbeexec = exec_rank[0][0]

    # The top VDBE-exec-string function is either sqlite3VdbeExec itself (when
    # it is a distinct function) or sqlite3_step (when the compiler inlined
    # exec into the step/step-loop, as gcc -O2 does for fossil and authelia).
    # Both cases are handled by producing an ordered candidate list and letting
    # runtime verification (1:1 rows-per-step, or zSql at offset 248 reads a
    # real string) pick the winner -- the static side does not guess:
    #   1. the exec-string winner (correct when exec is inlined into step)
    #   2. the single bl-caller of the winner (correct when exec is separate;
    #      that caller is sqlite3Step/sqlite3_step)
    callers = sorted(set(func_of(entries, cs) for cs in bl_to.get(vdbeexec, []))
                     - {None, vdbeexec})
    candidates = [vdbeexec] + callers

    print(f"    => sqlite3VdbeExec/step anchor @ va 0x{vdbeexec:x}")
    print(f"    candidates (verify by zSql@248 / 1:1-rows):")
    for c in candidates:
        print(f"        va 0x{c:x}  file offset 0x{b.va_to_off(c):x}")
    return [b.va_to_off(c) for c in candidates]


if __name__ == "__main__":
    for p in sys.argv[1:]:
        resolve(p)
        print()
