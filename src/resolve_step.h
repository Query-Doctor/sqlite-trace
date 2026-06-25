#ifndef RESOLVE_STEP_H
#define RESOLVE_STEP_H

#include <stddef.h>

/* Maximum sqlite3_step candidate offsets returned by resolve_step_offsets. The
 * resolver yields a small ordered list (the VDBE-string anchor plus its direct
 * callers); callers verify which is real. */
#define RESOLVE_MAX_CANDIDATES 8

/* Structurally locate sqlite3_step in a stripped, statically-linked AArch64 or
 * x86_64 ELF with no symbol, using only arithmetic instruction decoding (no
 * disassembler).
 * This is the build-DB-miss fallback: it recovers candidate file offsets for
 * sqlite3_step so a uprobe can attach by offset.
 *
 * Fills out[] with up to RESOLVE_MAX_CANDIDATES candidate file offsets, most
 * likely first, and returns the count (0 if no SQLite interpreter was found).
 * Candidate ordering:
 *   [0] the function with the densest VDBE-interpreter-string references --
 *       this IS sqlite3_step when the compiler inlined the opcode interpreter
 *       into it (gcc -O2 for fossil/authelia, LLVM for atuin/rusqlite);
 *   [1..] its direct callers -- one of these is sqlite3_step when the
 *       interpreter is a separate sqlite3VdbeExec function (e.g. cgo Go builds).
 * Disambiguate by attaching and checking arg0->zSql reads a real string, or by
 * the uprobe firing 1:1 with result rows.
 *
 * AArch64 (bl / adrp+add) and x86_64 (call rel32 / lea rip-relative) are
 * supported. Returns 0 on any other ELF machine or when the binary has no VDBE
 * interpreter strings referenced from code. */
int resolve_step_offsets(const char *path, unsigned long out[RESOLVE_MAX_CANDIDATES]);

#endif /* RESOLVE_STEP_H */
