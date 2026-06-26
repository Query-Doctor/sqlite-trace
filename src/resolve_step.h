#ifndef RESOLVE_STEP_H
#define RESOLVE_STEP_H

#include <stddef.h>

#define RESOLVE_MAX_CANDIDATES 8

/* Structurally locate sqlite3_step in a stripped, statically-linked AArch64 or
 * x86_64 ELF (build-DB-miss fallback), using only instruction decoding, no
 * disassembler. Fills out[] with up to RESOLVE_MAX_CANDIDATES file offsets, most
 * likely first, and returns the count (0 on unsupported machine or when no VDBE
 * interpreter strings are referenced from code). Ordering:
 *   [0]   densest VDBE-string function = sqlite3_step when the interpreter was
 *         inlined into it (gcc -O2 fossil/authelia, LLVM atuin/rusqlite);
 *   [1..] its direct callers = sqlite3_step when the interpreter is a separate
 *         sqlite3VdbeExec (e.g. cgo Go builds).
 * Disambiguate by checking arg0->zSql reads a real string, or the uprobe firing
 * 1:1 with result rows. */
int resolve_step_offsets(const char *path, unsigned long out[RESOLVE_MAX_CANDIDATES]);

#endif /* RESOLVE_STEP_H */
