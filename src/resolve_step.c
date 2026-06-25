#include "resolve_step.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <gelf.h>

/* VDBE-interpreter error strings tied to sqlite3VdbeExec (or, when inlined,
 * sqlite3_step). Stable across versions; referenced from machine code in real
 * C SQLite. The function referencing the most of these is the interpreter. */
static const char *const VDBE_STRINGS[] = {
    "statement aborts at %d",
    "FOREIGN KEY constraint failed",
    "cannot open savepoint - SQL statements in progress",
    "abort due to ROLLBACK",
    "cannot commit transaction - SQL statements in progress",
    "cannot rollback - no transaction is active",
    "string or blob too big",
};
#define N_VDBE_STRINGS (sizeof(VDBE_STRINGS) / sizeof(VDBE_STRINGS[0]))

struct sec { unsigned long va; size_t off, size; };

struct image {
    const unsigned char *m;
    size_t file_size;
    struct sec text, rodata;
    /* sorted bl-target vaddrs (function entries) */
    unsigned long *entries;
    size_t n_entries;
};

static unsigned int rd32(const unsigned char *p) {
    unsigned int w;
    memcpy(&w, p, 4);
    return w;
}

/* AArch64 ADRP: page-relative immediate added to the PC's 4K page. */
static long adrp_page(unsigned long pc, unsigned int w) {
    long immlo = (w >> 29) & 3;
    long immhi = (w >> 5) & 0x7ffff;
    long imm = (immhi << 2) | immlo;
    if (imm & (1L << 20))
        imm -= (1L << 21);
    return (long)(pc & ~0xfffUL) + (imm << 12);
}

/* qsort comparator + dedup for unsigned long. */
static int ul_cmp(const void *a, const void *b) {
    unsigned long x = *(const unsigned long *)a, y = *(const unsigned long *)b;
    return (x > y) - (x < y);
}

/* Load .text/.rodata via libelf and build the bl-target function-entry set. */
static int image_load(const char *path, struct image *img) {
    memset(img, 0, sizeof(*img));
    if (elf_version(EV_CURRENT) == EV_NONE)
        return -1;
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) < 0 || st.st_size == 0) {
        close(fd);
        return -1;
    }
    img->file_size = st.st_size;
    img->m = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (img->m == MAP_FAILED) {
        close(fd);
        return -1;
    }

    Elf *elf = elf_begin(fd, ELF_C_READ, NULL);
    if (!elf) {
        munmap((void *)img->m, img->file_size);
        close(fd);
        return -1;
    }
    /* AArch64 only: the decoders below are AArch64. */
    GElf_Ehdr ehdr;
    if (gelf_getehdr(elf, &ehdr) == NULL || ehdr.e_machine != EM_AARCH64) {
        elf_end(elf);
        munmap((void *)img->m, img->file_size);
        close(fd);
        return -1;
    }
    size_t shstrndx;
    if (elf_getshdrstrndx(elf, &shstrndx) != 0) {
        elf_end(elf);
        munmap((void *)img->m, img->file_size);
        close(fd);
        return -1;
    }
    Elf_Scn *scn = NULL;
    while ((scn = elf_nextscn(elf, scn)) != NULL) {
        GElf_Shdr sh;
        if (gelf_getshdr(scn, &sh) == NULL)
            continue;
        const char *nm = elf_strptr(elf, shstrndx, sh.sh_name);
        if (!nm)
            continue;
        if (strcmp(nm, ".text") == 0) {
            img->text.va = sh.sh_addr;
            img->text.off = sh.sh_offset;
            img->text.size = sh.sh_size;
        } else if (strcmp(nm, ".rodata") == 0) {
            img->rodata.va = sh.sh_addr;
            img->rodata.off = sh.sh_offset;
            img->rodata.size = sh.sh_size;
        }
    }
    elf_end(elf);
    close(fd);

    if (!img->text.size || !img->rodata.size ||
        img->text.off + img->text.size > img->file_size ||
        img->rodata.off + img->rodata.size > img->file_size) {
        munmap((void *)img->m, img->file_size);
        return -1;
    }

    /* Collect bl targets within .text -> function entries. */
    const unsigned char *text = img->m + img->text.off;
    size_t n = img->text.size;
    unsigned long lo = img->text.va, hi = img->text.va + n;
    size_t cap = 4096, cnt = 0;
    unsigned long *ents = malloc(cap * sizeof(*ents));
    if (!ents) {
        munmap((void *)img->m, img->file_size);
        return -1;
    }
    for (size_t i = 0; i + 4 <= n; i += 4) {
        unsigned int w = rd32(text + i);
        if ((w & 0xfc000000) == 0x94000000) { /* BL */
            long imm = w & 0x03ffffff;
            if (imm & (1 << 25))
                imm -= (1 << 26);
            unsigned long tgt = (img->text.va + i) + imm * 4;
            if (tgt >= lo && tgt < hi) {
                if (cnt == cap) {
                    cap *= 2;
                    unsigned long *t = realloc(ents, cap * sizeof(*ents));
                    if (!t) { free(ents); munmap((void *)img->m, img->file_size); return -1; }
                    ents = t;
                }
                ents[cnt++] = tgt;
            }
        }
    }
    qsort(ents, cnt, sizeof(*ents), ul_cmp);
    /* dedup */
    size_t u = 0;
    for (size_t i = 0; i < cnt; i++)
        if (u == 0 || ents[i] != ents[u - 1])
            ents[u++] = ents[i];
    img->entries = ents;
    img->n_entries = u;
    return 0;
}

static void image_free(struct image *img) {
    free(img->entries);
    if (img->m && img->m != MAP_FAILED)
        munmap((void *)img->m, img->file_size);
}

/* Entry whose range contains va (largest entry <= va), via binary search. */
static unsigned long func_of(const struct image *img, unsigned long va) {
    size_t lo = 0, hi = img->n_entries; /* find last entries[k] <= va */
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (img->entries[mid] <= va)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo == 0 ? 0 : img->entries[lo - 1];
}

/* Offset of needle in .rodata, or (size_t)-1. */
static size_t rodata_find(const struct image *img, const char *needle) {
    const unsigned char *ro = img->m + img->rodata.off;
    size_t n = img->rodata.size, nl = strlen(needle);
    if (nl == 0 || nl > n)
        return (size_t)-1;
    for (size_t i = 0; i + nl <= n; i++)
        if (memcmp(ro + i, needle, nl) == 0)
            return i;
    return (size_t)-1;
}

/* For every adrp(+add/ldr) in .text computing target_va, bump the score of the
 * containing function. Distinct call sites in the same function count once. */
static void score_string_xrefs(const struct image *img, unsigned long target_va,
                               unsigned long *score_keys, int *score_vals,
                               size_t *n_scores, size_t cap) {
    const unsigned char *text = img->m + img->text.off;
    size_t n = img->text.size;
    unsigned long last_fn = (unsigned long)-1; /* coalesce repeated hits in one fn */
    for (size_t i = 0; i + 8 <= n; i += 4) {
        unsigned int w1 = rd32(text + i);
        if ((w1 & 0x9f000000) != 0x90000000) /* ADRP */
            continue;
        unsigned long pc = img->text.va + i;
        long page = adrp_page(pc, w1);
        unsigned int rd = w1 & 0x1f;
        int hit = 0;
        for (int j = 1; j <= 5 && i + 4 * (j + 1) <= n; j++) {
            unsigned int w2 = rd32(text + i + 4 * j);
            if ((w2 & 0xff800000) == 0x91000000 && (w2 & 0x1f) == rd &&
                ((w2 >> 5) & 0x1f) == rd) {
                if (page + (long)((w2 >> 10) & 0xfff) == (long)target_va)
                    hit = 1;
                break;
            }
            if ((w2 & 0xffc00000) == 0xf9400000 && ((w2 >> 5) & 0x1f) == rd) {
                if (page + (long)(((w2 >> 10) & 0xfff) << 3) == (long)target_va)
                    hit = 1;
                break;
            }
        }
        if (!hit)
            continue;
        unsigned long fn = func_of(img, pc);
        if (fn == 0 || fn == last_fn)
            continue;
        last_fn = fn;
        /* bump fn's score */
        size_t k;
        for (k = 0; k < *n_scores; k++)
            if (score_keys[k] == fn) { score_vals[k]++; break; }
        if (k == *n_scores && *n_scores < cap) {
            score_keys[*n_scores] = fn;
            score_vals[*n_scores] = 1;
            (*n_scores)++;
        }
    }
}

/* Append the deduped direct bl-callers of `target` (file offsets) to out[],
 * starting at *count, excluding `target` itself and anything already in out[].
 * Returns the (possibly grown) count. */
static int append_callers(const struct image *img, unsigned long target,
                          unsigned long delta, unsigned long *out, int count,
                          int max) {
    const unsigned char *text = img->m + img->text.off;
    size_t n = img->text.size;
    for (size_t i = 0; i + 4 <= n && count < max; i += 4) {
        unsigned int w = rd32(text + i);
        if ((w & 0xfc000000) != 0x94000000) /* BL */
            continue;
        long imm = w & 0x03ffffff;
        if (imm & (1 << 25))
            imm -= (1 << 26);
        unsigned long tgt = (img->text.va + i) + imm * 4;
        if (tgt != target)
            continue;
        unsigned long caller = func_of(img, img->text.va + i);
        if (caller == 0 || caller == target)
            continue;
        unsigned long off = caller - delta;
        int dup = 0;
        for (int k = 0; k < count; k++)
            if (out[k] == off) { dup = 1; break; }
        if (!dup)
            out[count++] = off;
    }
    return count;
}

/* Find the function with the densest references to any of `strings[0..n_strings)`
 * in .rodata. Returns its vaddr, or 0 if none of the strings are referenced. */
static unsigned long anchor_by_strings(const struct image *img,
                                       const char *const *strings,
                                       size_t n_strings) {
    enum { CAP = 256 };
    unsigned long keys[CAP];
    int vals[CAP];
    size_t n_scores = 0;
    for (size_t s = 0; s < n_strings; s++) {
        size_t pos = rodata_find(img, strings[s]);
        if (pos == (size_t)-1)
            continue;
        score_string_xrefs(img, img->rodata.va + pos, keys, vals, &n_scores, CAP);
    }
    if (n_scores == 0)
        return 0;
    size_t best = 0;
    for (size_t k = 1; k < n_scores; k++)
        if (vals[k] > vals[best])
            best = k;
    return keys[best];
}

int resolve_step_offsets(const char *path, unsigned long out[RESOLVE_MAX_CANDIDATES]) {
    struct image img;
    if (image_load(path, &img) != 0)
        return 0;

    unsigned long anchor = anchor_by_strings(&img, VDBE_STRINGS, N_VDBE_STRINGS);
    if (anchor == 0) {
        image_free(&img);
        return 0; /* no SQLite interpreter strings referenced from code */
    }

    int count = 0;
    unsigned long delta = img.text.va - img.text.off; /* vaddr -> file offset */
    out[count++] = anchor - delta;

    /* Add the anchor's direct bl-callers: one is sqlite3_step when the
     * interpreter is a separate function. */
    count = append_callers(&img, anchor, delta, out, count, RESOLVE_MAX_CANDIDATES);

    image_free(&img);
    return count;
}

#ifdef RESOLVE_MAIN
#include <stdio.h>
int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        unsigned long cands[RESOLVE_MAX_CANDIDATES];
        int n = resolve_step_offsets(argv[i], cands);
        printf("%s: %d candidate(s)\n", argv[i], n);
        for (int k = 0; k < n; k++)
            printf("  [%d] sqlite3_step @ file offset 0x%lx%s\n", k, cands[k],
                   k == 0 ? "  (anchor: inlined-step or interpreter)" : "  (bl-caller)");
    }
    return 0;
}
#endif
