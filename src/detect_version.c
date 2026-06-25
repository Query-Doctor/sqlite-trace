#include "detect_version.h"
#include "resolve_step.h"
#include <ctype.h>
#include <fcntl.h>
#include <gelf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static int parse_triple(const char *s, int *out) {
  int a, b, c;
  if (sscanf(s, "%d.%d.%d", &a, &b, &c) != 3)
    return -1;
  *out = a * 1000000 + b * 1000 + c;
  return 0;
}

/* Tier 1: look for the exported 'sqlite3_version' data symbol. Works for a
 * dynamic libsqlite3.so (.dynsym) and unstripped static binaries (.symtab).
 * Returns the symbol's value (vaddr) and section index, or -1 if absent. */
static int find_version_symbol(Elf *elf, GElf_Addr *addr, GElf_Word *shndx) {
  Elf_Scn *scn = NULL;
  while ((scn = elf_nextscn(elf, scn)) != NULL) {
    GElf_Shdr sh;
    if (gelf_getshdr(scn, &sh) == NULL)
      continue;
    if (sh.sh_type != SHT_SYMTAB && sh.sh_type != SHT_DYNSYM)
      continue;

    Elf_Data *data = elf_getdata(scn, NULL);
    int n = sh.sh_size / sh.sh_entsize;
    for (int i = 0; i < n; i++) {
      GElf_Sym sym;
      if (gelf_getsym(data, i, &sym) == NULL)
        continue;
      const char *nm = elf_strptr(elf, sh.sh_link, sym.st_name);
      if (nm && strcmp(nm, "sqlite3_version") == 0 &&
          GELF_ST_TYPE(sym.st_info) == STT_OBJECT) {
        *addr = sym.st_value;
        *shndx = sym.st_shndx;
        return 0;
      }
    }
  }
  return -1;
}

/* Is sqlite3_step exported as a DEFINED function symbol? If so, libbpf can
 * attach the uprobe by name and no offset resolution is needed. A UND (import)
 * entry -- e.g. newsboat importing it from libsqlite3.so -- does not count; the
 * defining shared object is where the real symbol lives. */
static int has_step_symbol(Elf *elf) {
  Elf_Scn *scn = NULL;
  while ((scn = elf_nextscn(elf, scn)) != NULL) {
    GElf_Shdr sh;
    if (gelf_getshdr(scn, &sh) == NULL)
      continue;
    if (sh.sh_type != SHT_SYMTAB && sh.sh_type != SHT_DYNSYM)
      continue;
    Elf_Data *data = elf_getdata(scn, NULL);
    int n = sh.sh_size / sh.sh_entsize;
    for (int i = 0; i < n; i++) {
      GElf_Sym sym;
      if (gelf_getsym(data, i, &sym) == NULL)
        continue;
      if (sym.st_shndx == SHN_UNDEF)
        continue; /* import, not a definition */
      const char *nm = elf_strptr(elf, sh.sh_link, sym.st_name);
      if (nm && strcmp(nm, "sqlite3_step") == 0 &&
          GELF_ST_TYPE(sym.st_info) == STT_FUNC)
        return 1;
    }
  }
  return 0;
}

/* Read the string the version symbol points at, by mapping the section that
 * contains vaddr and reading at the right file offset. */
static int read_string_at_vaddr(Elf *elf, GElf_Addr vaddr, GElf_Word shndx,
                                char *buf, size_t buflen) {
  Elf_Scn *scn = elf_getscn(elf, shndx);
  if (!scn)
    return -1;
  GElf_Shdr sh;
  if (gelf_getshdr(scn, &sh) == NULL)
    return -1;
  if (vaddr < sh.sh_addr || vaddr >= sh.sh_addr + sh.sh_size)
    return -1;

  Elf_Data *data = elf_getdata(scn, NULL);
  if (!data || !data->d_buf)
    return -1;
  size_t off = vaddr - sh.sh_addr;
  const char *p = (const char *)data->d_buf + off;
  size_t max = data->d_size - off;

  size_t i = 0;
  while (i < max && i < buflen - 1 && p[i] != '\0' &&
         isprint((unsigned char)p[i])) {
    buf[i] = p[i];
    i++;
  }
  buf[i] = '\0';
  return i > 0 ? 0 : -1;
}

/* Tier 2: scan read-only data for the SOURCE_ID pattern
 * "YYYY-MM-DD HH:MM:SS <40 hex>", which is baked into every build regardless
 * of linking or stripping. Returns 0 and fills source_id + triple-less number
 * is left to the caller. We also grab the bare "3.x.y" string as a bonus. */
static int scan_rodata(const char *path, struct sqlite_version *v) {
  int fd = open(path, O_RDONLY);
  if (fd < 0)
    return -1;
  struct stat st;
  if (fstat(fd, &st) < 0 || st.st_size == 0) {
    close(fd);
    return -1;
  }
  char *m = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (m == MAP_FAILED)
    return -1;

  int found = -1;
  for (size_t i = 0; i + 60 <= (size_t)st.st_size; i++) {
    const char *p = m + i;
    /* cheap pre-filter: "20" then digits and a dash at the date shape */
    if (p[0] != '2' || p[1] != '0' || p[4] != '-' || p[7] != '-' ||
        p[10] != ' ' || p[13] != ':')
      continue;
    int y, mo, d, h, mi, s, hexlen = 0;
    if (sscanf(p, "%4d-%2d-%2d %2d:%2d:%2d", &y, &mo, &d, &h, &mi, &s) != 6)
      continue;
    const char *hex = p + 20; /* after "YYYY-MM-DD HH:MM:SS " */
    /* SHA1 source ids are 40 hex; modern SHA3-256 ones are 64. Capture the
     * full run so the source_id matches the build DB exactly. */
    while (hexlen < 65 && isxdigit((unsigned char)hex[hexlen]))
      hexlen++;
    if (hexlen < 40)
      continue;
    size_t total = 20 + hexlen;
    if (total >= sizeof(v->source_id))
      total = sizeof(v->source_id) - 1;
    memcpy(v->source_id, p, total);
    v->source_id[total] = '\0';
    found = 0;
    break;
  }

  /* Deliberately NOT recovering the version from a free-floating "3.NN.NN"
   * string here. A fat statically-linked binary (e.g. codex, which bundles
   * sqlx-sqlite among many crates) contains unrelated "3.x.y" tokens, and a
   * first-match scan picks the wrong one — codex's real 3.51.3 was misread as a
   * dependency's "3.6.3", selecting a wildly wrong BTF blob. The SOURCE_ID
   * captured above is the only reliable per-build identity; the version number
   * is resolved from it via the build manifest (lookup_source_id_version). */
  munmap(m, st.st_size);
  return found;
}

/* Resolve a SOURCE_ID to its SQLITE_VERSION_NUMBER using the build manifest
 * (OUT_DIR/sqlite-sources.tsv from gen_btf.sh), whose lines are
 * "<date> <hash>\t<number>". Returns the number, or -1 if unresolved.
 *
 * Match on the date alone — the fixed-width "YYYY-MM-DD HH:MM:SS" prefix (19
 * chars). It is the only part of the SOURCE_ID that is reliably intact in the
 * target binary: it is unique per release down to the second (verified across
 * the whole built set, no collisions), and being fixed-width it needs no NUL
 * terminator to delimit. The hash is deliberately NOT used to match. The
 * linker's read-only string merging (SHF_MERGE) can drop the NUL after the
 * SOURCE_ID and butt an unrelated string against it, so reading the hash "until
 * NUL" runs past the real digest into foreign bytes — e.g. /usr/bin/sqlite3
 * yields "...f69aalt1", whose hex tail diverges from the canonical hash. A hash
 * comparison would then wrongly reject the correct version, so the date carries
 * the identity by itself. */
static int lookup_source_id_version(const char *manifest, const char *src_id) {
  if (!manifest || !src_id)
    return -1;
  /* The date is the first 19 chars of the SOURCE_ID ("YYYY-MM-DD HH:MM:SS"). */
  if (strlen(src_id) < 19)
    return -1;
  const char *want_date = src_id;

  FILE *f = fopen(manifest, "r");
  if (!f)
    return -1;

  int number = -1;
  char line[256];
  while (fgets(line, sizeof(line), f)) {
    /* line: "<date> <hash>\t<number>\n"; compare only the 19-char date prefix. */
    char *tab = strchr(line, '\t');
    if (!tab)
      continue;
    *tab = '\0';
    if (strlen(line) < 19 || strncmp(line, want_date, 19) != 0)
      continue;
    number = atoi(tab + 1);
    break;
  }
  fclose(f);
  return number;
}

const char *sqlite_flavor_name(enum sqlite_flavor f) {
  switch (f) {
  case SQLITE_FLAVOR_C:       return "C (dynamic/static/cgo/rusqlite)";
  case SQLITE_FLAVOR_MODERNC: return "modernc.org/sqlite (pure-Go)";
  default:                    return "none";
  }
}

/* Decode an AArch64 ADRP: page-relative immediate added to the PC's 4K page. */
static long adrp_page(unsigned long pc, unsigned int w) {
  long immlo = (w >> 29) & 3;
  long immhi = (w >> 5) & 0x7ffff;
  long imm = (immhi << 2) | immlo;
  if (imm & (1L << 20))
    imm -= (1L << 21);
  return (long)(pc & ~0xfffUL) + (imm << 12);
}

/* Is target_va computed by an ADRP+ADD or ADRP+LDR pair anywhere in [text,
 * text+n)? text_va is the vaddr of text[0]. This is the discriminator between
 * real C SQLite (the VDBE error strings are referenced from machine code) and
 * modernc (the same strings exist as data but are reached through the Go
 * emulated-memory layer, never via an adrp+add to their address). AArch64. */
static int text_has_adrp_xref(const unsigned char *text, size_t n,
                              unsigned long text_va, unsigned long target_va) {
  for (size_t i = 0; i + 8 <= n; i += 4) {
    unsigned int w1;
    memcpy(&w1, text + i, 4);
    if ((w1 & 0x9f000000) != 0x90000000) /* ADRP */
      continue;
    unsigned long pc = text_va + i;
    long page = adrp_page(pc, w1);
    unsigned int rd = w1 & 0x1f;
    for (int j = 1; j <= 5 && i + 4 * (j + 1) <= n; j++) {
      unsigned int w2;
      memcpy(&w2, text + i + 4 * j, 4);
      /* ADD (imm) Rd,Rd,#imm12 */
      if ((w2 & 0xff800000) == 0x91000000 && (w2 & 0x1f) == rd &&
          ((w2 >> 5) & 0x1f) == rd) {
        if (page + (long)((w2 >> 10) & 0xfff) == (long)target_va)
          return 1;
        break;
      }
      /* LDR (unsigned imm) Rt,[Rd,#imm12*8] */
      if ((w2 & 0xffc00000) == 0xf9400000 && ((w2 >> 5) & 0x1f) == rd) {
        if (page + (long)(((w2 >> 10) & 0xfff) << 3) == (long)target_va)
          return 1;
        break;
      }
    }
  }
  return 0;
}

/* VDBE-interpreter error strings used to fingerprint real C SQLite. These are
 * highly SQLite-specific (not generic phrases that appear in unrelated code) and
 * stable across versions. Classification counts how many are present in .rodata
 * and how many are referenced from machine code; using several rather than one
 * tolerates a string being absent/deduped in a given build and avoids being
 * fooled by a single generic string that happens to appear elsewhere. */
static const char *const VDBE_NEEDLES[] = {
    "FOREIGN KEY constraint failed",
    "statement aborts at %d",
    "abort due to ROLLBACK",
    "cannot open savepoint - SQL statements in progress",
    "cannot commit transaction - SQL statements in progress",
    "cannot rollback - no transaction is active",
    "too many levels of trigger recursion",
};
#define N_VDBE_NEEDLES (sizeof(VDBE_NEEDLES) / sizeof(VDBE_NEEDLES[0]))
/* Minimum distinct strings that must be xref'd (C) or merely present (modernc).
 * C builds xref ~all of them; modernc xrefs zero; a non-SQLite binary may share
 * at most an accidental string or two -- 3 cleanly separates the three cases. */
#define FLAVOR_THRESH 3

/* Find needle in [buf, buf+n); return its offset or (size_t)-1. */
static size_t mem_find(const unsigned char *buf, size_t n,
                       const char *needle, size_t needle_len) {
  if (needle_len == 0 || needle_len > n)
    return (size_t)-1;
  for (size_t i = 0; i + needle_len <= n; i++)
    if (memcmp(buf + i, needle, needle_len) == 0)
      return i;
  return (size_t)-1;
}

/* Classify how SQLite is linked, to decide hookability. Uses libelf to locate
 * .text/.rodata, then for each VDBE error string checks whether it is present in
 * .rodata and whether machine code references it via adrp+add/ldr:
 *   >= THRESH strings referenced -> C       (hookable)
 *   >= THRESH present, none/few xref'd -> MODERNC (pure-Go, not hookable)
 *   fewer than THRESH present    -> NONE */
static enum sqlite_flavor classify_flavor(const char *path) {
  enum sqlite_flavor flavor = SQLITE_FLAVOR_NONE;

  if (elf_version(EV_CURRENT) == EV_NONE)
    return SQLITE_FLAVOR_NONE;
  int fd = open(path, O_RDONLY);
  if (fd < 0)
    return SQLITE_FLAVOR_NONE;
  struct stat st;
  if (fstat(fd, &st) < 0 || st.st_size == 0) {
    close(fd);
    return SQLITE_FLAVOR_NONE;
  }
  unsigned char *m = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (m == MAP_FAILED)
    return SQLITE_FLAVOR_NONE;

  Elf *elf = elf_begin(open(path, O_RDONLY), ELF_C_READ, NULL);
  if (!elf) {
    munmap(m, st.st_size);
    return SQLITE_FLAVOR_NONE;
  }

  size_t shstrndx;
  GElf_Addr text_va = 0, ro_va = 0;
  size_t text_off = 0, text_sz = 0, ro_off = 0, ro_sz = 0;
  if (elf_getshdrstrndx(elf, &shstrndx) == 0) {
    Elf_Scn *scn = NULL;
    while ((scn = elf_nextscn(elf, scn)) != NULL) {
      GElf_Shdr sh;
      if (gelf_getshdr(scn, &sh) == NULL)
        continue;
      const char *nm = elf_strptr(elf, shstrndx, sh.sh_name);
      if (!nm)
        continue;
      if (strcmp(nm, ".text") == 0) {
        text_va = sh.sh_addr; text_off = sh.sh_offset; text_sz = sh.sh_size;
      } else if (strcmp(nm, ".rodata") == 0) {
        ro_va = sh.sh_addr; ro_off = sh.sh_offset; ro_sz = sh.sh_size;
      }
    }
  }
  elf_end(elf);

  if (ro_sz && text_sz && ro_off + ro_sz <= (size_t)st.st_size &&
      text_off + text_sz <= (size_t)st.st_size) {
    const unsigned char *ro = m + ro_off;
    const unsigned char *text = m + text_off;
    int present = 0, xrefd = 0;
    for (size_t k = 0; k < N_VDBE_NEEDLES; k++) {
      size_t nlen = strlen(VDBE_NEEDLES[k]);
      size_t pos = mem_find(ro, ro_sz, VDBE_NEEDLES[k], nlen);
      if (pos == (size_t)-1)
        continue;
      present++;
      if (text_has_adrp_xref(text, text_sz, text_va, ro_va + pos))
        xrefd++;
    }
    if (xrefd >= FLAVOR_THRESH)
      flavor = SQLITE_FLAVOR_C;
    else if (present >= FLAVOR_THRESH)
      flavor = SQLITE_FLAVOR_MODERNC;
  }

  munmap(m, st.st_size);
  return flavor;
}

int detect_sqlite_version(const char *path, const char *manifest,
                          struct sqlite_version *v) {
  memset(v, 0, sizeof(*v));
  v->number = -1;

  if (elf_version(EV_CURRENT) == EV_NONE)
    return -1;
  int fd = open(path, O_RDONLY);
  if (fd < 0) {
    perror("open");
    return -1;
  }
  Elf *elf = elf_begin(fd, ELF_C_READ, NULL);
  if (!elf) {
    close(fd);
    return -1;
  }

  /* Tier 1: symbols. The sqlite3_version data symbol gives the version triple;
   * a defined sqlite3_step function symbol means libbpf can attach by name (no
   * offset resolution needed). */
  GElf_Addr addr;
  GElf_Word shndx;
  int version_symbol = 0;
  if (find_version_symbol(elf, &addr, &shndx) == 0) {
    char tmp[16];
    if (read_string_at_vaddr(elf, addr, shndx, tmp, sizeof(tmp)) == 0 &&
        parse_triple(tmp, &v->number) == 0) {
      strncpy(v->triple, tmp, sizeof(v->triple));
      version_symbol = 1;
    }
  }
  int step_symbol = has_step_symbol(elf);

  elf_end(elf);
  close(fd);

  /* Tier 2: SOURCE_ID scan (always; fills source_id) */
  scan_rodata(path, v);

  /* Tier 3: resolve the version number from the SOURCE_ID via the build
   * manifest, the reliable path for a stripped static binary with no version
   * symbol. Only when tier 1 didn't already yield a number from the symbol. */
  if (v->number < 0 && v->source_id[0] && manifest) {
    int n = lookup_source_id_version(manifest, v->source_id);
    if (n >= 0) {
      v->number = n;
      if (!v->triple[0])
        snprintf(v->triple, sizeof(v->triple), "%d.%d.%d", n / 1000000,
                 (n / 1000) % 1000, n % 1000);
    }
  }

  /* Classify the linkage so the caller knows whether a C uprobe can attach. An
   * exported sqlite3_version/sqlite3_step symbol (tier 1) proves real C SQLite,
   * so trust it. Otherwise use the machine-code-xref discriminator: the version
   * triple and SOURCE_ID strings alone do NOT prove C -- modernc.org/sqlite
   * embeds them too, since it transpiles the same source. */
  if (version_symbol || step_symbol)
    v->flavor = SQLITE_FLAVOR_C;
  else
    v->flavor = classify_flavor(path);

  /* Resolve sqlite3_step's file offset automatically for a stripped C build
   * with no exported symbol. No external table of known binaries is needed: the
   * structural resolver recovers the offset from the binary itself. The top
   * candidate is sqlite3_step when the opcode interpreter is inlined into it
   * (the common case for stripped static embedders). step_offset stays 0 when a
   * symbol is present (libbpf resolves by name) or for non-C flavors. */
  if (v->flavor == SQLITE_FLAVOR_C && !step_symbol) {
    unsigned long cands[RESOLVE_MAX_CANDIDATES];
    int n = resolve_step_offsets(path, cands);
    if (n > 0)
      v->step_offset = cands[0];
  }

  return (v->number >= 0 || v->source_id[0]) ? 0 : -1;
}

#ifdef DETECT_MAIN
int main(int argc, char **argv) {
  const char *manifest = NULL;
  int first = 1;
  if (argc >= 3 && strcmp(argv[1], "--manifest") == 0) {
    manifest = argv[2];
    first = 3;
  }
  if (argc < first + 1) {
    fprintf(stderr,
            "usage: %s [--manifest sqlite-sources.tsv] "
            "<path-to-libsqlite3.so-or-binary>...\n",
            argv[0]);
    return 2;
  }
  for (int i = first; i < argc; i++) {
    struct sqlite_version v;
    printf("%s:\n", argv[i]);
    if (detect_sqlite_version(argv[i], manifest, &v) != 0) {
      printf("  no sqlite version found\n");
      continue;
    }
    if (v.number >= 0)
      printf("  version: %s (%d)\n", v.triple[0] ? v.triple : "?", v.number);
    else
      printf("  version: unknown triple\n");
    if (v.source_id[0])
      printf("  source_id: %s\n", v.source_id);
    if (v.step_offset)
      printf("  step_offset: 0x%lx\n", v.step_offset);
    printf("  flavor: %s%s\n", sqlite_flavor_name(v.flavor),
           v.flavor == SQLITE_FLAVOR_MODERNC ? " (not hookable by C uprobe)" : "");
  }
  return 0;
}
#endif
