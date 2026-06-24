#include "detect_version.h"
#include "build_db.h"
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

  munmap(m, st.st_size);
  return found;
}

int detect_sqlite_version(const char *path, struct sqlite_version *v) {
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

  /* Tier 1: symbol */
  GElf_Addr addr;
  GElf_Word shndx;
  if (find_version_symbol(elf, &addr, &shndx) == 0) {
    char tmp[16];
    if (read_string_at_vaddr(elf, addr, shndx, tmp, sizeof(tmp)) == 0 &&
        parse_triple(tmp, &v->number) == 0) {
      strncpy(v->triple, tmp, sizeof(v->triple));
    }
  }

  elf_end(elf);
  close(fd);

  /* Tier 2: SOURCE_ID scan (always; fills source_id, and triple if tier 1
   * missed) */
  scan_rodata(path, v);

  /* Tier 3: map the SOURCE_ID to a known build. This is the path stripped,
   * statically-linked embedders (fossil, language runtimes) take: tier 1 found
   * no sqlite3_version symbol so number is still -1, and SOURCE_ID alone does
   * not encode the version triple. The build DB supplies both the version
   * number (to select the BTF blob) and the sqlite3_step file offset (to attach
   * a uprobe without a symbol). */
  if (v->source_id[0]) {
    const struct build_entry *be = build_db_lookup(v->source_id);
    if (be) {
      if (v->number < 0)
        v->number = be->number;
      v->step_offset = be->step_offset;
    }
  }

  return (v->number >= 0 || v->source_id[0]) ? 0 : -1;
}

#ifdef DETECT_MAIN
int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "usage: %s <path-to-libsqlite3.so-or-binary>\n", argv[0]);
    return 2;
  }
  for (int i = 1; i < argc; i++) {
    struct sqlite_version v;
    printf("%s:\n", argv[i]);
    if (detect_sqlite_version(argv[i], &v) != 0) {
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
  }
  return 0;
}
#endif
