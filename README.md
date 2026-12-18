# elfmap

[![CI](https://github.com/noahv10fox-byte/elfmap/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/elfmap/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.3.0_

`elfmap` reads an ELF binary and prints a static map: header, program segments,
sections, symbols, dynamic imports, needed libraries, RELRO/PIE/NX/canary
protections, and warnings about unusual or risky layout details. It is a
read-only analysis tool for triage, labs and authorized security review.

## Installation

```sh
python -m pip install -e .
elfmap --version
```

Development dependencies:

```sh
python -m pip install -e ".[dev]"
```

## Example

```sh
elfmap /bin/true
```

Real output excerpt from `/bin/true` (the sections, symbols and imports lists
are shortened here):

```text
file: /bin/true
size: 26936 bytes

ELF header
  class: ELF64
  endian: little
  osabi: 0
  type: DYN (3)
  machine: x86-64 (62)
  entry: 0x19f0
  flags: 0x0
  program_headers: 13 (offset 0x40)
  section_headers: 30 (offset 0x61b8)

Protections
  relro: full
  pie: yes (pie)
  nx: yes
  canary: yes
  fortify: yes

Segments (13)
  [ 0] PHDR          flags=R   offset=0x00000040 vaddr=0x00000040 filesz=0x2d8 memsz=0x2d8 align=0x8
  [ 1] INTERP        flags=R   offset=0x00000318 vaddr=0x00000318 filesz=0x1c memsz=0x1c align=0x1
  [ 2] LOAD          flags=R   offset=0x00000000 vaddr=0x00000000 filesz=0xfa8 memsz=0xfa8 align=0x1000
  [ 3] LOAD          flags=RE  offset=0x00001000 vaddr=0x00001000 filesz=0x2eb1 memsz=0x2eb1 align=0x1000
  ...
  [11] GNU_STACK     flags=RW  offset=0x00000000 vaddr=0x00000000 filesz=0x0 memsz=0x0 align=0x10
  [12] GNU_RELRO     flags=R   offset=0x00005c90 vaddr=0x00005c90 filesz=0x370 memsz=0x370 align=0x1

Sections (30)
  [ 0]                    NULL         flags=-   addr=0x00000000 offset=0x00000000 size=0x0
  [ 1] .interp            PROGBITS     flags=A   addr=0x00000318 offset=0x00000318 size=0x1c
  [ 2] .note.gnu.property NOTE         flags=A   addr=0x00000338 offset=0x00000338 size=0x30
  ...

Dynamic imports (...)
  ...
  strrchr
  textdomain

Needed libraries (1)
  libc.so.6

Warnings (0)
  none
```

Use `--json` for the complete structured map:

```sh
elfmap ./binary --json
```

The JSON document includes `file_size`, `header`, `segments`, `sections`,
`symbols`, `dynamic_imports`, `dynamic`, `protections` and `warnings`.

Batch and CI use:

```sh
elfmap build/*.so                      # multiple files: "== path" sections + totals
elfmap ./bin-dir                       # recursive scan, only files starting with \x7fELF
cat ./binary | elfmap - --json         # single-file JSON shape from stdin
elfmap ./binary --strict               # exit 1 when analysis warnings exist
elfmap ./bin-dir --json                # {"file_count": N, "warning_count": M, "files": [...]}
```

- An explicit file argument is always parsed, whatever its contents. A
  directory scans recursively for regular files whose first four bytes are
  `\x7fELF`; symlinks and non-ELF files are skipped.
- One input gives the 0.1 report shape. Multiple inputs or a directory give
  `file_count`, `warning_count` and `files`.
- Per-file errors are printed to stderr and remaining inputs are still
  processed. Exit code is 1 on any read or parse error, or with `--strict`
  when any processed ELF has warnings; else 0.

## What it checks

- **ELF header**: class (32/64), endianness, type, machine, entry point, table
  offsets and counts.
- **Segments**: type, flags, offsets, virtual addresses, file/memory sizes.
- **Sections**: names, types, flags, addresses, offsets, sizes, links.
- **Symbols**: defined symbols from `.symtab` and `.dynsym`.
- **Dynamic imports**: undefined symbols from `.dynsym`, sorted by name.
- **Needed libraries**: `DT_NEEDED` entries, plus soname/rpath/runpath when
  present.
- **RELRO**: `none`, `partial` (GNU_RELRO present) or `full` (RELRO plus
  `DT_BIND_NOW`, `DF_BIND_NOW` or `DF_1_NOW`).
- **PIE**: `ET_DYN` is reported as PIE; shared objects without `PT_INTERP` or
  `DF_1_PIE` are marked as `shared`.
- **NX**: based on the `PT_GNU_STACK` flags; missing segment gives `unknown`.
- **Canary**: presence of `__stack_chk_fail`, `__stack_chk_fail_local` or
  `__stack_chk_guard` in the symbol tables.
- **Fortify**: any symbol that ends in `_chk` other than the stack-check
  symbols (for example `__memcpy_chk`, `__printf_chk`).
- **Extended numbering**: `e_phnum == PN_XNUM`, `e_shnum == 0` with a section
  table, and `e_shstrndx == SHN_XINDEX` are resolved from section 0, as the
  ELF specification defines.
- **Warnings**: writable+executable segments or sections, executable stack,
  missing GNU_STACK, filesz larger than memsz, segments/sections beyond EOF,
  entry point outside executable load segments, `TEXTREL`, `DT_RPATH` set,
  PT_LOAD vaddr/offset congruence mismatch for power-of-two alignment,
  PT_LOAD segments that overlap in memory, invalid section name table index,
  invalid symbol/string table links, shared-object ET_DYN without a PIE
  marker.

## CET property parsing (0.3.0)

`elfmap` parses the `.note.gnu.property` note (or `PT_GNU_PROPERTY` segment) and
reports Intel CET for x86/x86-64 (`ibt` and `shstk`) and the equivalent AArch64
feature bits (`BTI` and `PAC`) in the `protections` object and text output:

```console
$ elfmap /bin/ls
...
protections:
  relro: full
  pie: yes (pie)
  nx: yes
  canary: yes
  fortify: yes
  ibt: yes
  shstk: yes
```

`parse_gnu_property_note(data, bits, endian)` is exported from `elfmap.elf` for
unit tests and tooling.

## Limits

- `elfmap` is a static, read-only parser. It does not disassemble code, run
  the binary, resolve relocations, or inspect runtime memory.
- Extended numbering is resolved for `PN_XNUM`, `e_shnum == 0` and
  `SHN_XINDEX` for the section-name table. Per-symbol `st_shndx == SHN_XINDEX`
  indexes into `SHT_SYMTAB_SHNDX` are not resolved; such symbols are reported
  under `section-0xffff` and their section name is wrong. `SHT_SYMTAB_SHNDX`
  sections are otherwise ignored.
- Symbol-based results (`canary`, `fortify`, imports, symbol lists) need
  section headers and string/symbol tables. A binary with section headers
  removed still gets header, segment and limited dynamic information, but its
  imports, canary, fortify and symbols are reported as missing rather than
  guessed.
- Canary and fortify detection are symbol heuristics. Stripped binaries with
  no relevant symbols produce `canary: no` or `fortify: no`, which is not
  proof that the protection was absent at build time. `fortify` only checks
  for `_chk` symbol names, not whether the fortified code path is reachable.
- `DT_RPATH` warnings and all other warnings come from headers alone; they
  can be caused by unusual but legitimate linkers or packers.
- Protection results are derived from ELF metadata, not from a running
  kernel. RELRO, PIE and NX behavior also depends on the loader and system
  configuration.
- Warnings highlight unusual metadata. They are not proof of malicious code.
- Output includes every named symbol and import; large binaries produce long
  reports. There are no filtering options yet.
- Reading a directory reads the first four bytes of every regular file to
  detect ELF files, then reads matching files fully into memory without a
  size limit. Non-ELF files in explicit arguments are reported as errors.

- - CET fields reflect only the GNU property note bits advertised by the file.
  `elfmap` does not verify that the kernel or CPU enforces IBT/SHSTK, and files
  without a property note report both as `false`.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
