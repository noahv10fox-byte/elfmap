# elfmap

[![CI](https://github.com/noahv10fox-byte/elfmap/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/elfmap/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.1.0_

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
- **Canary**: presence of the `__stack_chk_fail` symbol.
- **Warnings**: writable+executable segments or sections, executable stack,
  missing GNU_STACK, filesz larger than memsz, segments/sections beyond EOF,
  entry point outside executable load segments, `TEXTREL`, invalid section
  name table index, invalid symbol/string table links, shared-object ET_DYN
  without a PIE marker.

## Limits

- `elfmap` is a static, read-only parser. It does not disassemble code, run
  the binary, resolve relocations, or inspect runtime memory.
- Extended numbering (`PN_XNUM` and `SHN_XINDEX`) is not supported. ELF files
  that use it may be rejected or reported with a warning.
- Symbol-based results (`canary`, imports, symbol lists) need section headers
  and string/symbol tables. A binary with section headers removed still gets
  header, segment and limited dynamic information, but its imports, canary
  and symbols are reported as missing rather than guessed.
- Canary detection is a symbol heuristic. Stripped binaries with no
  `__stack_chk_fail` symbol produce `canary: no`, which is not proof that
  stack protection was absent at build time.
- Protection results are derived from ELF metadata, not from a running
  kernel. RELRO, PIE and NX behavior also depends on the loader and system
  configuration.
- Warnings highlight unusual metadata. They are not proof of malicious code.
- Output includes every named symbol and import; large binaries produce long
  reports. Version 0.1.0 has no filtering options.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
