# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-16

### Added

- Pure-Python ELF32/ELF64 parser with little- and big-endian support.
- Human-readable map and `--json` output with header, segments, sections,
  symbols, dynamic imports and needed libraries.
- Protection checks for RELRO (`none`/`partial`/`full`), PIE/shared `ET_DYN`,
  NX and stack canary.
- Warnings for RWX segments/sections, executable or missing GNU_STACK,
  segments/sections beyond EOF, out-of-range entry points, TEXTREL, invalid
  string/symbol table links and sectionless files.
- Tests with synthetic ELF fixtures, CI, tag-driven release workflow and MIT
  license.
