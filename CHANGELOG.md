# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-17

### Added

- Parses `.note.gnu.property` notes (or `PT_GNU_PROPERTY`) for x86/x86-64
  IBT/SHSTK and AArch64 BTI/PAC, reported as `ibt` and `shstk`.
- Exported `parse_gnu_property_note(data, bits, endian)` with safe handling of
  truncated and malformed notes.
- New regression tests for note parsing, big-endian input and analysis output.

## [0.2.0] - 2026-12-17

### Added

- Extended ELF numbering: `PN_XNUM`, extended section counts from section 0
  when `e_shnum == 0`, and `SHN_XINDEX` for the section-name table index.
- `fortify` protection (`_chk` symbol heuristic) and broader canary symbol
  detection (`__stack_chk_fail_local`, `__stack_chk_guard`).
- New warnings: `DT_RPATH` set, PT_LOAD vaddr/offset congruence mismatch and
  PT_LOAD segments that overlap in memory.
- Multi-file and directory inspection (directory scan picks files starting
  with the ELF magic), stdin input with `-`, `--strict` exit code for
  warnings, and combined JSON output with `file_count`, `warning_count` and
  `files`.

### Changed

- Per-file errors no longer stop the run; exit code is 1 when any input fails
  or, with `--strict`, when any ELF has warnings.

### Tests

- Added tests for extended numbering, fortify detection, RPATH and segment
  layout warnings, multi-file/directory/stdin/strict runs and a 250-case
  mutated-ELF fuzz loop.

## [0.1.0] - 2026-12-16

### Added

- Bounds-checked ELF32/ELF64 little/big-endian parser: header, segments,
  sections, symbols, dynamic imports, needed libraries, RELRO/PIE/NX/canary
  analysis, warnings, text/JSON reports, tests, CI, release workflow and MIT
  license.
