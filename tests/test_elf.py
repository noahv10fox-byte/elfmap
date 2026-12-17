from __future__ import annotations

import contextlib
import struct

import pytest
from elfgen import build_elf

from elfmap.analysis import analyze_elf
from elfmap.cli import main
from elfmap.elf import ELFError, parse_elf
from elfmap.report import render_text, report_to_dict


def _shoff(data: bytes, bits: int = 64, endian: str = "little") -> int:
    prefix = "<" if endian == "little" else ">"
    if bits == 64:
        return struct.unpack_from(prefix + "Q", data, 40)[0]
    return struct.unpack_from(prefix + "I", data, 32)[0]


def _shentsize(data: bytes, bits: int = 64, endian: str = "little") -> int:
    prefix = "<" if endian == "little" else ">"
    offset = 58 if bits == 64 else 46
    return struct.unpack_from(prefix + "H", data, offset)[0]


def _patch_section_field(
    data: bytes,
    index: int,
    field_offset: int,
    fmt: str,
    value: int,
    *,
    bits: int = 64,
    endian: str = "little",
) -> bytes:
    prefix = "<" if endian == "little" else ">"
    buf = bytearray(data)
    offset = _shoff(data, bits, endian) + index * _shentsize(data, bits, endian) + field_offset
    struct.pack_into(prefix + fmt, buf, offset, value)
    return bytes(buf)


def _patch_header_field(
    data: bytes, offset: int, fmt: str, value: int, endian: str = "little"
) -> bytes:
    buf = bytearray(data)
    struct.pack_into(("<" if endian == "little" else ">") + fmt, buf, offset, value)
    return bytes(buf)


def test_elf64_map_structure_and_protections() -> None:
    data = build_elf(bind_now=True, bind_now_kind="tag")
    image = parse_elf(data)
    analysis = analyze_elf(image)
    assert image.header.bits == 64
    assert image.header.endian == "little"
    assert image.header.type == 3
    assert image.header.machine == 62
    assert image.dynamic_imports == ("__stack_chk_fail", "puts")
    assert image.dynamic.needed == ("libc.so.6",)
    assert image.dynamic.soname == "libsample.so"
    assert image.dynamic.present is True
    assert [section.name for section in image.sections] == [
        "",
        ".text",
        ".dynstr",
        ".dynsym",
        ".strtab",
        ".symtab",
        ".dynamic",
        ".interp",
        ".bss",
        ".shstrtab",
    ]
    names = {symbol.name for symbol in image.symbols}
    assert {"main", "puts", "__stack_chk_fail"} <= names
    main_symbol = next(symbol for symbol in image.symbols if symbol.name == "main")
    assert main_symbol.section == ".text"
    assert main_symbol.dynamic is False
    assert main_symbol.value == 0x1000
    assert analysis.protections.relro == "full"
    assert analysis.protections.pie is True
    assert analysis.protections.pie_kind == "pie"
    assert analysis.protections.nx == "yes"
    assert analysis.protections.canary is True
    assert analysis.warnings == ()


@pytest.mark.parametrize("kind", ["tag", "flags", "flags_1"])
def test_bind_now_detection_styles(kind: str) -> None:
    data = build_elf(bind_now=True, bind_now_kind=kind)
    analysis = analyze_elf(parse_elf(data))
    assert analysis.protections.relro == "full"


def test_pie_flag_without_interp() -> None:
    image = parse_elf(build_elf(interp=False, pie_flag=True))
    analysis = analyze_elf(image)
    assert analysis.protections.pie_kind == "pie"
    assert analysis.warnings == ()


def test_partial_relro_and_no_canary() -> None:
    data = build_elf(imports=("puts",), bind_now=False)
    analysis = analyze_elf(parse_elf(data))
    assert analysis.protections.relro == "partial"
    assert analysis.protections.canary is False
    assert analysis.warnings == ()


def test_executable_non_pie_and_missing_stack() -> None:
    data = build_elf(
        e_type=2,
        relro=False,
        gnu_stack=False,
        imports=("puts",),
        entry_outside=False,
    )
    analysis = analyze_elf(parse_elf(data))
    assert analysis.protections.relro == "none"
    assert analysis.protections.pie is False
    assert analysis.protections.pie_kind == "exec"
    assert analysis.protections.nx == "unknown"
    assert analysis.protections.canary is False
    assert any("GNU_STACK segment is missing" in warning for warning in analysis.warnings)


def test_shared_object_warning() -> None:
    image = parse_elf(build_elf(interp=False, pie_flag=False))
    analysis = analyze_elf(image)
    assert analysis.protections.pie is True
    assert analysis.protections.pie_kind == "shared"
    assert any("shared object" in warning for warning in analysis.warnings)


def test_oddities_warnings() -> None:
    data = build_elf(
        stack_exec=True,
        rwx_section=True,
        rwx_segment=True,
        textrel=True,
        entry_outside=True,
        gnu_stack=True,
    )
    analysis = analyze_elf(parse_elf(data))
    warnings = "\n".join(analysis.warnings)
    assert analysis.protections.nx == "no"
    assert "executable stack" in warnings
    assert "writable and executable PT_LOAD" in warnings
    assert "writable and executable section '.text'" in warnings
    assert "outside executable PT_LOAD" in warnings
    assert "TEXTREL" in warnings


def test_relocatable_type_has_no_pie() -> None:
    data = build_elf(e_type=1, entry=0, gnu_stack=True)
    analysis = analyze_elf(parse_elf(data))
    assert analysis.protections.pie_kind == "rel"
    assert analysis.protections.pie is False
    assert analysis.protections.nx == "yes"


def test_sectionless_dynamic_fallback() -> None:
    data = build_elf(sectionless=True, bind_now=True, bind_now_kind="flags")
    image = parse_elf(data)
    analysis = analyze_elf(image)
    assert image.sections == ()
    assert image.symbols == ()
    assert image.dynamic_imports == ()
    assert image.dynamic.needed == ("libc.so.6",)
    assert analysis.protections.relro == "full"
    assert analysis.protections.canary is False
    assert any("section header table is missing" in warning for warning in analysis.warnings)


def test_elf32_big_endian() -> None:
    data = build_elf(
        bits=32,
        endian="big",
        machine=40,
        imports=("system", "__stack_chk_fail"),
        bind_now=True,
        bind_now_kind="flags",
        needed=("libc.so.6", "liblog.so"),
    )
    image = parse_elf(data)
    analysis = analyze_elf(image)
    assert image.header.bits == 32
    assert image.header.endian == "big"
    assert image.header.machine == 40
    assert image.dynamic_imports == ("__stack_chk_fail", "system")
    assert image.dynamic.needed == ("libc.so.6", "liblog.so")
    assert analysis.protections.relro == "full"
    assert analysis.protections.canary is True
    assert analysis.warnings == ()


def test_section_beyond_eof_warning_and_nobits_ignored() -> None:
    data = build_elf()
    mutated = _patch_section_field(data, 1, 32, "Q", 0x100000)
    analysis = analyze_elf(parse_elf(mutated))
    warnings = "\n".join(analysis.warnings)
    assert "section '.text' extends beyond end of file" in warnings
    assert ".bss" not in warnings


def test_invalid_symbol_table_warnings() -> None:
    data = build_elf()
    # .dynsym is section 3: link at offset 40, entsize at offset 56.
    bad_entsize = _patch_section_field(data, 3, 56, "Q", 4)
    warnings = analyze_elf(parse_elf(bad_entsize)).warnings
    assert any("invalid entry size" in warning for warning in warnings)

    bad_link = _patch_section_field(data, 3, 40, "I", 99)
    warnings = analyze_elf(parse_elf(bad_link)).warnings
    assert any("invalid string table link" in warning for warning in warnings)

    wrong_link = _patch_section_field(data, 3, 40, "I", 1)
    warnings = analyze_elf(parse_elf(wrong_link)).warnings
    assert any("does not link to a string table" in warning for warning in warnings)

    huge_size = _patch_section_field(data, 3, 32, "Q", 0x100000)
    warnings = analyze_elf(parse_elf(huge_size)).warnings
    assert any("extends beyond end of file" in warning for warning in warnings)


def test_invalid_shstrndx_and_extended_numbering() -> None:
    data = build_elf(shstrndx_override=99)
    analysis = analyze_elf(parse_elf(data))
    warnings = "\n".join(analysis.warnings)
    assert "section name string table index 99 is out of range" in warnings
    assert "section name string table index is invalid" in warnings


def test_extended_section_and_program_numbering() -> None:
    data = build_elf()
    # e_shnum=0, e_shstrndx=SHN_XINDEX(0xffff), e_phnum=PN_XNUM(0xffff).
    extended = _patch_header_field(data, 60, "H", 0)
    extended = _patch_header_field(extended, 62, "H", 0xFFFF)
    extended = _patch_header_field(extended, 56, "H", 0xFFFF)
    # Section 0 carries the real counts: sh_size=10, sh_link=9, sh_info=phnum.
    original_phnum = struct.unpack_from("<H", data, 56)[0]
    extended = _patch_section_field(extended, 0, 32, "Q", 10)
    extended = _patch_section_field(extended, 0, 40, "I", 9)
    extended = _patch_section_field(extended, 0, 44, "I", original_phnum)
    image = parse_elf(extended)
    assert image.header.shnum == 10
    assert image.header.shstrndx == 9
    assert image.header.phnum == original_phnum
    assert [section.name for section in image.sections] == [
        "",
        ".text",
        ".dynstr",
        ".dynsym",
        ".strtab",
        ".symtab",
        ".dynamic",
        ".interp",
        ".bss",
        ".shstrtab",
    ]
    assert len(image.segments) == original_phnum
    assert analyze_elf(image).warnings == ()


def test_extended_numbering_invalid_tables() -> None:
    data = build_elf()
    bad_shnum = _patch_header_field(data, 60, "H", 0)
    bad_shnum = _patch_section_field(bad_shnum, 0, 32, "Q", 0xFFFF)
    with pytest.raises(ELFError, match="section header table extends"):
        parse_elf(bad_shnum)
    bad_shstr = _patch_header_field(data, 62, "H", 0xFFFF)
    bad_shstr = _patch_section_field(bad_shstr, 0, 40, "I", 0xFFFF)
    image = parse_elf(bad_shstr)
    assert any("out of range" in warning for warning in image.parse_warnings)


def test_fortify_rpath_overlap_and_congruence() -> None:
    from dataclasses import replace

    fortified = build_elf(imports=("puts", "__memcpy_chk", "__printf_chk"))
    analysis = analyze_elf(parse_elf(fortified))
    assert analysis.protections.canary is False
    assert analysis.protections.fortify is True
    default = analyze_elf(parse_elf(build_elf()))
    assert default.protections.fortify is False

    image = parse_elf(build_elf())
    with_rpath = replace(
        image,
        dynamic=replace(image.dynamic, rpath="/opt/old/lib"),
        symbols=image.symbols + image.symbols,
    )
    analysis_rpath = analyze_elf(with_rpath)
    assert any(
        "dynamic RPATH is set: /opt/old/lib" in warning for warning in analysis_rpath.warnings
    )

    loads = [segment for segment in image.segments if segment.type == 1]
    assert loads
    shifted_offset = replace(loads[0], offset=loads[0].offset + 1)
    segments = tuple(
        shifted_offset if segment is loads[0] else segment for segment in image.segments
    )
    assert any(
        "congruence mismatch" in warning
        for warning in analyze_elf(replace(image, segments=segments)).warnings
    )
    overlapping = replace(loads[0], vaddr=loads[0].vaddr + 0x10)
    segments = image.segments + (overlapping,)
    assert any(
        "overlap in memory" in warning
        for warning in analyze_elf(replace(image, segments=segments)).warnings
    )


def test_cli_directory_stdin_strict_and_errors(
    tmp_path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import io
    import json
    import sys

    binary_dir = tmp_path / "elfs"
    nested = binary_dir / "nested"
    nested.mkdir(parents=True)
    (binary_dir / "good.elf").write_bytes(build_elf())
    (nested / "warn.elf").write_bytes(build_elf(rwx_segment=True))
    (binary_dir / "notes.txt").write_text("ignore", encoding="utf-8")

    assert main([str(binary_dir)]) == 0
    out = capsys.readouterr().out
    assert "== " in out and "good.elf" in out and "warn.elf" in out
    assert "notes.txt" not in out
    assert "total files: 2, total warnings:" in out

    assert main([str(binary_dir), "--strict"]) == 1
    capsys.readouterr()
    assert main([str(binary_dir / "nested"), "--strict"]) == 1
    capsys.readouterr()

    assert main([str(binary_dir), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["file_count"] == 2
    assert data["warning_count"] >= 1
    assert len(data["files"]) == 2

    bad = tmp_path / "bad.bin"
    bad.write_bytes(b"not an elf")
    assert main([str(binary_dir / "good.elf"), str(bad)]) == 1
    captured = capsys.readouterr()
    assert "good.elf" in captured.out
    assert "bad.bin" in captured.err
    assert main([str(binary_dir)]) == 0
    capsys.readouterr()

    empty = tmp_path / "empty"
    empty.mkdir()
    assert main([str(empty)]) == 1
    assert "contains no ELF files" in capsys.readouterr().err

    monkeypatch.setattr(
        sys,
        "stdin",
        type("FakeStdin", (), {"buffer": io.BytesIO(build_elf())})(),
    )
    assert main(["-", "--json"]) == 0
    stdin_data = json.loads(capsys.readouterr().out)
    assert stdin_data["header"]["class"] == "ELF64"


def test_fuzz_mutated_elf_never_crashes() -> None:
    import random

    good = bytearray(build_elf())
    rng = random.Random(31337)
    for _ in range(250):
        mutated = bytearray(good)
        for _ in range(rng.randint(1, 5)):
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        try:
            image = parse_elf(bytes(mutated))
            analyze_elf(image)
        except ELFError:
            continue
        assert image.header.bits in (32, 64)
    for size in range(0, 80):
        with contextlib.suppress(ELFError):
            parse_elf(bytes(good[:size]))


def test_parser_errors() -> None:
    with pytest.raises(ELFError, match="too small"):
        parse_elf(b"\x7fELF")
    with pytest.raises(ELFError, match="bad magic"):
        parse_elf(b"not an elf file at all")
    good = build_elf()
    with pytest.raises(ELFError, match="unsupported ELF class"):
        parse_elf(_patch_header_field(good, 4, "B", 7))
    with pytest.raises(ELFError, match="unsupported ELF data encoding"):
        parse_elf(_patch_header_field(good, 5, "B", 3))
    with pytest.raises(ELFError, match="truncated inside the ELF header"):
        parse_elf(good[:20])
    with pytest.raises(ELFError, match="program header entry size"):
        parse_elf(_patch_header_field(good, 54, "H", 8))
    with pytest.raises(ELFError, match="program header table extends"):
        parse_elf(_patch_header_field(good, 32, "Q", 0x100000))
    with pytest.raises(ELFError, match="section header entry size"):
        parse_elf(_patch_header_field(good, 58, "H", 8))
    with pytest.raises(ELFError, match="section header table extends"):
        parse_elf(_patch_header_field(good, 40, "Q", 0x100000))


def test_report_dict_and_text() -> None:
    data = build_elf()
    image = parse_elf(data)
    report = report_to_dict(image, analyze_elf(image))
    assert report["header"]["class"] == "ELF64"
    assert report["header"]["type"] == "DYN"
    assert report["header"]["machine"] == "x86-64"
    assert report["protections"]["relro"] == "partial"
    assert report["protections"]["pie"] is True
    assert report["dynamic_imports"] == ["__stack_chk_fail", "puts"]
    assert report["warnings"] == []
    assert report["segments"][0]["type"] == "LOAD"
    assert report["sections"][1]["name"] == ".text"
    text = render_text("sample", report)
    assert "file: sample" in text
    assert "Protections" in text
    assert "relro: partial" in text
    assert "Dynamic imports (2)" in text
    assert "Warnings (0)" in text
    assert "none" in text


def test_cli_human_json_and_errors(tmp_path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "sample.elf"
    path.write_bytes(build_elf())
    assert main([str(path)]) == 0
    out = capsys.readouterr().out
    assert "ELF header" in out
    assert "Sections (10)" in out
    assert "canary: yes" in out
    assert "fortify: no" in out

    assert main([str(path), "--json"]) == 0
    import json

    report = json.loads(capsys.readouterr().out)
    assert report["header"]["class"] == "ELF64"
    assert report["protections"]["nx"] == "yes"

    missing = tmp_path / "missing.elf"
    assert main([str(missing)]) == 1
    assert "cannot read" in capsys.readouterr().err

    bad = tmp_path / "bad.elf"
    bad.write_bytes(b"not elf")
    assert main([str(bad)]) == 1
    assert "error:" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "elfmap 0.2.0"
