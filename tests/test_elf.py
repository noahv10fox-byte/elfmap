from __future__ import annotations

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

    sectionless = _patch_header_field(build_elf(sectionless=True), 40, "Q", 64)
    analysis = analyze_elf(parse_elf(sectionless))
    assert any("extended section numbering" in warning for warning in analysis.warnings)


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
    assert capsys.readouterr().out.strip() == "elfmap 0.1.0"
