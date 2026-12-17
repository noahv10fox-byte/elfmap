"""JSON and human-readable rendering for an ELF map."""

from __future__ import annotations

from typing import Any

from .analysis import Analysis
from .elf import (
    PF_R,
    PF_W,
    PF_X,
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHF_WRITE,
    ELFImage,
)

TYPE_NAMES = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
MACHINE_NAMES = {
    3: "x86",
    20: "PowerPC",
    40: "ARM",
    62: "x86-64",
    183: "AArch64",
    243: "RISC-V",
}
SEGMENT_TYPE_NAMES = {
    0: "NULL",
    1: "LOAD",
    2: "DYNAMIC",
    3: "INTERP",
    4: "NOTE",
    6: "PHDR",
    7: "TLS",
    0x6474E550: "GNU_EH_FRAME",
    0x6474E551: "GNU_STACK",
    0x6474E552: "GNU_RELRO",
    0x6474E553: "GNU_PROPERTY",
}
SECTION_TYPE_NAMES = {
    0: "NULL",
    1: "PROGBITS",
    2: "SYMTAB",
    3: "STRTAB",
    4: "RELA",
    5: "HASH",
    6: "DYNAMIC",
    7: "NOTE",
    8: "NOBITS",
    9: "REL",
    11: "DYNSYM",
    14: "INIT_ARRAY",
    15: "FINI_ARRAY",
    16: "PREINIT_ARRAY",
    17: "GROUP",
    18: "SYMTAB_SHNDX",
    0x6FFFFFF6: "GNU_HASH",
    0x6FFFFFFD: "VERDEF",
    0x6FFFFFFE: "VERNEED",
    0x6FFFFFFF: "VERSYM",
}
SYMBOL_TYPE_NAMES = {
    0: "NOTYPE",
    1: "OBJECT",
    2: "FUNC",
    3: "SECTION",
    4: "FILE",
    6: "TLS",
    10: "IFUNC",
}
SYMBOL_BIND_NAMES = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK", 10: "LOOS"}
VISIBILITY_NAMES = {0: "DEFAULT", 1: "INTERNAL", 2: "HIDDEN", 3: "PROTECTED"}


def _named(mapping: dict[int, str], value: int) -> str:
    return mapping.get(value, f"UNKNOWN-0x{value:x}")


def _segment_flags(flags: int) -> str:
    letters = ""
    letters += "R" if flags & PF_R else ""
    letters += "W" if flags & PF_W else ""
    letters += "E" if flags & PF_X else ""
    return letters or "-"


def _section_flags(flags: int) -> str:
    letters = ""
    letters += "W" if flags & SHF_WRITE else ""
    letters += "A" if flags & SHF_ALLOC else ""
    letters += "X" if flags & SHF_EXECINSTR else ""
    return letters or "-"


def report_to_dict(image: ELFImage, analysis: Analysis) -> dict[str, Any]:
    header = image.header
    protections = analysis.protections
    return {
        "file_size": image.file_size,
        "header": {
            "class": f"ELF{header.bits}",
            "endian": header.endian,
            "osabi": header.osabi,
            "abi_version": header.abi_version,
            "type": _named(TYPE_NAMES, header.type),
            "type_value": header.type,
            "machine": _named(MACHINE_NAMES, header.machine),
            "machine_value": header.machine,
            "entry": header.entry,
            "flags": header.flags,
            "program_header_offset": header.phoff,
            "program_header_count": header.phnum,
            "section_header_offset": header.shoff,
            "section_header_count": header.shnum,
        },
        "segments": [
            {
                "type": _named(SEGMENT_TYPE_NAMES, segment.type),
                "type_value": segment.type,
                "flags": _segment_flags(segment.flags),
                "offset": segment.offset,
                "vaddr": segment.vaddr,
                "paddr": segment.paddr,
                "filesz": segment.filesz,
                "memsz": segment.memsz,
                "align": segment.align,
            }
            for segment in image.segments
        ],
        "sections": [
            {
                "index": section.index,
                "name": section.name,
                "type": _named(SECTION_TYPE_NAMES, section.type),
                "type_value": section.type,
                "flags": _section_flags(section.flags),
                "addr": section.addr,
                "offset": section.offset,
                "size": section.size,
                "link": section.link,
                "info": section.info,
                "addralign": section.addralign,
                "entsize": section.entsize,
            }
            for section in image.sections
        ],
        "symbols": [
            {
                "name": symbol.name,
                "value": symbol.value,
                "size": symbol.size,
                "type": _named(SYMBOL_TYPE_NAMES, symbol.type),
                "bind": _named(SYMBOL_BIND_NAMES, symbol.bind),
                "visibility": _named(VISIBILITY_NAMES, symbol.visibility),
                "shndx": symbol.shndx,
                "section": symbol.section,
                "dynamic": symbol.dynamic,
            }
            for symbol in image.symbols
        ],
        "dynamic_imports": list(image.dynamic_imports),
        "dynamic": {
            "present": image.dynamic.present,
            "needed": list(image.dynamic.needed),
            "soname": image.dynamic.soname,
            "rpath": image.dynamic.rpath,
            "runpath": image.dynamic.runpath,
            "bind_now": image.dynamic.bind_now,
            "textrel": image.dynamic.textrel,
        },
        "protections": {
            "relro": protections.relro,
            "pie": protections.pie,
            "pie_kind": protections.pie_kind,
            "nx": protections.nx,
            "canary": protections.canary,
            "fortify": protections.fortify,
        },
        "warnings": list(analysis.warnings),
    }


def render_text(path: str, report: dict[str, Any]) -> str:
    header = report["header"]
    protections = report["protections"]
    lines: list[str] = [
        f"file: {path}",
        f"size: {report['file_size']} bytes",
        "",
        "ELF header",
        f"  class: {header['class']}",
        f"  endian: {header['endian']}",
        f"  osabi: {header['osabi']}",
        f"  type: {header['type']} ({header['type_value']})",
        f"  machine: {header['machine']} ({header['machine_value']})",
        f"  entry: 0x{header['entry']:x}",
        f"  flags: 0x{header['flags']:x}",
        f"  program_headers: {header['program_header_count']} "
        f"(offset 0x{header['program_header_offset']:x})",
        f"  section_headers: {header['section_header_count']} "
        f"(offset 0x{header['section_header_offset']:x})",
        "",
        "Protections",
        f"  relro: {protections['relro']}",
        f"  pie: {'yes' if protections['pie'] else 'no'} ({protections['pie_kind']})",
        f"  nx: {protections['nx']}",
        f"  canary: {'yes' if protections['canary'] else 'no'}",
        f"  fortify: {'yes' if protections['fortify'] else 'no'}",
        "",
        f"Segments ({len(report['segments'])})",
    ]
    for index, segment in enumerate(report["segments"]):
        lines.append(
            f"  [{index:2d}] {segment['type']:<13} flags={segment['flags']:<3} "
            f"offset=0x{segment['offset']:08x} vaddr=0x{segment['vaddr']:08x} "
            f"filesz=0x{segment['filesz']:x} memsz=0x{segment['memsz']:x} "
            f"align=0x{segment['align']:x}"
        )
    lines.append("")
    lines.append(f"Sections ({len(report['sections'])})")
    for section in report["sections"]:
        lines.append(
            f"  [{section['index']:2d}] {section['name']:<18} {section['type']:<12} "
            f"flags={section['flags']:<3} addr=0x{section['addr']:08x} "
            f"offset=0x{section['offset']:08x} size=0x{section['size']:x}"
        )
    lines.append("")
    lines.append(f"Symbols ({len(report['symbols'])})")
    for symbol in report["symbols"]:
        table = "dynsym" if symbol["dynamic"] else "symtab"
        lines.append(
            f"  {symbol['name']:<28} {symbol['section']:<14} {symbol['type']:<8} "
            f"{symbol['bind']:<8} {symbol['visibility']:<9} {table:<6} "
            f"value=0x{symbol['value']:x} size=0x{symbol['size']:x}"
        )
    lines.append("")
    lines.append(f"Dynamic imports ({len(report['dynamic_imports'])})")
    if report["dynamic_imports"]:
        lines.extend(f"  {name}" for name in report["dynamic_imports"])
    else:
        lines.append("  none")
    lines.append("")
    lines.append(f"Needed libraries ({len(report['dynamic']['needed'])})")
    if report["dynamic"]["needed"]:
        lines.extend(f"  {name}" for name in report["dynamic"]["needed"])
    else:
        lines.append("  none")
    lines.append("")
    lines.append(f"Warnings ({len(report['warnings'])})")
    if report["warnings"]:
        lines.extend(f"  - {warning}" for warning in report["warnings"])
    else:
        lines.append("  none")
    return "\n".join(lines)
