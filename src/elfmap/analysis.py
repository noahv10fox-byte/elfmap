"""Protection checks and anomaly warnings derived from a parsed ELF image."""

from __future__ import annotations

from dataclasses import dataclass

from .elf import (
    DF_1_PIE,
    ET_DYN,
    ET_EXEC,
    ET_REL,
    PF_W,
    PF_X,
    PT_GNU_RELRO,
    PT_GNU_STACK,
    PT_INTERP,
    PT_LOAD,
    SHF_EXECINSTR,
    SHF_WRITE,
    SHT_NOBITS,
    ELFImage,
)


@dataclass(frozen=True)
class Protections:
    relro: str
    pie: bool
    pie_kind: str
    nx: str
    canary: bool
    fortify: bool = False
    ibt: bool = False
    shstk: bool = False


@dataclass(frozen=True)
class Analysis:
    protections: Protections
    warnings: tuple[str, ...]


def analyze_elf(image: ELFImage) -> Analysis:
    """Compute RELRO, PIE, NX and canary status and collect odd findings."""

    header = image.header
    warnings: list[str] = list(image.parse_warnings)

    has_relro = any(segment.type == PT_GNU_RELRO for segment in image.segments)
    relro = ("full" if image.dynamic.bind_now else "partial") if has_relro else "none"

    if header.type == ET_DYN:
        has_interp = any(segment.type == PT_INTERP for segment in image.segments)
        is_pie_flag = bool(image.dynamic.flags_1 & DF_1_PIE)
        pie_kind = "pie" if has_interp or is_pie_flag else "shared"
        pie = True
    elif header.type == ET_EXEC:
        pie_kind = "exec"
        pie = False
    elif header.type == ET_REL:
        pie_kind = "rel"
        pie = False
    else:
        pie_kind = "other"
        pie = False

    stack_segments = [segment for segment in image.segments if segment.type == PT_GNU_STACK]
    if not stack_segments:
        nx = "unknown"
        warnings.append("GNU_STACK segment is missing; NX cannot be confirmed")
    elif any(segment.flags & PF_X for segment in stack_segments):
        nx = "no"
        warnings.append("GNU_STACK segment requests an executable stack")
    else:
        nx = "yes"

    canary_symbols = {
        "__stack_chk_fail",
        "__stack_chk_fail_local",
        "__stack_chk_guard",
    }
    canary = any(symbol.name in canary_symbols for symbol in image.symbols)
    fortify = any(
        symbol.name.endswith("_chk") and not symbol.name.startswith("__stack_chk")
        for symbol in image.symbols
    )

    props = dict(image.gnu_properties)
    x86 = image.header.machine in (3, 62)
    feature_word = props.get(0xC0000002 if x86 else 0xC0000000, 0)
    ibt = bool(feature_word & 0x1)
    shstk = bool(feature_word & (0x2 if x86 else 0x2))

    load_ranges: list[tuple[int, int, int]] = []
    for segment in image.segments:
        if segment.type != PT_LOAD:
            continue
        if segment.memsz > 0:
            load_ranges.append((segment.vaddr, segment.vaddr + segment.memsz, segment.offset))
        if (
            segment.align > 1
            and segment.align & (segment.align - 1) == 0
            and (segment.vaddr % segment.align) != (segment.offset % segment.align)
        ):
            warnings.append(
                f"PT_LOAD at offset 0x{segment.offset:x} has a vaddr/offset "
                f"congruence mismatch for align 0x{segment.align:x}"
            )
        if (segment.flags & PF_W) and (segment.flags & PF_X):
            warnings.append(
                "writable and executable PT_LOAD segment at offset "
                f"0x{segment.offset:x} (vaddr 0x{segment.vaddr:x})"
            )
        if segment.filesz > segment.memsz:
            warnings.append(f"PT_LOAD at offset 0x{segment.offset:x} has filesz larger than memsz")
        if segment.filesz > 0 and segment.offset + segment.filesz > image.file_size:
            warnings.append(f"PT_LOAD at offset 0x{segment.offset:x} extends beyond end of file")

    if not image.sections:
        warnings.append("section header table is missing or empty")
    else:
        if header.shstrndx == 0 or header.shstrndx >= len(image.sections):
            warnings.append("section name string table index is invalid")
        for section in image.sections:
            if (
                section.type != SHT_NOBITS
                and section.size > 0
                and section.offset + section.size > image.file_size
            ):
                label = section.name or f"section[{section.index}]"
                warnings.append(f"section {label!r} extends beyond end of file")
            if (section.flags & SHF_WRITE) and (section.flags & SHF_EXECINSTR):
                label = section.name or f"section[{section.index}]"
                warnings.append(f"writable and executable section {label!r}")

    if header.type in (ET_EXEC, ET_DYN) and header.entry != 0:
        executable_loads = [
            segment
            for segment in image.segments
            if segment.type == PT_LOAD and (segment.flags & PF_X)
        ]
        if not any(
            segment.vaddr <= header.entry < segment.vaddr + segment.memsz
            for segment in executable_loads
        ):
            warnings.append(
                f"entry point 0x{header.entry:x} is outside executable PT_LOAD segments"
            )

    ordered_ranges = sorted(load_ranges)
    for index in range(1, len(ordered_ranges)):
        prev_start, prev_end, prev_offset = ordered_ranges[index - 1]
        start, _end, current_offset = ordered_ranges[index]
        if start < prev_end:
            warnings.append(
                f"PT_LOAD segments at offset 0x{prev_offset:x} and 0x{current_offset:x} "
                "overlap in memory"
            )

    if image.dynamic.rpath:
        warnings.append(
            f"dynamic RPATH is set: {image.dynamic.rpath} (DT_RPATH is deprecated; prefer RUNPATH)"
        )
    if image.dynamic.textrel:
        warnings.append("dynamic section requests text relocations (TEXTREL)")
    if header.type == ET_DYN and pie_kind == "shared":
        warnings.append(
            "ET_DYN file has no PT_INTERP or DF_1_PIE; it looks like a shared "
            "object, not a PIE executable"
        )

    return Analysis(
        protections=Protections(
            relro=relro,
            pie=pie,
            pie_kind=pie_kind,
            nx=nx,
            canary=canary,
            fortify=fortify,
            ibt=ibt,
            shstk=shstk,
        ),
        warnings=tuple(warnings),
    )
