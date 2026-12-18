"""Small, bounds-checked ELF parser using only the Python standard library."""

from __future__ import annotations

import struct
from dataclasses import dataclass, replace

ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2

ET_REL = 1
ET_EXEC = 2
ET_DYN = 3

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_PROPERTY = 0x6474E553
GNU_PROPERTY_AARCH64_FEATURE_1_AND = 0xC0000000
GNU_PROPERTY_X86_FEATURE_1_AND = 0xC0000002
NT_GNU_PROPERTY_TYPE_0 = 5
PT_GNU_RELRO = 0x6474E552

PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_NOBITS = 8
SHT_DYNSYM = 11

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

SHN_UNDEF = 0
SHN_ABS = 0xFFF1
SHN_COMMON = 0xFFF2

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_SONAME = 14
DT_RPATH = 15
DT_TEXTREL = 22
DT_BIND_NOW = 24
DT_RUNPATH = 29
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB

DF_TEXTREL = 0x4
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000


class ELFError(ValueError):
    """Raised when the input is not a valid or supported ELF file."""


@dataclass(frozen=True)
class ElfHeader:
    elf_class: int
    endian: str
    osabi: int
    abi_version: int
    type: int
    machine: int
    entry: int
    phoff: int
    shoff: int
    flags: int
    ehsize: int
    phentsize: int
    phnum: int
    shentsize: int
    shnum: int
    shstrndx: int

    @property
    def bits(self) -> int:
        return 32 if self.elf_class == ELFCLASS32 else 64

    @property
    def word_size(self) -> int:
        return self.bits // 8


@dataclass(frozen=True)
class Segment:
    type: int
    flags: int
    offset: int
    vaddr: int
    paddr: int
    filesz: int
    memsz: int
    align: int


@dataclass(frozen=True)
class Section:
    index: int
    name: str
    type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    info: int
    addralign: int
    entsize: int


@dataclass(frozen=True)
class Symbol:
    name: str
    value: int
    size: int
    type: int
    bind: int
    visibility: int
    shndx: int
    section: str
    dynamic: bool


@dataclass(frozen=True)
class DynamicInfo:
    needed: tuple[str, ...] = ()
    soname: str | None = None
    rpath: str | None = None
    runpath: str | None = None
    textrel: bool = False
    bind_now: bool = False
    present: bool = False
    flags: int = 0
    flags_1: int = 0


@dataclass(frozen=True)
class ELFImage:
    file_size: int
    header: ElfHeader
    segments: tuple[Segment, ...]
    sections: tuple[Section, ...]
    symbols: tuple[Symbol, ...]
    dynamic_imports: tuple[str, ...]
    dynamic: DynamicInfo
    parse_warnings: tuple[str, ...] = ()
    gnu_properties: tuple[tuple[int, int], ...] = ()


def parse_gnu_property_note(data: bytes, bits: int, endian: str) -> tuple[tuple[int, int], ...]:
    """Parse a .note.gnu.property blob into (property_type, value) pairs."""

    prefix = _prefix(endian)
    word = 8 if bits == 64 else 4
    properties: list[tuple[int, int]] = []
    pos = 0
    while pos + 12 <= len(data):
        namesz, descsz, ntype = struct.unpack_from(prefix + "III", data, pos)
        pos += 12
        if namesz > len(data) - pos:
            break
        name = data[pos : pos + namesz].rstrip(b"\0")
        pos += (namesz + 3) & ~3
        if descsz > len(data) - pos:
            break
        desc = data[pos : pos + descsz]
        pos += (descsz + 3) & ~3
        if name != b"GNU" or ntype != NT_GNU_PROPERTY_TYPE_0:
            continue
        inner = 0
        while inner + 8 <= len(desc):
            ptype, datasz = struct.unpack_from(prefix + "II", desc, inner)
            inner += 8
            if datasz > len(desc) - inner:
                break
            pdata = desc[inner : inner + datasz]
            inner += (datasz + word - 1) // word * word
            if (
                ptype in (GNU_PROPERTY_X86_FEATURE_1_AND, GNU_PROPERTY_AARCH64_FEATURE_1_AND)
                and len(pdata) >= 4
            ):
                properties.append((ptype, struct.unpack_from(prefix + "I", pdata, 0)[0]))
    return tuple(properties)


def _prefix(endian: str) -> str:
    return "<" if endian == "little" else ">"


def _unpack(data: bytes, fmt: str, offset: int, endian: str, description: str) -> tuple[int, ...]:
    size = struct.calcsize(fmt)
    if offset < 0 or offset + size > len(data):
        raise ELFError(f"truncated {description} at offset 0x{offset:x}")
    try:
        values = struct.unpack_from(_prefix(endian) + fmt, data, offset)
    except struct.error as exc:  # pragma: no cover - guarded by the bounds check
        raise ELFError(f"cannot decode {description} at offset 0x{offset:x}") from exc
    return tuple(int(value) for value in values)


def _parse_header(data: bytes) -> ElfHeader:
    if len(data) < 16:
        raise ELFError("file is too small to contain an ELF identification header")
    if data[:4] != ELF_MAGIC:
        raise ELFError("not an ELF file (bad magic)")
    elf_class = data[4]
    if elf_class not in (ELFCLASS32, ELFCLASS64):
        raise ELFError(f"unsupported ELF class: {elf_class}")
    data_encoding = data[5]
    if data_encoding == ELFDATA2LSB:
        endian = "little"
    elif data_encoding == ELFDATA2MSB:
        endian = "big"
    else:
        raise ELFError(f"unsupported ELF data encoding: {data_encoding}")
    osabi = data[7]
    abi_version = data[8]
    header_size = 52 if elf_class == ELFCLASS32 else 64
    if len(data) < header_size:
        raise ELFError("file is truncated inside the ELF header")
    fmt = "HHIIIIIHHHHHH" if elf_class == ELFCLASS32 else "HHIQQQIHHHHHH"
    values = struct.unpack_from(_prefix(endian) + fmt, data, 16)
    (
        e_type,
        e_machine,
        _e_version,
        e_entry,
        e_phoff,
        e_shoff,
        e_flags,
        e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    ) = values
    return ElfHeader(
        elf_class=elf_class,
        endian=endian,
        osabi=osabi,
        abi_version=abi_version,
        type=e_type,
        machine=e_machine,
        entry=e_entry,
        phoff=e_phoff,
        shoff=e_shoff,
        flags=e_flags,
        ehsize=e_ehsize,
        phentsize=e_phentsize,
        phnum=e_phnum,
        shentsize=e_shentsize,
        shnum=e_shnum,
        shstrndx=e_shstrndx,
    )


def _parse_segments(data: bytes, header: ElfHeader) -> tuple[Segment, ...]:
    if header.phnum == 0:
        return ()
    expected_size = 32 if header.elf_class == ELFCLASS32 else 56
    if header.phentsize < expected_size:
        raise ELFError(
            f"program header entry size {header.phentsize} is smaller than {expected_size}"
        )
    table_end = header.phoff + header.phnum * header.phentsize
    if header.phoff > len(data) or table_end > len(data):
        raise ELFError("program header table extends beyond end of file")
    segments: list[Segment] = []
    for index in range(header.phnum):
        offset = header.phoff + index * header.phentsize
        if header.elf_class == ELFCLASS32:
            (
                p_type,
                p_offset,
                p_vaddr,
                p_paddr,
                p_filesz,
                p_memsz,
                p_flags,
                p_align,
            ) = _unpack(data, "IIIIIIII", offset, header.endian, "program header")
            segment = Segment(
                type=p_type,
                flags=p_flags,
                offset=p_offset,
                vaddr=p_vaddr,
                paddr=p_paddr,
                filesz=p_filesz,
                memsz=p_memsz,
                align=p_align,
            )
        else:
            (
                p_type,
                p_flags,
                p_offset,
                p_vaddr,
                p_paddr,
                p_filesz,
                p_memsz,
                p_align,
            ) = _unpack(data, "IIQQQQQQ", offset, header.endian, "program header")
            segment = Segment(
                type=p_type,
                flags=p_flags,
                offset=p_offset,
                vaddr=p_vaddr,
                paddr=p_paddr,
                filesz=p_filesz,
                memsz=p_memsz,
                align=p_align,
            )
        segments.append(segment)
    return tuple(segments)


def _raw_sections(
    data: bytes, header: ElfHeader
) -> list[tuple[int, int, int, int, int, int, int, int, int, int]]:
    if header.shnum == 0:
        return []
    if header.shoff == 0:
        raise ELFError("section header table offset is zero with a non-zero section count")
    expected_size = 40 if header.elf_class == ELFCLASS32 else 64
    if header.shentsize < expected_size:
        raise ELFError(
            f"section header entry size {header.shentsize} is smaller than {expected_size}"
        )
    table_end = header.shoff + header.shnum * header.shentsize
    if header.shoff > len(data) or table_end > len(data):
        raise ELFError("section header table extends beyond end of file")
    raw: list[tuple[int, int, int, int, int, int, int, int, int, int]] = []
    for index in range(header.shnum):
        offset = header.shoff + index * header.shentsize
        if header.elf_class == ELFCLASS32:
            fields = _unpack(data, "IIIIIIIIII", offset, header.endian, "section header")
        else:
            fields = _unpack(data, "IIQQQQIIQQ", offset, header.endian, "section header")
        raw.append(
            (
                fields[0],
                fields[1],
                fields[2],
                fields[3],
                fields[4],
                fields[5],
                fields[6],
                fields[7],
                fields[8],
                fields[9],
            )
        )
    return raw


def _section_bytes(data: bytes, raw: tuple[int, ...]) -> bytes:
    sh_type = raw[1]
    sh_offset = raw[4]
    sh_size = raw[5]
    if sh_type == SHT_NOBITS or sh_size == 0 or sh_offset >= len(data):
        return b""
    return data[sh_offset : min(len(data), sh_offset + sh_size)]


def _string_at(table: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(table):
        return ""
    end = table.find(b"\0", offset)
    if end == -1:
        end = len(table)
    return table[offset:end].decode("utf-8", errors="replace")


def _parse_sections(
    data: bytes,
    header: ElfHeader,
    raw: list[tuple[int, int, int, int, int, int, int, int, int, int]],
) -> tuple[tuple[Section, ...], tuple[str, ...]]:
    warnings: list[str] = []
    if not raw:
        return (), ()
    names_table = b""
    if 0 < header.shstrndx < len(raw):
        names_table = _section_bytes(data, raw[header.shstrndx])
    elif header.shstrndx != 0:
        warnings.append(f"section name string table index {header.shstrndx} is out of range")
    sections: list[Section] = []
    for index, fields in enumerate(raw):
        (
            sh_name,
            sh_type,
            sh_flags,
            sh_addr,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
            sh_addralign,
            sh_entsize,
        ) = fields
        name = _string_at(names_table, sh_name)
        sections.append(
            Section(
                index=index,
                name=name,
                type=sh_type,
                flags=sh_flags,
                addr=sh_addr,
                offset=sh_offset,
                size=sh_size,
                link=sh_link,
                info=sh_info,
                addralign=sh_addralign,
                entsize=sh_entsize,
            )
        )
    return tuple(sections), tuple(warnings)


def _symbol_section_name(shndx: int, sections: tuple[Section, ...]) -> str:
    if shndx == SHN_UNDEF:
        return "UND"
    if shndx == SHN_ABS:
        return "ABS"
    if shndx == SHN_COMMON:
        return "COM"
    if 0 <= shndx < len(sections):
        return sections[shndx].name or f"section[{shndx}]"
    return f"section-0x{shndx:x}"


def _parse_symbols(
    data: bytes, header: ElfHeader, sections: tuple[Section, ...], warnings: list[str]
) -> tuple[Symbol, ...]:
    symbols: list[Symbol] = []
    min_entry_size = 16 if header.elf_class == ELFCLASS32 else 24
    for section in sections:
        if section.type not in (SHT_SYMTAB, SHT_DYNSYM):
            continue
        entry_size = section.entsize or min_entry_size
        if entry_size < min_entry_size:
            warnings.append(f"symbol table {section.name!r} has invalid entry size {entry_size}")
            continue
        if not (0 <= section.link < len(sections)):
            warnings.append(
                f"symbol table {section.name!r} has invalid string table link {section.link}"
            )
            continue
        string_section = sections[section.link]
        if string_section.type != SHT_STRTAB:
            warnings.append(f"symbol table {section.name!r} does not link to a string table")
            continue
        if string_section.offset >= len(data):
            strtab = b""
        else:
            strtab = data[
                string_section.offset : min(len(data), string_section.offset + string_section.size)
            ]
        available = 0 if section.offset >= len(data) else len(data) - section.offset
        count = section.size // entry_size
        max_count = available // entry_size
        if count > max_count:
            warnings.append(f"symbol table {section.name!r} extends beyond end of file")
            count = max_count
        for index in range(count):
            offset = section.offset + index * entry_size
            if header.elf_class == ELFCLASS32:
                st_name, st_value, st_size, st_info, st_other, st_shndx = _unpack(
                    data, "IIIBBH", offset, header.endian, "symbol table entry"
                )
            else:
                st_name, st_info, st_other, st_shndx, st_value, st_size = _unpack(
                    data, "IBBHQQ", offset, header.endian, "symbol table entry"
                )
            name = _string_at(strtab, st_name)
            if not name:
                continue
            symbols.append(
                Symbol(
                    name=name,
                    value=st_value,
                    size=st_size,
                    type=st_info & 0xF,
                    bind=st_info >> 4,
                    visibility=st_other & 0x3,
                    shndx=st_shndx,
                    section=_symbol_section_name(st_shndx, sections),
                    dynamic=section.type == SHT_DYNSYM,
                )
            )
    return tuple(symbols)


def _vaddr_to_offset(address: int, segments: tuple[Segment, ...]) -> int | None:
    for segment in segments:
        if segment.type != PT_LOAD or segment.filesz == 0:
            continue
        if segment.vaddr <= address < segment.vaddr + segment.filesz:
            return segment.offset + (address - segment.vaddr)
    return None


def _parse_dynamic(
    data: bytes,
    header: ElfHeader,
    segments: tuple[Segment, ...],
    sections: tuple[Section, ...],
    warnings: list[str],
) -> DynamicInfo:
    dynamic_section = next((sec for sec in sections if sec.type == SHT_DYNAMIC), None)
    dynamic_segment = next((seg for seg in segments if seg.type == PT_DYNAMIC), None)
    if dynamic_section is None and dynamic_segment is None:
        return DynamicInfo()
    if dynamic_section is not None:
        table_offset = dynamic_section.offset
        table_size = dynamic_section.size
        linked = (
            sections[dynamic_section.link] if 0 <= dynamic_section.link < len(sections) else None
        )
        section_strtab: bytes | None = None
        if linked is not None and linked.type == SHT_STRTAB:
            section_strtab = (
                b""
                if linked.offset >= len(data)
                else data[linked.offset : min(len(data), linked.offset + linked.size)]
            )
        else:
            warnings.append("dynamic section has an invalid string table link")
    else:
        assert dynamic_segment is not None
        table_offset = dynamic_segment.offset
        table_size = dynamic_segment.filesz
        section_strtab = None

    entry_size = 8 if header.elf_class == ELFCLASS32 else 16
    available = 0 if table_offset >= len(data) else len(data) - table_offset
    count = table_size // entry_size
    max_count = available // entry_size
    if count > max_count:
        warnings.append("dynamic table extends beyond end of file")
        count = max_count
    tags: list[tuple[int, int]] = []
    fmt = "iI" if header.elf_class == ELFCLASS32 else "qQ"
    for index in range(count):
        tag, value = _unpack(
            data,
            fmt,
            table_offset + index * entry_size,
            header.endian,
            "dynamic entry",
        )
        if tag == DT_NULL:
            break
        tags.append((tag, value))

    flags = 0
    flags_1 = 0
    needed_offsets: list[int] = []
    string_offsets: dict[str, int] = {}
    strtab_vaddr: int | None = None
    strtab_size: int | None = None
    has_bind_now_tag = False
    has_textrel_tag = False
    for tag, value in tags:
        if tag == DT_NEEDED:
            needed_offsets.append(value)
        elif tag == DT_SONAME:
            string_offsets["soname"] = value
        elif tag == DT_RPATH:
            string_offsets["rpath"] = value
        elif tag == DT_RUNPATH:
            string_offsets["runpath"] = value
        elif tag == DT_STRTAB:
            strtab_vaddr = value
        elif tag == DT_STRSZ:
            strtab_size = value
        elif tag == DT_FLAGS:
            flags |= value
        elif tag == DT_FLAGS_1:
            flags_1 |= value
        elif tag == DT_BIND_NOW:
            has_bind_now_tag = True
        elif tag == DT_TEXTREL:
            has_textrel_tag = True

    strtab = section_strtab
    if strtab is None:
        strtab = b""
        if strtab_vaddr is not None:
            file_offset = _vaddr_to_offset(strtab_vaddr, segments)
            if file_offset is None or file_offset >= len(data):
                warnings.append("DT_STRTAB does not map to a file offset")
            else:
                size = strtab_size
                if size is None or file_offset + size > len(data):
                    size = len(data) - file_offset
                strtab = data[file_offset : file_offset + size]
        elif needed_offsets or string_offsets:
            warnings.append("DT_STRTAB is missing for dynamic strings")

    needed: list[str] = []
    for offset in needed_offsets:
        name = _string_at(strtab, offset)
        if not name:
            warnings.append(f"dynamic DT_NEEDED string offset 0x{offset:x} is invalid")
            name = f"<invalid-0x{offset:x}>"
        needed.append(name)

    def dynamic_string(key: str) -> str | None:
        offset = string_offsets.get(key)
        if offset is None:
            return None
        name = _string_at(strtab, offset)
        if not name:
            warnings.append(f"dynamic {key} string offset 0x{offset:x} is invalid")
            return None
        return name

    return DynamicInfo(
        needed=tuple(needed),
        soname=dynamic_string("soname"),
        rpath=dynamic_string("rpath"),
        runpath=dynamic_string("runpath"),
        textrel=has_textrel_tag or bool(flags & DF_TEXTREL),
        bind_now=has_bind_now_tag or bool(flags & DF_BIND_NOW) or bool(flags_1 & DF_1_NOW),
        present=True,
        flags=flags,
        flags_1=flags_1,
    )


def _resolve_extended_counts(data: bytes, header: ElfHeader) -> tuple[int, int, int]:
    """Resolve PN_XNUM, SHN_XINDEX and extended section counts from section 0."""

    phnum, shnum, shstrndx = header.phnum, header.shnum, header.shstrndx
    needs_section_zero = phnum == 0xFFFF or shstrndx == 0xFFFF or (shnum == 0 and header.shoff != 0)
    if not needs_section_zero:
        return phnum, shnum, shstrndx
    expected_size = 40 if header.elf_class == ELFCLASS32 else 64
    if header.shentsize < expected_size:
        raise ELFError(
            f"section header entry size {header.shentsize} is smaller than {expected_size}"
        )
    if header.shoff == 0 or header.shoff + header.shentsize > len(data):
        raise ELFError("section header table extends beyond end of file")
    fmt = "IIIIIIIIII" if header.elf_class == ELFCLASS32 else "IIQQQQIIQQ"
    fields = _unpack(data, fmt, header.shoff, header.endian, "section header")
    if shnum == 0:
        shnum = fields[5]
    if shstrndx == 0xFFFF:
        shstrndx = fields[6]
    if phnum == 0xFFFF:
        phnum = fields[7]
    return phnum, shnum, shstrndx


def parse_elf(data: bytes) -> ELFImage:
    """Parse ELF data and return a structured image."""

    header = _parse_header(data)
    phnum, shnum, shstrndx = _resolve_extended_counts(data, header)
    if (phnum, shnum, shstrndx) != (header.phnum, header.shnum, header.shstrndx):
        header = replace(header, phnum=phnum, shnum=shnum, shstrndx=shstrndx)
    segments = _parse_segments(data, header)
    raw_sections = _raw_sections(data, header)
    sections, section_warnings = _parse_sections(data, header, raw_sections)
    parse_warnings: list[str] = list(section_warnings)
    symbols = _parse_symbols(data, header, sections, parse_warnings)
    dynamic = _parse_dynamic(data, header, segments, sections, parse_warnings)
    property_bytes: bytes | None = None
    for segment in segments:
        if segment.type == PT_GNU_PROPERTY:
            property_bytes = data[segment.offset : segment.offset + segment.filesz]
            break
    if property_bytes is None:
        prop_section = next((sec for sec in sections if sec.name == ".note.gnu.property"), None)
        if prop_section is not None:
            property_bytes = data[prop_section.offset : prop_section.offset + prop_section.size]
    gnu_properties: tuple[tuple[int, int], ...] = ()
    if property_bytes:
        bits = 64 if header.elf_class == ELFCLASS64 else 32
        try:
            gnu_properties = parse_gnu_property_note(property_bytes, bits, header.endian)
        except (struct.error, ValueError):
            gnu_properties = ()
    imports = tuple(
        sorted({symbol.name for symbol in symbols if symbol.dynamic and symbol.shndx == SHN_UNDEF})
    )
    return ELFImage(
        file_size=len(data),
        header=header,
        segments=segments,
        sections=sections,
        symbols=symbols,
        dynamic_imports=imports,
        dynamic=dynamic,
        parse_warnings=tuple(parse_warnings),
        gnu_properties=gnu_properties,
    )
