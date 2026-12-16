"""Synthetic ELF builder used by the test suite."""

from __future__ import annotations

import struct

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_NOBITS = 8
SHT_DYNSYM = 11

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_SONAME = 14
DT_TEXTREL = 22
DT_BIND_NOW = 24
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB

DF_TEXTREL = 0x4
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000


def _align(value: int, alignment: int = 8) -> int:
    return (value + alignment - 1) // alignment * alignment


def _add_string(table: bytearray, text: str) -> int:
    offset = len(table)
    table.extend(text.encode("utf-8") + b"\0")
    return offset


def build_elf(
    *,
    bits: int = 64,
    endian: str = "little",
    e_type: int = 3,
    machine: int | None = None,
    entry: int | None = None,
    entry_outside: bool = False,
    gnu_stack: bool = True,
    stack_exec: bool = False,
    relro: bool = True,
    bind_now: bool = False,
    bind_now_kind: str = "flags",
    interp: bool = True,
    pie_flag: bool | None = None,
    needed: tuple[str, ...] = ("libc.so.6",),
    imports: tuple[str, ...] = ("puts", "__stack_chk_fail"),
    defined_symbols: tuple[str, ...] = ("main",),
    soname: str | None = "libsample.so",
    textrel: bool = False,
    rwx_section: bool = False,
    rwx_segment: bool = False,
    sectionless: bool = False,
    shstrndx_override: int | None = None,
) -> bytes:
    prefix = "<" if endian == "little" else ">"
    if bits not in (32, 64):
        raise ValueError("bits must be 32 or 64")
    if machine is None:
        machine = 62 if bits == 64 else 3
    word = bits // 8
    header_size = 64 if bits == 64 else 52
    ph_size = 56 if bits == 64 else 32
    sh_size = 64 if bits == 64 else 40
    sym_size = 24 if bits == 64 else 16
    dyn_entry_size = 16 if bits == 64 else 8
    if pie_flag is None:
        pie_flag = interp

    dynstr = bytearray(b"\0")
    needed_offsets = [_add_string(dynstr, name) for name in needed]
    soname_offset = _add_string(dynstr, soname) if soname is not None else None
    import_offsets = [_add_string(dynstr, name) for name in imports]
    strtab = bytearray(b"\0")
    defined_offsets = [_add_string(strtab, name) for name in defined_symbols]

    dynsym = bytearray(sym_size)
    for name_offset in import_offsets:
        info = (1 << 4) | 2
        if bits == 64:
            dynsym.extend(struct.pack(prefix + "IBBHQQ", name_offset, info, 0, 0, 0, 0))
        else:
            dynsym.extend(struct.pack(prefix + "IIIBBH", name_offset, 0, 0, info, 0, 0))
    symtab = bytearray(sym_size)
    for index, name_offset in enumerate(defined_offsets):
        value = 0x1000 + index * 0x10
        info = (1 << 4) | 2
        if bits == 64:
            symtab.extend(struct.pack(prefix + "IBBHQQ", name_offset, info, 0, 1, value, 0x10))
        else:
            symtab.extend(struct.pack(prefix + "IIIBBH", name_offset, value, 0x10, info, 0, 1))

    entries: list[tuple[int, int]] = [(DT_NEEDED, offset) for offset in needed_offsets]
    if soname_offset is not None:
        entries.append((DT_SONAME, soname_offset))
    entries.append((DT_STRTAB, 0))
    entries.append((DT_STRSZ, len(dynstr)))
    flags_value = 0
    if textrel:
        flags_value |= DF_TEXTREL
    if bind_now and bind_now_kind == "flags":
        flags_value |= DF_BIND_NOW
    if flags_value:
        entries.append((DT_FLAGS, flags_value))
    flags1_value = 0
    if bind_now and bind_now_kind == "flags_1":
        flags1_value |= DF_1_NOW
    if pie_flag:
        flags1_value |= DF_1_PIE
    if flags1_value:
        entries.append((DT_FLAGS_1, flags1_value))
    if bind_now and bind_now_kind == "tag":
        entries.append((DT_BIND_NOW, 0))
    entries.append((DT_NULL, 0))
    dyn_fmt = "iI" if bits == 32 else "qQ"
    dynamic = bytearray()
    strtab_patch = 0
    for tag, value in entries:
        if tag == DT_STRTAB:
            strtab_patch = len(dynamic) + word
        dynamic.extend(struct.pack(prefix + dyn_fmt, tag, value))

    section_names = [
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
    shstrtab = bytearray(b"\0")
    name_offsets = {name: _add_string(shstrtab, name) for name in section_names[1:]}
    interp_bytes = b"/lib64/ld-linux-x86-64.so.2\0"
    text_flags = SHF_ALLOC | SHF_EXECINSTR | (SHF_WRITE if rwx_section else 0)
    sections: list[dict[str, object]] = [
        {
            "name": "",
            "type": SHT_NULL,
            "flags": 0,
            "content": b"",
            "size": 0,
            "link": 0,
            "info": 0,
            "addralign": 0,
            "entsize": 0,
        },
        {
            "name": ".text",
            "type": SHT_PROGBITS,
            "flags": text_flags,
            "content": b"\x90" * 16,
            "size": 16,
            "link": 0,
            "info": 0,
            "addralign": 16,
            "entsize": 0,
        },
        {
            "name": ".dynstr",
            "type": SHT_STRTAB,
            "flags": SHF_ALLOC,
            "content": bytes(dynstr),
            "size": len(dynstr),
            "link": 0,
            "info": 0,
            "addralign": 1,
            "entsize": 0,
        },
        {
            "name": ".dynsym",
            "type": SHT_DYNSYM,
            "flags": SHF_ALLOC,
            "content": bytes(dynsym),
            "size": len(dynsym),
            "link": 2,
            "info": 1,
            "addralign": word,
            "entsize": sym_size,
        },
        {
            "name": ".strtab",
            "type": SHT_STRTAB,
            "flags": 0,
            "content": bytes(strtab),
            "size": len(strtab),
            "link": 0,
            "info": 0,
            "addralign": 1,
            "entsize": 0,
        },
        {
            "name": ".symtab",
            "type": SHT_SYMTAB,
            "flags": 0,
            "content": bytes(symtab),
            "size": len(symtab),
            "link": 4,
            "info": 1,
            "addralign": word,
            "entsize": sym_size,
        },
        {
            "name": ".dynamic",
            "type": SHT_DYNAMIC,
            "flags": SHF_ALLOC | SHF_WRITE,
            "content": bytes(dynamic),
            "size": len(dynamic),
            "link": 2,
            "info": 0,
            "addralign": word,
            "entsize": dyn_entry_size,
        },
        {
            "name": ".interp",
            "type": SHT_PROGBITS,
            "flags": SHF_ALLOC,
            "content": interp_bytes,
            "size": len(interp_bytes),
            "link": 0,
            "info": 0,
            "addralign": 1,
            "entsize": 0,
        },
        {
            "name": ".bss",
            "type": SHT_NOBITS,
            "flags": SHF_ALLOC | SHF_WRITE,
            "content": b"",
            "size": 16,
            "link": 0,
            "info": 0,
            "addralign": word,
            "entsize": 0,
        },
        {
            "name": ".shstrtab",
            "type": SHT_STRTAB,
            "flags": 0,
            "content": bytes(shstrtab),
            "size": len(shstrtab),
            "link": 0,
            "info": 0,
            "addralign": 1,
            "entsize": 0,
        },
    ]

    kinds = ["load", "dynamic"]
    if interp:
        kinds.append("interp")
    if relro:
        kinds.append("relro")
    if gnu_stack:
        kinds.append("gnu_stack")
    phnum = len(kinds)

    sections[0]["offset"] = 0
    sections[0]["addr"] = 0
    cursor = _align(header_size + phnum * ph_size)
    for section in sections[1:]:
        section["offset"] = cursor
        section["addr"] = cursor
        if section["type"] != SHT_NOBITS:
            cursor += int(section["size"])
            cursor = _align(cursor)
    if sectionless:
        shoff = 0
        shnum = 0
        file_size = _align(cursor)
        shstrndx = 0
    else:
        shoff = _align(cursor)
        shnum = len(sections)
        file_size = shoff + shnum * sh_size
        shstrndx = shstrndx_override if shstrndx_override is not None else len(sections) - 1
    # Patch DT_STRTAB with the virtual address of .dynstr.
    dynamic_section = sections[6]
    struct.pack_into(
        prefix + ("I" if bits == 32 else "Q"),
        dynamic,
        strtab_patch,
        int(sections[2]["addr"]),
    )
    dynamic_section["content"] = bytes(dynamic)

    data = bytearray(file_size)
    ident = bytearray(16)
    ident[:4] = b"\x7fELF"
    ident[4] = 2 if bits == 64 else 1
    ident[5] = 1 if endian == "little" else 2
    ident[6] = 1
    data[:16] = ident
    if entry is not None:
        entry_value = entry
    elif entry_outside:
        entry_value = 0xDEADBEEF
    else:
        entry_value = int(sections[1]["addr"])
    fields = (
        e_type,
        machine,
        1,
        entry_value,
        header_size,
        shoff,
        0,
        header_size,
        ph_size,
        phnum,
        sh_size,
        shnum,
        shstrndx,
    )
    if bits == 64:
        struct.pack_into(prefix + "HHIQQQIHHHHHH", data, 16, *fields)
    else:
        struct.pack_into(prefix + "HHIIIIIHHHHHH", data, 16, *fields)

    def segment_bytes(
        seg_type: int,
        flags: int,
        offset: int,
        vaddr: int,
        filesz: int,
        memsz: int,
        align: int,
    ) -> bytes:
        if bits == 64:
            return struct.pack(
                prefix + "IIQQQQQQ",
                seg_type,
                flags,
                offset,
                vaddr,
                vaddr,
                filesz,
                memsz,
                align,
            )
        return struct.pack(
            prefix + "IIIIIIII",
            seg_type,
            offset,
            vaddr,
            vaddr,
            filesz,
            memsz,
            flags,
            align,
        )

    phdrs: list[bytes] = []
    load_flags = PF_R | PF_X | (PF_W if rwx_segment else 0)
    phdrs.append(segment_bytes(PT_LOAD, load_flags, 0, 0, file_size, file_size, 0x1000))
    dyn_sec = sections[6]
    phdrs.append(
        segment_bytes(
            PT_DYNAMIC,
            PF_R | PF_W,
            int(dyn_sec["offset"]),
            int(dyn_sec["addr"]),
            int(dyn_sec["size"]),
            int(dyn_sec["size"]),
            word,
        )
    )
    if interp:
        interp_sec = sections[7]
        phdrs.append(
            segment_bytes(
                PT_INTERP,
                PF_R,
                int(interp_sec["offset"]),
                int(interp_sec["addr"]),
                int(interp_sec["size"]),
                int(interp_sec["size"]),
                1,
            )
        )
    if relro:
        phdrs.append(
            segment_bytes(
                PT_GNU_RELRO,
                PF_R,
                int(dyn_sec["offset"]),
                int(dyn_sec["addr"]),
                int(dyn_sec["size"]),
                int(dyn_sec["size"]),
                word,
            )
        )
    if gnu_stack:
        stack_flags = PF_R | PF_W | (PF_X if stack_exec else 0)
        phdrs.append(segment_bytes(PT_GNU_STACK, stack_flags, 0, 0, 0, 0, 16))
    assert len(phdrs) == phnum
    for index, phdr in enumerate(phdrs):
        start = header_size + index * ph_size
        data[start : start + ph_size] = phdr

    for section in sections[1:]:
        if section["type"] == SHT_NOBITS:
            continue
        offset = int(section["offset"])
        content = bytes(section["content"])  # type: ignore[arg-type]
        data[offset : offset + len(content)] = content

    if not sectionless:
        for index, section in enumerate(sections):
            name_offset = name_offsets.get(str(section["name"]), 0)
            header_fields = (
                name_offset,
                int(section["type"]),
                int(section["flags"]),
                int(section["addr"]),
                int(section["offset"]),
                int(section["size"]),
                int(section["link"]),
                int(section["info"]),
                int(section["addralign"]),
                int(section["entsize"]),
            )
            start = shoff + index * sh_size
            if bits == 64:
                data[start : start + sh_size] = struct.pack(prefix + "IIQQQQIIQQ", *header_fields)
            else:
                data[start : start + sh_size] = struct.pack(prefix + "IIIIIIIIII", *header_fields)
    return bytes(data)
