"""Tests for 0.3.0 features."""

from __future__ import annotations

import struct
from dataclasses import replace

from elfgen import build_elf

from elfmap.analysis import analyze_elf
from elfmap.elf import (
    GNU_PROPERTY_AARCH64_FEATURE_1_AND,
    GNU_PROPERTY_X86_FEATURE_1_AND,
    parse_elf,
    parse_gnu_property_note,
)


def _note(ptype: int, value: int, prefix: str = "<") -> bytes:
    desc = struct.pack(prefix + "III", ptype, 4, value) + b"\0" * 4
    name = b"GNU\0"
    return struct.pack(prefix + "III", 4, len(desc), 5) + name + desc


def test_v030_gnu_property_note_parsing() -> None:
    note = _note(GNU_PROPERTY_X86_FEATURE_1_AND, 3)
    assert parse_gnu_property_note(note, 64, "little") == ((GNU_PROPERTY_X86_FEATURE_1_AND, 3),)
    big = _note(GNU_PROPERTY_AARCH64_FEATURE_1_AND, 3, ">")
    assert parse_gnu_property_note(big, 64, "big") == ((GNU_PROPERTY_AARCH64_FEATURE_1_AND, 3),)
    assert parse_gnu_property_note(b"\0" * 8, 64, "little") == ()
    assert parse_gnu_property_note(b"\xff" * 30, 64, "little") == ()
    assert parse_gnu_property_note(note[:20], 64, "little") == ()


def test_v030_cet_protections_in_analysis() -> None:
    image = parse_elf(build_elf())
    assert image.gnu_properties == ()
    cet = replace(image, gnu_properties=((GNU_PROPERTY_X86_FEATURE_1_AND, 3),))
    protections = analyze_elf(cet).protections
    assert protections.ibt is True and protections.shstk is True
    only_ibt = replace(image, gnu_properties=((GNU_PROPERTY_X86_FEATURE_1_AND, 1),))
    protections = analyze_elf(only_ibt).protections
    assert protections.ibt is True and protections.shstk is False
