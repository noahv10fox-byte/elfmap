"""Command-line interface for elfmap."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .analysis import analyze_elf
from .elf import ELFError, parse_elf
from .report import render_text, report_to_dict


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="elfmap",
        description="Map ELF headers, sections, symbols, imports, protections and oddities.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("file", help="ELF file to inspect")
    parser.add_argument("--json", action="store_true", help="emit the map as JSON")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    path = Path(args.file)
    try:
        data = path.read_bytes()
    except OSError as exc:
        print(f"error: cannot read {path}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    try:
        image = parse_elf(data)
        analysis = analyze_elf(image)
        report = report_to_dict(image, analysis)
    except ELFError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_text(str(path), report))
    return 0
