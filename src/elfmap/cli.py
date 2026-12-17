"""Command-line interface for elfmap."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .analysis import Analysis, analyze_elf
from .elf import ELFError, parse_elf
from .report import render_text, report_to_dict


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="elfmap",
        description="Map ELF headers, sections, symbols, imports, protections and oddities.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "paths",
        nargs="+",
        metavar="path",
        help="ELF file to inspect, directory to scan, or - for stdin",
    )
    parser.add_argument("--json", action="store_true", help="emit the map as JSON")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit with code 1 when any ELF has analysis warnings",
    )
    return parser


def _collect_files(
    paths: Sequence[str],
) -> tuple[list[tuple[str, Path | None]], list[str]]:
    inputs: list[tuple[str, Path | None]] = []
    errors: list[str] = []
    for raw in paths:
        if raw == "-":
            inputs.append(("-", None))
            continue
        path = Path(raw)
        if path.is_dir():
            found: list[Path] = []
            for item in sorted(path.rglob("*")):
                if not item.is_file() or item.is_symlink():
                    continue
                try:
                    with item.open("rb") as handle:
                        if handle.read(4) != b"\x7fELF":
                            continue
                except OSError:
                    continue
                found.append(item)
            if not found:
                errors.append(f"error: directory {raw} contains no ELF files")
            for item in found:
                inputs.append((str(item), item))
        elif path.is_file():
            inputs.append((raw, path))
        else:
            errors.append(f"error: cannot read {raw}: no such file or directory")
    return inputs, errors


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    inputs, errors = _collect_files(args.paths)
    had_error = bool(errors)
    for message in errors:
        print(message, file=sys.stderr)

    single = len(args.paths) == 1 and (args.paths[0] == "-" or Path(args.paths[0]).is_file())
    results: list[tuple[str, dict[str, object], Analysis]] = []
    for label, path in inputs:
        if path is None:
            buffer = getattr(sys.stdin, "buffer", None)
            data = buffer.read() if buffer is not None else sys.stdin.read().encode()
        else:
            try:
                data = path.read_bytes()
            except OSError as exc:
                print(f"error: cannot read {label}: {exc.strerror or exc}", file=sys.stderr)
                had_error = True
                continue
        try:
            image = parse_elf(data)
            analysis = analyze_elf(image)
            report = report_to_dict(image, analysis)
        except ELFError as exc:
            message = f"error: {exc}" if single else f"error: {label}: {exc}"
            print(message, file=sys.stderr)
            had_error = True
            continue
        results.append((label, report, analysis))

    total_warnings = sum(len(analysis.warnings) for _, _, analysis in results)
    if args.json:
        if single and len(results) == 1:
            print(json.dumps(results[0][1], indent=2))
        else:
            payload = {
                "file_count": len(results),
                "warning_count": total_warnings,
                "files": [{"file": label, **report} for label, report, _ in results],
            }
            print(json.dumps(payload, indent=2))
    elif single and len(results) == 1:
        print(render_text(results[0][0], results[0][1]))
    else:
        for index, (label, report, _analysis) in enumerate(results):
            if index:
                print()
            print(f"== {label}")
            print(render_text(label, report))
        print()
        print(f"total files: {len(results)}, total warnings: {total_warnings}")

    if had_error:
        return 1
    if args.strict and any(analysis.warnings for _, _, analysis in results):
        return 1
    return 0
