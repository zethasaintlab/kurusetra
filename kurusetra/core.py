from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

SERVICES = {
    "mahkota-sandi": (8081, "HTTP"),
    "peti-warisan": (8082, "HTTP"),
    "jalan-pintas": (8083, "HTTP"),
    "lintasan-waktu": (8084, "TCP"),
    "singgasana-kosong": (8085, "TCP"),
}
ROOT = Path(__file__).resolve().parent.parent
MAX_INPUT = 32 * 1024 * 1024
WIB = dt.timezone(dt.timedelta(hours=7), "WIB")

class ToolError(Exception):
    pass

def state_dir() -> Path:
    p = Path(os.environ.get("KW_STATE", str(ROOT / "state"))).expanduser()
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    return p

def read_bytes(path: str, limit: int = MAX_INPUT) -> bytes:
    if path == "-":
        data = sys.stdin.buffer.read(limit + 1)
    else:
        p = Path(path).expanduser()
        if not p.is_file():
            raise ToolError(f"Not a regular file: {p}")
        with p.open("rb") as f:
            data = f.read(limit + 1)
    if len(data) > limit:
        raise ToolError(f"Input exceeds {limit:,} bytes; use a smaller local extract.")
    return data

def read_text(path: str, limit: int = MAX_INPUT) -> str:
    return read_bytes(path, limit).decode("utf-8", errors="replace")

def text_arg(args: argparse.Namespace) -> bytes:
    if getattr(args, "file", None) is not None:
        return read_bytes(args.file)
    if getattr(args, "text", None) is not None:
        return args.text.encode("utf-8")
    raise ToolError("Pass --text or --file (- for stdin).")

def add_input(p: argparse.ArgumentParser) -> None:
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--text", help="literal UTF-8 text")
    g.add_argument("--file", help="local file, or - for stdin")

def emit(data: bytes, output: str | None = None) -> None:
    if output:
        p = Path(output).expanduser()
        with p.open("xb") as f:
            f.write(data)
        print(f"Wrote {len(data):,} bytes to {p}", file=sys.stderr)
    else:
        sys.stdout.buffer.write(data)
        if sys.stdout.isatty() and not data.endswith(b"\n"):
            sys.stdout.buffer.write(b"\n")

def json_print(value) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, default=str))

def sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def verify_host(host: str, service: str | None = None) -> str:
    # Explicit competition host only. No IP literals, wildcards, URLs or arbitrary domains.
    host = host.lower().rstrip(".")
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,60}[a-z0-9])?\.ctf", host):
        raise ToolError("Use an exact contest hostname ending in .ctf.")
    if service and not host.endswith("-" + service + ".ctf"):
        raise ToolError(f"Hostname suffix must match {service}.")
    return host

def bounded_int(low: int, high: int):
    def parse(value: str) -> int:
        try: n = int(value)
        except ValueError: raise argparse.ArgumentTypeError("expected an integer")
        if not low <= n <= high:
            raise argparse.ArgumentTypeError(f"expected {low}..{high}")
        return n
    return parse

def command(sub, name, help, fn):
    p = sub.add_parser(name, help=help, description=help)
    p.set_defaults(run=fn)
    return p

def local_files(path: str, max_files: int = 10_000):
    root = Path(path).expanduser()
    if root.is_symlink():
        raise ToolError("Symbolic link input is not permitted.")
    if root.is_file():
        yield root
        return
    if not root.is_dir():
        raise ToolError(f"Not a directory: {root}")
    count = 0
    for base, dirs, files in os.walk(root, followlinks=False):
        b = Path(base)
        dirs[:] = sorted(d for d in dirs if not (b / d).is_symlink() and d not in {".git", "__pycache__", ".venv", "node_modules"})
        for name in sorted(files):
            f = b / name
            if f.is_symlink() or not f.is_file():
                continue
            count += 1
            if count > max_files:
                raise ToolError(f"File limit {max_files:,} exceeded; narrow the directory.")
            yield f

def printable(value: str) -> str:
    return "".join(c if c.isprintable() or c in "\n\t" else f"\\x{ord(c):02x}" for c in value)
