from __future__ import annotations

import argparse
import sys
import re
from . import __version__, analysis, defense, ops, ledger, protocol, guardian
from .core import ToolError

def parser():
    p = argparse.ArgumentParser(prog="kw", description="Kurusetra Warrior • manually operated toolkit • no AI, no automatic flag submission")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)
    for module in (ops, defense, analysis, protocol, ledger, guardian):
        module.register(sub)
    return p

def main(argv=None):
    args = parser().parse_args(argv)
    try:
        result = args.run(args)
        return result if isinstance(result, int) else 0
    except (ToolError, OSError, ValueError, UnicodeError, re.error, RecursionError) as exc:
        print(f"kw: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("kw: interrupted", file=sys.stderr)
        return 130

if __name__ == "__main__":
    raise SystemExit(main())
