#!/usr/bin/env python3
"""Upgrade an unmodified Field Kit v1.0 install without touching state."""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parent
OLD_HASH={
    "kurusetra/__main__.py":"4d9011f6b5727f8d3f66751324587f3064e62ef97a6b9fd76cf9c14da8a27457",
    "kurusetra/__init__.py":"442b9c403f66b178b27f75d7b495488ad29dca4223dab085d27f10e3cf256ad9",
    "README.md":"4b43fb59fac94a336c693761a1afe7051c2095bdd57ece22e703f3c0130d26f7",
    "docs/QUICKREF.md":"5b6abc7c3308efb517e41874cd0b75e1f90a9facc0699e11cdaea0dc46658279",
}
NEW=("kurusetra/guardian.py","docs/GUARDIAN.md","tests/test_guardian.py")
ALL=tuple(OLD_HASH)+NEW

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def validate(dest):
    if not dest.is_dir() or dest.is_symlink():
        raise RuntimeError(f"Expected a real v1.0 installation directory: {dest}")
    for rel in ALL:
        source=ROOT/rel
        target=dest/rel
        if not source.is_file() or source.is_symlink():
            raise RuntimeError(f"Missing update source: {source}")
        if target.parent.is_symlink() or not target.parent.is_dir():
            raise RuntimeError(f"Unsafe/missing target parent: {target.parent}")
        if rel in OLD_HASH:
            if not target.is_file() or target.is_symlink() or digest(target)!=OLD_HASH[rel]:
                raise RuntimeError(f"Version mismatch or edited file: {target}. No files changed.")
        elif target.exists() or target.is_symlink():
            raise RuntimeError(f"New file already exists: {target}. No files changed.")

def atomic_copy(source,target,mode):
    fd,tmp=tempfile.mkstemp(prefix=".kw-upgrade-",dir=target.parent)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(source.read_bytes()); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp,mode)
        os.replace(tmp,target)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dest",type=Path,default=Path.home()/"kurusetra")
    parser.add_argument("--check",action="store_true",help="validate without changing anything")
    args=parser.parse_args()
    dest=args.dest.expanduser().absolute()
    try:
        validate(dest)
        if args.check:
            print(f"Verified v1.0 upgrade target: {dest}. No files changed.")
            return 0
        backup=Path(tempfile.mkdtemp(prefix="upgrade-backup-v1.0-",dir=dest))
        for rel in OLD_HASH:
            target=backup/rel
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(dest/rel,target)
        updated=[]
        try:
            # Install module and docs first; switch version/entrypoint after dependencies exist.
            for rel in (*NEW,"README.md","docs/QUICKREF.md","kurusetra/__main__.py","kurusetra/__init__.py"):
                target=dest/rel
                mode=(target.stat().st_mode & 0o777) if rel in OLD_HASH else 0o600
                atomic_copy(ROOT/rel,target,mode)
                updated.append(rel)
                if digest(target)!=digest(ROOT/rel):
                    raise RuntimeError(f"Verification failed: {target}")
        except BaseException:
            for rel in reversed(updated):
                target=dest/rel
                if rel in OLD_HASH:
                    old=backup/rel
                    atomic_copy(old,target,old.stat().st_mode & 0o777)
                else:
                    target.unlink()
            raise
        # An old timestamp-based .pyc can survive a same-second, same-size rewrite.
        # Remove only caches for the three changed modules, never user state or source.
        cache=dest/"kurusetra"/"__pycache__"
        if cache.is_dir() and not cache.is_symlink():
            for name in ("__init__","__main__","guardian"):
                for file in cache.glob(name+".*.pyc"):
                    file.unlink()
        print(f"Upgraded {dest} to v1.1.0. Existing state untouched.")
        print(f"Original files backed up in {backup}")
        print("Run: ./kw guardian --help")
        return 0
    except (OSError,RuntimeError) as e:
        print(f"Upgrade stopped: {e}",file=__import__("sys").stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
