from __future__ import annotations
import ast
import collections
import datetime as dt
import difflib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from .core import (MAX_INPUT, ToolError, command, json_print, local_files, read_text, read_bytes, sha, state_dir, printable)

from .core import bounded_int

def syntax(a):
    ok = True
    count = 0
    for p in local_files(a.path):
        if p.suffix != ".py": continue
        count += 1
        try:
            compile(read_bytes(str(p)), str(p), "exec", dont_inherit=True)
            print(f"OK   {p}")
        except (SyntaxError, ToolError, ValueError) as e:
            ok = False
            print(f"FAIL {p}: {e}")
    if not count: raise ToolError("No Python files found.")
    return 0 if ok else 1

def manifest(a):
    root = Path(a.path).expanduser().resolve()
    if not root.is_dir(): raise ToolError("Manifest requires a directory.")
    files = {}
    for p in local_files(str(root)):
        files[p.relative_to(root).as_posix()] = {"sha256":sha(p), "size":p.stat().st_size, "mode":oct(p.stat().st_mode & 0o777)}
    payload = {"version":1, "files":files}
    if a.out:
        with Path(a.out).expanduser().open("x", encoding="utf-8") as f:
            json.dump(payload, f, indent=2); f.write("\n")
        print(f"{len(files)} files recorded in {a.out}")
    else: json_print(payload)

def verify(a):
    base = Path(a.path).expanduser().resolve()
    if not base.is_dir(): raise ToolError("Verify requires a directory.")
    doc = json.loads(read_text(a.manifest))
    if not isinstance(doc, dict) or doc.get("version") != 1 or not isinstance(doc.get("files"), dict):
        raise ToolError("Invalid manifest.")
    actual = {p.relative_to(base).as_posix(): p for p in local_files(str(base))}
    original = doc["files"]
    failed = False
    for key in sorted(original.keys() | actual.keys()):
        if key not in actual: status = "MISSING"
        elif key not in original: status = "NEW"
        else:
            entry = original[key]
            if not isinstance(entry, dict): raise ToolError(f"Invalid manifest entry: {key}")
            p = actual[key]
            status = "OK" if sha(p) == entry.get("sha256") and p.stat().st_size == entry.get("size") and oct(p.stat().st_mode & 0o777) == entry.get("mode") else "CHANGED"
        if status != "OK" or a.all: print(f"{status:8} {key}")
        failed |= status != "OK"
    print("Integrity differs." if failed else "All recorded files match.")
    return int(failed)

def snapshot(a):
    src = Path(a.path).expanduser()
    if not src.is_file() or src.is_symlink(): raise ToolError("Snapshot accepts one regular, non-symlink file.")
    tag = a.label
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", tag): raise ToolError("Label: 1–64 letters/digits/._-")
    root = state_dir() / "snapshots"
    root.mkdir(mode=0o700, exist_ok=True)
    # Use a private new directory; never overwrite an existing backup.
    dest = Path(tempfile.mkdtemp(prefix=tag+"-", dir=root))
    copied = dest / "original"
    shutil.copyfile(src, copied)
    copied.chmod(0o600)
    meta = {"original":str(src.resolve()), "sha256":sha(copied), "size":copied.stat().st_size, "captured":dt.datetime.now(dt.timezone.utc).isoformat()}
    (dest / "metadata.json").write_text(json.dumps(meta, indent=2)+"\n")
    print(dest)
    print(f"SHA-256 {meta['sha256']}")
    print("To restore on your own service, inspect the backup, then manually copy 'original' to the intended file.")

def snapshots(a):
    root = state_dir() / "snapshots"
    if not root.exists(): print("No snapshots."); return
    for folder in sorted(root.iterdir()):
        if not folder.is_dir() or folder.is_symlink(): continue
        try: meta = json.loads((folder/"metadata.json").read_text())
        except (ValueError,OSError): continue
        print(f"{folder.name}\t{meta.get('original','?')}\t{meta.get('captured','?')}")

def compare(a):
    x = Path(a.old).expanduser(); y = Path(a.new).expanduser()
    hx, hy = sha(x), sha(y)
    print(f"OLD {hx}  {x}")
    print(f"NEW {hy}  {y}")
    if hx == hy: print("Identical."); return
    print("Different.")
    if a.binary: return 1
    lines = difflib.unified_diff(read_text(str(x)).splitlines(keepends=True),read_text(str(y)).splitlines(keepends=True),fromfile=str(x),tofile=str(y),n=a.context)
    for line in lines: print(printable(line),end="" if line.endswith("\n") else "\n")
    return 1

def dotted(n):
    if isinstance(n, ast.Name): return n.id
    if isinstance(n, ast.Attribute):
        base = dotted(n.value)
        return f"{base}.{n.attr}" if base else n.attr
    return ""

def imports(ast_tree):
    aliases = {}
    for n in ast.walk(ast_tree):
        if isinstance(n, ast.Import):
            for i in n.names: aliases[i.asname or i.name.split(".")[0]] = i.name if i.asname else i.name.split(".")[0]
        elif isinstance(n, ast.ImportFrom):
            for i in n.names: aliases[i.asname or i.name] = (n.module or "")+"."+i.name
    return aliases

CHECKS = {
    "eval":("HIGH","Dynamic expression execution; inspect trust boundaries."),
    "exec":("HIGH","Dynamic code execution; avoid untrusted input."),
    "os.system":("HIGH","Shell execution; inspect argument construction."),
    "os.popen":("HIGH","Shell execution; inspect argument construction."),
    "pickle.load":("HIGH","Unsafe for untrusted serialized data."),
    "pickle.loads":("HIGH","Unsafe for untrusted serialized data."),
    "marshal.loads":("MED","Deserializes binary data; inspect source and use."),
    "yaml.load":("MED","Inspect loader and trust boundary; safe loaders differ."),
    "subprocess.Popen":("MED","Process creation; inspect arguments and shell=True."),
    "subprocess.run":("MED","Process creation; inspect arguments and shell=True."),
    "subprocess.call":("MED","Process creation; inspect arguments and shell=True."),
    "subprocess.check_output":("MED","Process creation; inspect arguments and shell=True."),
    "open":("REVIEW","File access; verify path normalization and permissions."),
    "sqlite3.connect":("REVIEW","Inspect query parameter binding and authorization."),
    "hashlib.md5":("REVIEW","Verify security-sensitive uses of legacy hash."),
    "hashlib.sha1":("REVIEW","Verify security-sensitive uses of legacy hash."),
    "random.random":("REVIEW","Non-cryptographic RNG; inspect use in tokens."),
    "random.randint":("REVIEW","Non-cryptographic RNG; inspect use in tokens."),
    "random.choice":("REVIEW","Non-cryptographic RNG; inspect use in tokens."),
    "tempfile.mktemp":("HIGH","Race-prone temporary pathname generation."),
}

def scan_py(path):
    source = read_text(str(path))
    tree = ast.parse(source, filename=str(path))
    alias = imports(tree)
    findings = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            q = dotted(n.func)
            first, _, rest = q.partition(".")
            q = alias.get(first, first) + ("."+rest if rest else "")
            if q in CHECKS:
                level, msg = CHECKS[q]
                findings.append((n.lineno, level, q, msg))
            if any(k.arg=="shell" and isinstance(k.value,ast.Constant) and k.value.value is True for k in n.keywords):
                findings.append((n.lineno,"HIGH","shell=True","Check shell command injection risk."))
            if q.endswith(".execute") and n.args and isinstance(n.args[0], (ast.JoinedStr,ast.BinOp)):
                findings.append((n.lineno,"HIGH","dynamic SQL/query","Review parameterized queries; may be benign."))
            if q.endswith(".extractall"):
                findings.append((n.lineno,"HIGH","extractall","Review archive traversal, limits, and destination."))
        elif isinstance(n, (ast.Assign, ast.AnnAssign)):
            targets = n.targets if isinstance(n,ast.Assign) else [n.target]
            val = n.value
            for t in targets:
                name = dotted(t).lower()
                if any(k in name for k in ("secret","password","api_key","token")) and isinstance(val,ast.Constant) and isinstance(val.value,str) and val.value:
                    findings.append((n.lineno,"REVIEW","literal credential-like value","Check if a real credential; value is not printed."))
    return sorted(set(findings)), tree

def audit(a):
    count = 0; errors = 0
    for p in local_files(a.path):
        if p.suffix != ".py": continue
        try: findings,_ = scan_py(p)
        except (SyntaxError,ToolError) as e:
            errors += 1; print(f"SKIP {p}: {e}"); continue
        for line, level, symbol, message in findings:
            if a.high and level != "HIGH": continue
            count += 1
            print(f"{p}:{line}: [{level}] {symbol} — {message}")
    print(f"{count} review indicators, {errors} skipped files. Heuristic only; confirm manually. No code executed.")

def routes(a):
    for p in local_files(a.path):
        if p.suffix != ".py": continue
        try: tree=ast.parse(read_text(str(p)),filename=str(p))
        except SyntaxError as exc: print(f"SKIP {p}: {exc}"); continue
        for fn in ast.walk(tree):
            if not isinstance(fn,(ast.FunctionDef,ast.AsyncFunctionDef)): continue
            for d in fn.decorator_list:
                if isinstance(d,ast.Call) and isinstance(d.func,ast.Attribute) and d.func.attr in {"route","get","post","put","delete","patch","head","options","websocket","api_route"}:
                    path=ast.unparse(d.args[0]) if d.args else "(dynamic/no positional path)"
                    print(f"{p}:{fn.lineno} @{dotted(d.func)} {printable(path)} -> {fn.name}")

def imports_cmd(a):
    for p in local_files(a.path):
        if p.suffix != ".py": continue
        try: tree=ast.parse(read_text(str(p)),filename=str(p))
        except SyntaxError as exc: print(f"SKIP {p}: {exc}"); continue
        for alias, module in sorted(imports(tree).items()): print(f"{p}\t{alias}\t{module}")

def search(a):
    rx = re.compile(a.pattern, re.IGNORECASE if a.ignore_case else 0) if a.regex else None
    n=0
    for p in local_files(a.path):
        if p.stat().st_size > MAX_INPUT: continue
        with p.open("rb") as fh: data=fh.read(MAX_INPUT+1)
        if b"\0" in data: continue
        for i,line in enumerate(data.decode("utf8","replace").splitlines(),1):
            match=rx.search(line) is not None if rx else (a.pattern.casefold() in line.casefold() if a.ignore_case else a.pattern in line)
            if match:
                print(f"{p}:{i}:{printable(line[:500])}")
                n+=1
                if n>=a.limit: print(f"Stopped at {a.limit} matches."); return

def log_summary(a):
    counts=collections.Counter(); examples=collections.deque(maxlen=a.tail)
    markers={"exception":r"\b(traceback|exception|error)\b","http_4xx":r'\b4\d\d\b',"http_5xx":r'\b5\d\d\b',"timeout":r"timeout|timed out","auth":r"unauthorized|forbidden|failed password|authentication failure","restart":r"restart|starting|stopping"}
    patterns={key:re.compile(pat,re.I) for key,pat in markers.items()}
    for line in read_text(a.path).splitlines():
        for key,rx in patterns.items():
            if rx.search(line): counts[key]+=1; examples.append((key,line[:500]))
    json_print(dict(counts))
    print("Recent matching lines (may contain private data; heuristic):")
    for key,line in examples: print(f"[{key}] {printable(line)}")

def interface(tree):
    symbols=set()
    for node in ast.walk(tree):
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
            for d in node.decorator_list:
                if isinstance(d,ast.Call) and isinstance(d.func,ast.Attribute) and d.func.attr in {"route","get","post","put","delete","patch","head","options","websocket","api_route"}:
                    symbols.add((dotted(d.func),ast.unparse(d)))
    return symbols

def patch_check(a):
    before=Path(a.before); after=Path(a.after)
    source=read_text(str(after))
    try:
        compile(source,str(after),"exec",dont_inherit=True)
        old, old_tree=scan_py(before); new, new_tree=scan_py(after)
    except SyntaxError as exc:
        print(f"FAIL: {exc}"); return 1
    old_routes=interface(old_tree); new_routes=interface(new_tree)
    print("Python syntax: PASS (not executed)")
    for route in sorted(old_routes-new_routes): print(f"REMOVED ROUTE DECORATOR: {route[1]}")
    for route in sorted(new_routes-old_routes): print(f"ADDED ROUTE DECORATOR: {route[1]}")
    print(f"Static route decorators: {len(old_routes)} before, {len(new_routes)} after")
    print(f"Code review indicators: {len(old)} before, {len(new)} after")
    print("Checker compatibility and actual service behavior require manual testing.")
    return int(old_routes != new_routes)

def permissions(a):
    for p in local_files(a.path):
        st=p.stat(); mode=st.st_mode & 0o7777
        tags=[]
        if mode & 0o002: tags.append("world-writable")
        if mode & 0o020: tags.append("group-writable")
        if mode & 0o4000: tags.append("setuid")
        if mode & 0o2000: tags.append("setgid")
        if mode & 0o111: tags.append("executable")
        if tags or a.all:
            print(f"{mode:04o} {st.st_uid}:{st.st_gid} {p}  {'; '.join(tags) or '-'}")

def register(s):
    p=command(s,"patch-check","Compare static route shape and syntax before/after an own-service patch",patch_check); p.add_argument("before"); p.add_argument("after")
    p=command(s,"permissions","Review file permission indicators in a local path",permissions); p.add_argument("path"); p.add_argument("--all",action="store_true")
    p=command(s,"syntax","Compile Python syntax locally without executing code",syntax); p.add_argument("path")
    p=command(s,"manifest","Hash a local directory for integrity verification",manifest); p.add_argument("path"); p.add_argument("--out")
    p=command(s,"verify","Compare local directory against an integrity manifest",verify); p.add_argument("path"); p.add_argument("manifest"); p.add_argument("--all",action="store_true")
    p=command(s,"snapshot","Make a private backup of one local file",snapshot); p.add_argument("path"); p.add_argument("--label",default="backup")
    command(s,"snapshots","List existing backup snapshots",snapshots)
    p=command(s,"compare","Hash and diff two local files",compare); p.add_argument("old"); p.add_argument("new"); p.add_argument("--binary",action="store_true"); p.add_argument("--context",type=bounded_int(0,20),default=3)
    p=command(s,"audit","Review Python source for security-relevant patterns",audit); p.add_argument("path"); p.add_argument("--high",action="store_true")
    p=command(s,"routes","List static Python route decorators",routes); p.add_argument("path")
    p=command(s,"imports","List static Python imports without importing them",imports_cmd); p.add_argument("path")
    p=command(s,"search","Search local text files with bounded output",search); p.add_argument("path"); p.add_argument("pattern"); p.add_argument("--regex",action="store_true"); p.add_argument("-i","--ignore-case",action="store_true"); p.add_argument("--limit",type=bounded_int(1,10000),default=100)
    p=command(s,"logs","Summarize local log warning indicators",log_summary); p.add_argument("path"); p.add_argument("--tail",type=bounded_int(0,100),default=10)
