from __future__ import annotations
import base64
import json
import re
import urllib.parse
from .core import add_input, command, json_print, read_text, text_arg, ToolError, printable

from .core import bounded_int

def json_cmd(a):
    obj=json.loads(text_arg(a))
    if a.pointer:
        if not a.pointer.startswith("/"): raise ToolError("JSON pointer must begin with /.")
        for raw in a.pointer[1:].split("/"):
            key=raw.replace("~1","/").replace("~0","~")
            try:
                if isinstance(obj,list):
                    if not re.fullmatch(r"0|[1-9][0-9]*",key): raise KeyError(key)
                    obj=obj[int(key)]
                elif isinstance(obj,dict): obj=obj[key]
                else: raise KeyError(key)
            except (KeyError,IndexError): raise ToolError(f"No JSON pointer element: {key}")
    json_print(obj)

def decode_b64url(part):
    raw=part.encode("ascii")
    if not re.fullmatch(rb"[A-Za-z0-9_-]*",raw): raise ToolError("Invalid base64url segment.")
    return base64.b64decode(raw+b"="*(-len(raw)%4),altchars=b"-_",validate=True)

def jwt(a):
    token=text_arg(a).decode().strip()
    parts=token.split(".")
    if len(parts)!=3: raise ToolError("Expected a 3-segment compact JWT/JWS.")
    result={"header":json.loads(decode_b64url(parts[0])),"payload":json.loads(decode_b64url(parts[1])),"signature_bytes":len(decode_b64url(parts[2])),"verified":False}
    json_print(result)
    print("Unverified decoding only; does not authenticate, modify, sign or forge tokens.")

def url(a):
    data=text_arg(a).decode().strip()
    u=urllib.parse.urlsplit(data)
    json_print({"scheme":u.scheme,"hostname":u.hostname,"port":u.port,"username_present":u.username is not None,"password_present":u.password is not None,"path":u.path,"query":urllib.parse.parse_qsl(u.query,keep_blank_values=True,max_num_fields=1000),"fragment":u.fragment})

def form(a):
    data=text_arg(a).decode()
    if a.operation=="decode":
        json_print(urllib.parse.parse_qsl(data,keep_blank_values=True,max_num_fields=1000))
    else:
        obj=json.loads(data)
        if not isinstance(obj,(dict,list)): raise ToolError("Encode expects JSON object or array of [key,value] pairs.")
        try: print(urllib.parse.urlencode(obj,doseq=True))
        except TypeError as exc: raise ToolError("JSON must be a mapping or sequence of pairs.") from exc

def http(a):
    raw=text_arg(a).decode("utf8","replace")
    m=re.search(r"\r?\n\r?\n",raw)
    head,body=(raw[:m.start()],raw[m.end():]) if m else (raw,"")
    lines=head.splitlines()
    if not lines: raise ToolError("Empty HTTP message.")
    headers=[]
    for line in lines[1:]:
        if ":" not in line: continue
        name,value=line.split(":",1)
        name=name.strip(); value=value.strip()
        if not a.show_sensitive and name.lower() in {"authorization","proxy-authorization","cookie","set-cookie","x-api-key"}:
            value="[REDACTED]"
        headers.append([name, printable(value)])
    json_print({"start_line":printable(lines[0]),"headers":headers,"body_chars":len(body)})
    if a.body:
        print("--- BODY (raw local text; not decoded transfer/content encoding) ---")
        print(printable(body[:a.limit]))
        if len(body)>a.limit: print("[truncated]")

def cookie(a):
    data=text_arg(a).decode().strip()
    if data.lower().startswith("cookie:"): data=data.split(":",1)[1].strip()
    if data.lower().startswith("set-cookie:"): data=data.split(":",1)[1].strip()
    rows=[]
    for item in data.split(";"):
        key,sep,val=item.strip().partition("=")
        if not key: continue
        rows.append({"name":key,"value":val if a.show_values else (f"[{len(val)} chars]" if sep else None)})
    json_print(rows)

def redact(a):
    data=read_text(a.path)
    # Conservative convenience filter, not a proof that a log is safe to share.
    data=re.sub(r"(?im)^([ \t]*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:)\s*.*$",r"\1 [REDACTED]",data)
    data=re.sub(r"flag\{[^{}\r\n]+\}","flag{REDACTED}",data)
    data=re.sub(r'(?i)("?(?:password|secret|token|api[_-]?key)"?\s*[:=]\s*)(?:"[^"\n]*"|\S+)',r"\1[REDACTED]",data)
    if a.out:
        from pathlib import Path
        with Path(a.out).expanduser().open("x",encoding="utf-8") as f: f.write(data)
    else: print(data,end="")
    print("\nReview output manually before sharing; redaction is heuristic.",file=__import__("sys").stderr)

def response_shape(raw):
    import hashlib
    m=re.search(rb"\r?\n\r?\n",raw)
    headers, body=(raw[:m.start()],raw[m.end():]) if m else (raw,b"")
    lines=headers.decode("latin1").splitlines()
    if not lines: raise ToolError("Empty HTTP response.")
    status=lines[0].split()
    if len(status)<2 or not status[0].startswith("HTTP/") or not status[1].isdigit():
        raise ToolError("Expected a saved HTTP response starting with HTTP/version code.")
    names=[]
    types=[]
    for line in lines[1:]:
        name, sep, val=line.partition(":")
        if sep:
            names.append(name.strip().lower())
            if name.strip().lower()=="content-type":
                types.append(val.strip().split(";",1)[0].lower())
    def shape(obj, depth=0):
        if depth>20: return "nested"
        if isinstance(obj,dict): return {k:shape(v,depth+1) for k,v in sorted(obj.items())}
        if isinstance(obj,list):
            return {"array_item_types": sorted({json.dumps(shape(v,depth+1),sort_keys=True) for v in obj[:100]})}
        if obj is None: return "null"
        return type(obj).__name__
    structure=None
    try: structure=shape(json.loads(body))
    except (ValueError,UnicodeError,RecursionError): pass
    return {"status":int(status[1]),"header_names":sorted(set(names)),"content_types":sorted(set(types)),
            "body_bytes":len(body),"body_sha256":hashlib.sha256(body).hexdigest(),"json_shape":structure}

def http_diff(a):
    from .core import read_bytes
    old=response_shape(read_bytes(a.before)); new=response_shape(read_bytes(a.after))
    diff={k:{"before":old[k],"after":new[k]} for k in old if old[k]!=new[k]}
    json_print(diff)
    critical=any(k in diff for k in ("status","content_types","json_shape"))
    print("Structural difference requires review." if critical else "No status/content-type/JSON-shape change detected.")
    print("Dynamic values may legitimately differ; checker behavior is not verified.")
    return int(critical)

def register(s):
    p=command(s,"http-diff","Compare the shape of two saved HTTP responses",http_diff); p.add_argument("before"); p.add_argument("after")
    p=command(s,"json","Pretty-print JSON or select an RFC 6901 pointer",json_cmd); add_input(p); p.add_argument("--pointer")
    p=command(s,"jwt","Decode JWT header/payload locally, without verification",jwt); add_input(p)
    p=command(s,"url","Parse an explicit URL offline",url); add_input(p)
    p=command(s,"form","Encode/decode URL query form data offline",form); p.add_argument("operation",choices=["encode","decode"]); add_input(p)
    p=command(s,"http","Inspect a saved/raw HTTP request or response",http); add_input(p); p.add_argument("--show-sensitive",action="store_true"); p.add_argument("--body",action="store_true"); p.add_argument("--limit",type=bounded_int(1,65536),default=4000,metavar="CHARS")
    p=command(s,"cookie","Inspect manually provided cookie fields",cookie); add_input(p); p.add_argument("--show-values",action="store_true")
    p=command(s,"redact","Redact common secrets in a local text copy",redact); p.add_argument("path"); p.add_argument("--out")
