from __future__ import annotations
import base64
import binascii
import codecs
import collections
import datetime as dt
import hashlib
import html
import json
import math
import re
import tarfile
import urllib.parse
import zipfile
from pathlib import Path
from .core import ToolError, add_input, command, emit, json_print, read_bytes, text_arg, printable

from .core import bounded_int

def codec(a):
    data=text_arg(a); op=a.operation; fmt=a.format
    if fmt=="hex":
        result=data.hex().encode() if op=="encode" else bytes.fromhex(data.decode("ascii"))
    elif fmt=="base64":
        result=base64.b64encode(data) if op=="encode" else base64.b64decode(b"".join(data.split()),validate=True)
    elif fmt=="base64url":
        if op=="encode": result=base64.urlsafe_b64encode(data).rstrip(b"=")
        else:
            clean=b"".join(data.split())
            result=base64.b64decode(clean + b"="*(-len(clean)%4),altchars=b"-_",validate=True)
    elif fmt=="base32":
        result=base64.b32encode(data) if op=="encode" else base64.b32decode(b"".join(data.split()),casefold=True)
    elif fmt=="base85":
        result=base64.b85encode(data) if op=="encode" else base64.b85decode(data)
    elif fmt=="ascii85":
        result=base64.a85encode(data) if op=="encode" else base64.a85decode(data)
    elif fmt=="url":
        result=urllib.parse.quote_from_bytes(data,safe="").encode() if op=="encode" else urllib.parse.unquote_to_bytes(data)
    elif fmt=="html":
        result=(html.escape(data.decode()) if op=="encode" else html.unescape(data.decode())).encode()
    elif fmt=="rot13":
        result=codecs.decode(data.decode(),"rot_13").encode()
    elif fmt=="binary":
        if op=="encode": result=b" ".join(f"{b:08b}".encode() for b in data)
        else:
            clean=b"".join(data.split())
            if len(clean)%8 or re.search(rb"[^01]",clean): raise ToolError("Binary requires complete 8-bit values.")
            result=bytes(int(clean[i:i+8],2) for i in range(0,len(clean),8))
    elif fmt=="decimal":
        result=b" ".join(str(b).encode() for b in data) if op=="encode" else bytes(int(x) for x in data.split())
    else: raise ToolError("Unknown encoding.")
    emit(result,a.out)

def hash_cmd(a):
    data=text_arg(a)
    for method in a.algorithms:
        print(f"{method:9} {hashlib.new(method,data).hexdigest()}")

def xor(a):
    data=text_arg(a); key=bytes.fromhex(a.key_hex) if a.key_hex is not None else a.key.encode()
    if not key: raise ToolError("XOR key must not be empty.")
    result=bytes(b ^ key[i%len(key)] for i,b in enumerate(data))
    if a.hex: result=result.hex().encode()
    emit(result,a.out)

def entropy(data):
    if not data: return 0.0
    n=len(data)
    return -sum((v/n)*math.log2(v/n) for v in collections.Counter(data).values())

def entropy_cmd(a):
    data=text_arg(a)
    print(f"bytes={len(data)} entropy={entropy(data):.5f} bits/byte")
    if a.block:
        for i in range(0,min(len(data),a.block*a.limit),a.block):
            print(f"0x{i:08x} {entropy(data[i:i+a.block]):.5f}")
        if len(data)>a.block*a.limit: print("Block output truncated.")

def freq(a):
    data=text_arg(a)
    for b,count in collections.Counter(data).most_common(a.limit):
        print(f"0x{b:02x} {repr(chr(b)) if 32<=b<127 else ' ':5} {count:9} {(count/len(data)*100):7.2f}%")

def hexdump(a):
    data=read_bytes(a.path)
    if a.offset<0: raise ToolError("Offset must be nonnegative.")
    for i in range(a.offset,min(len(data),a.offset+a.length),16):
        row=data[i:min(i+16,a.offset+a.length)]
        print(f"{i:08x}  {' '.join(f'{b:02x}' for b in row):47}  |{''.join(chr(b) if 32<=b<=126 else '.' for b in row)}|")

def strings_cmd(a):
    data=read_bytes(a.path); count=0
    pattern=rb"[ -~]{"+str(a.minimum).encode()+rb",}"
    for m in re.finditer(pattern,data):
        chunk=m.group()[:a.max_chars]
        print(f"0x{m.start():08x} {chunk.decode('ascii')}" + ("…" if len(m.group())>a.max_chars else ""))
        count+=1
        if count>=a.limit: print("Output capped."); break

def identify(a):
    data=read_bytes(a.path)
    magic={
      b"\x7fELF":"ELF executable",b"MZ":"possible PE/DOS executable",b"%PDF-":"PDF",
      b"PK\x03\x04":"ZIP container",b"\x1f\x8b":"gzip",b"BZh":"bzip2",
      b"\xfd7zXZ\0":"xz",b"\x89PNG\r\n\x1a\n":"PNG",b"\xff\xd8\xff":"JPEG",
      b"GIF87a":"GIF",b"GIF89a":"GIF",b"SQLite format 3\0":"SQLite",
      b"\xd4\xc3\xb2\xa1":"PCAP little-endian",b"\xa1\xb2\xc3\xd4":"PCAP big-endian",
      b"\x0a\x0d\x0d\x0a":"PCAPNG",b"RIFF":"RIFF container",b"ID3":"MP3 metadata"
    }
    found=next((name for sig,name in magic.items() if data.startswith(sig)),"unknown")
    print(f"size: {len(data)}\nsignature: {found}\nsha256: {hashlib.sha256(data).hexdigest()}\nentropy: {entropy(data):.4f}")
    print(f"prefix: {data[:32].hex(' ')}")
    try: data.decode("utf8"); print("UTF-8: valid")
    except UnicodeDecodeError: print("UTF-8: invalid")

def archive(a):
    p=Path(a.path).expanduser()
    if zipfile.is_zipfile(p):
        with zipfile.ZipFile(p) as z:
            for i in z.infolist()[:a.limit]:
                print(f"{i.file_size:12} {i.compress_size:12} {printable(i.filename)}")
            print(f"{len(z.infolist())} entries. No files extracted.")
    else:
        try:
            with tarfile.open(p,"r:*") as t:
                for index,i in enumerate(t):
                    if index>=a.limit: print("Output capped."); break
                    print(f"{i.size:12} {printable(i.name)}")
            print("No files extracted.")
        except tarfile.TarError as e: raise ToolError(f"Not a recognized ZIP/TAR: {e}") from e

def rotate(a):
    data=text_arg(a)
    def transform(c):
        if 65<=c<=90: return 65+(c-65+a.shift)%26
        if 97<=c<=122: return 97+(c-97+a.shift)%26
        return c
    emit(bytes(transform(c) for c in data),a.out)

MORSE=dict(zip("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", ".- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- .--. --.- .-. ... - ..- ...- .-- -..- -.-- --.. ----- .---- ..--- ...-- ....- ..... -.... --... ---.. ----.".split()))
def morse(a):
    data=text_arg(a).decode().strip()
    if a.operation=="encode":
        out=" ".join("/" if ch.isspace() else MORSE.get(ch,"?") for ch in data.upper())
    else:
        reverse={v:k for k,v in MORSE.items()}
        out="".join(" " if x=="/" else reverse.get(x,"?") for x in data.split())
    print(out)

def time_cmd(a):
    if a.value.lstrip("-").isdigit():
        value=int(a.value)/(1000 if a.ms else 1)
        try: t=dt.datetime.fromtimestamp(value,dt.timezone.utc)
        except (OverflowError,OSError,ValueError): raise ToolError("Timestamp out of range.")
    else:
        t=dt.datetime.fromisoformat(a.value.replace("Z","+00:00"))
        if t.tzinfo is None: raise ToolError("ISO datetime requires timezone or Z.")
    print(f"UTC: {t.astimezone(dt.timezone.utc).isoformat()}\nUnix seconds: {t.timestamp():.3f}\nUnix milliseconds: {round(t.timestamp()*1000)}")

def number(a):
    n=int(a.value,0)
    print(f"decimal: {n}\nhex: {hex(n)}\nbinary: {bin(n)}\noctal: {oct(n)}")
    if n>=0:
        length=max(1,(n.bit_length()+7)//8)
        print(f"big-endian: {n.to_bytes(length,'big').hex(' ')}\nlittle-endian: {n.to_bytes(length,'little').hex(' ')}")

def modmath(a):
    x=int(a.x,0); y=int(a.y,0)
    if a.operation=="gcd": print(math.gcd(x,y))
    elif a.operation=="inverse":
        if y<=1: raise ToolError("Modulus must exceed 1.")
        try: print(pow(x,-1,y))
        except ValueError: raise ToolError("No modular inverse exists.")
    else:
        if a.modulus is None: raise ToolError("pow requires --modulus.")
        m=int(a.modulus,0)
        if m<=1: raise ToolError("Modulus must exceed 1.")
        print(pow(x,y,m))

def bindiff(a):
    x=read_bytes(a.old); y=read_bytes(a.new)
    print(f"old={len(x)} new={len(y)}")
    count=0
    for i,(u,v) in enumerate(zip(x,y)):
        if u!=v:
            if count<a.limit: print(f"0x{i:08x}: {u:02x} -> {v:02x}")
            count+=1
    print(f"{count} differing overlap bytes; {abs(len(x)-len(y))} trailing size difference.")
    return int(x!=y)

def register(s):
    p=command(s,"codec","Encode/decode explicit data locally",codec); p.add_argument("operation",choices=["encode","decode"]); p.add_argument("format",choices=["hex","base64","base64url","base32","base85","ascii85","url","html","rot13","binary","decimal"]); add_input(p); p.add_argument("--out")
    p=command(s,"hash","Compute common hashes of explicit data",hash_cmd); add_input(p); p.add_argument("--algorithms",nargs="+",choices=["md5","sha1","sha224","sha256","sha384","sha512","sha3_256","blake2b"],default=["md5","sha1","sha256","sha512"])
    p=command(s,"xor","XOR explicit local data with a user-supplied key",xor); add_input(p); g=p.add_mutually_exclusive_group(required=True); g.add_argument("--key"); g.add_argument("--key-hex"); p.add_argument("--hex",action="store_true"); p.add_argument("--out")
    p=command(s,"entropy","Calculate byte entropy and optional blocks",entropy_cmd); add_input(p); p.add_argument("--block",type=bounded_int(1,1048576),metavar="BYTES"); p.add_argument("--limit",type=bounded_int(1,10000),default=50,metavar="N")
    p=command(s,"freq","Show byte frequency histogram as text",freq); add_input(p); p.add_argument("--limit",type=bounded_int(1,256),default=20)
    p=command(s,"hex","Inspect a bounded byte range of a local file",hexdump); p.add_argument("path"); p.add_argument("--offset",type=lambda x:int(x,0),default=0); p.add_argument("--length",type=bounded_int(1,65536),default=256,metavar="BYTES")
    p=command(s,"strings","Extract printable strings from a local file",strings_cmd); p.add_argument("path"); p.add_argument("--minimum",type=bounded_int(1,64),default=4); p.add_argument("--limit",type=bounded_int(1,10000),default=100,metavar="N"); p.add_argument("--max-chars",type=bounded_int(1,8192),default=500,metavar="N")
    p=command(s,"identify","Identify simple local file signatures and hashes",identify); p.add_argument("path")
    p=command(s,"archive","List ZIP/TAR members without extracting",archive); p.add_argument("path"); p.add_argument("--limit",type=bounded_int(1,10000),default=100,metavar="N")
    p=command(s,"rotate","Apply Caesar rotation to explicit text",rotate); p.add_argument("shift",type=int); add_input(p); p.add_argument("--out")
    p=command(s,"morse","Encode/decode explicit alphanumeric Morse",morse); p.add_argument("operation",choices=["encode","decode"]); add_input(p)
    p=command(s,"time","Convert Unix timestamp or timezone-aware ISO datetime",time_cmd); p.add_argument("value"); p.add_argument("--ms",action="store_true")
    p=command(s,"number","Convert integer bases and byte order",number); p.add_argument("value")
    p=command(s,"modmath","GCD, modular inverse, modular exponentiation",modmath); p.add_argument("operation",choices=["gcd","inverse","pow"]); p.add_argument("x"); p.add_argument("y"); p.add_argument("--modulus")
    p=command(s,"bindiff","Compare local binary files byte by byte",bindiff); p.add_argument("old"); p.add_argument("new"); p.add_argument("--limit",type=bounded_int(1,10000),default=30,metavar="N")
