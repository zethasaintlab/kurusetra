"""Offline tests: no network, no competition accounts, no real flags."""
from __future__ import annotations
import base64
import json
import os
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT=Path(__file__).resolve().parent.parent
EX=ROOT/"examples"
KW=ROOT/"kw"

class ToolkitTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="kw-test-")
        self.base=Path(self.tmp.name)
        self.env=dict(os.environ, KW_STATE=str(self.base/"state"), PYTHONDONTWRITEBYTECODE="1")
    def tearDown(self):
        self.tmp.cleanup()
    def kw(self,*args,code=0,input=None,contains=None):
        cmd=[str(KW),*map(str,args)]
        result=subprocess.run(cmd,cwd=self.base,env=self.env,input=input,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
        self.assertEqual(result.returncode,code,f"{cmd}: {result.stderr.decode(errors='replace')}\n{result.stdout.decode(errors='replace')}")
        if contains is not None: self.assertIn(contains.encode(),result.stdout)
        return result.stdout
    def test_ops_all(self):
        self.kw("doctor",contains="stdlib only")
        self.kw("rules",contains="10 submissions/minute")
        self.kw("services",contains="singgasana-kosong")
        self.kw("tick","--at","2026-12-23T08:15:30+07:00",contains="Tick 1/240")
        self.kw("tick","--at","2026-12-23T12:15:00+07:00",contains="ended")
        self.kw("score","--sla",10,"--defense-loss",5,"--flags",2,contains="4495")
        self.kw("targets","--hosts",EX/"hosts",contains="2 mapped hosts")
        self.kw("targets","--hosts",EX/"hosts","--exclude","example",contains="1 mapped hosts")
        self.kw("command-card","peti-warisan","example-peti-warisan.ctf",contains="curl -i")
        self.kw("command-card","lintasan-waktu","other-lintasan-waktu.ctf",contains="nc -v")
        self.kw("command-card","peti-warisan","example.com",code=2)
        self.kw("command-card","peti-warisan","other-lintasan-waktu.ctf",code=2)
    def test_defense_all(self):
        local=self.base/"src"; local.mkdir()
        py=local/"server.py"; py.write_text("import os\nimport subprocess as sp\n@app.get('/test')\ndef foo():\n    return sp.run('demo', shell=True)\n")
        self.kw("syntax",local,contains="OK")
        self.kw("permissions",local,"--all",contains="server.py")
        self.kw("patch-check",EX/"service.py",EX/"service_fixed.py",contains="syntax: PASS")
        self.kw("audit",local,contains="shell=True")
        self.kw("routes",local,contains="'/test'")
        self.kw("imports",local,contains="subprocess")
        self.kw("search",local,"shell=True",contains="server.py:5")
        self.kw("logs",EX/"sample.log",contains="timeout")
        manifest=self.base/"manifest.json"
        self.kw("manifest",local,"--out",manifest,contains="1 files")
        self.kw("verify",local,manifest,contains="match")
        self.kw("snapshot",py,"--label","test",contains="SHA-256")
        self.kw("snapshots",contains="server.py")
        py.write_text("def simple():\n    return 42\n")
        self.kw("verify",local,manifest,code=1,contains="CHANGED")
        self.kw("compare",EX/"service.py",EX/"service_fixed.py",code=1,contains="Different")
        self.kw("compare",py,py,contains="Identical")
        py.write_text("bad syntax !!!")
        self.kw("syntax",py,code=1,contains="FAIL")
    def test_codecs(self):
        original=b"hello \x00\xff"
        for fmt in ["hex","base64","base64url","base32","base85","ascii85","url","binary","decimal"]:
            with self.subTest(fmt=fmt):
                encoded=self.kw("codec","encode",fmt,"--file","-",input=original)
                self.assertEqual(self.kw("codec","decode",fmt,"--file","-",input=encoded),original)
        for fmt in ["html","rot13"]:
            data=b"<hello> & world"
            encoded=self.kw("codec","encode",fmt,"--file","-",input=data)
            self.assertEqual(self.kw("codec","decode",fmt,"--file","-",input=encoded),data)
        self.kw("codec","decode","binary","--text","111",code=2)
        self.kw("codec","decode","hex","--text","ZZ",code=2)
        self.kw("hash","--text","hello","--algorithms","sha256",contains="2cf24dba5fb0a30e")
        self.assertEqual(self.kw("xor","--text","ABC","--key-hex","00"),b"ABC")
        self.kw("xor","--text","ABC","--key","",code=2)
        self.assertEqual(self.kw("rotate",13,"--text","hello"),b"uryyb")
        self.kw("morse","encode","--text","SOS",contains="... --- ...")
        self.kw("morse","decode","--text","... --- ...",contains="SOS")
    def test_binary_all(self):
        path=self.base/"binary"; path.write_bytes(b"\x89PNG\r\n\x1a\nhello world\0")
        self.kw("identify",path,contains="PNG")
        self.kw("hex",path,contains="89 50 4e 47")
        self.kw("strings",path,contains="hello world")
        self.kw("entropy","--file",path,"--block",8,contains="bits/byte")
        self.kw("entropy","--file",path,"--block",0,code=2)
        self.kw("freq","--file",path,contains="0x6c")
        self.kw("bindiff",path,path,contains="0 differing")
        self.kw("bindiff",path,EX/"data.json",code=1)
        z=self.base/"sample.zip"
        with zipfile.ZipFile(z,"w") as archive: archive.writestr("test.txt","hello")
        self.kw("archive",z,contains="test.txt")
        self.assertFalse((self.base/"test.txt").exists())
        self.kw("time","0",contains="1970-01-01")
        self.kw("number","0x1234",contains="4660")
        self.kw("modmath","gcd","24","18",contains="6")
        self.kw("modmath","inverse","3","11",contains="4")
        self.kw("modmath","pow","2","10","--modulus","17",contains="4")
    def test_protocol_all(self):
        self.kw("json","--file",EX/"data.json","--pointer","/service",contains='"example"')
        self.kw("json","--file",EX/"data.json","--pointer","/missing",code=2)
        self.kw("jwt","--file",EX/"jwt.txt",contains='"verified": false')
        self.kw("jwt","--text","invalid",code=2)
        self.kw("url","--text","http://example.invalid/path?a=1",contains="example.invalid")
        self.kw("form","decode","--text","a=1&a=2",contains='"2"')
        self.kw("form","encode","--text",'{"a":["1","2"]}',contains="a=1&a=2")
        self.kw("http-diff",EX/"http.txt",EX/"http.txt",contains="No status")
        changed=self.base/"changed-http"; changed.write_text("HTTP/1.1 500 Error\nContent-Type: text/plain\n\nerror")
        self.kw("http-diff",EX/"http.txt",changed,code=1,contains="Structural difference")
        raw=self.kw("http","--file",EX/"http.txt","--body",contains="[REDACTED]")
        self.assertNotIn(b"session=demo",raw)
        self.kw("cookie","--text","session=abc; theme=dark",contains="[3 chars]")
        src=self.base/"secret"; src.write_text("Authorization: secret\nflag{synthetic}\npassword=demo\n")
        dst=self.base/"redacted"
        self.kw("redact",src,"--out",dst)
        red=dst.read_text()
        self.assertNotIn("synthetic",red); self.assertNotIn("demo",red); self.assertIn("[REDACTED]",red)
    def test_ledger_all(self):
        self.kw("init",contains="Local state:")
        self.kw("sla-record",1,"peti-warisan","up",contains="Recorded tick 1")
        self.kw("sla-record",1,"peti-warisan","down",code=2)
        self.kw("sla-record",1,"peti-warisan","degraded","--replace",contains="degraded")
        self.kw("sla-summary",contains="degraded")
        args=("flag-add","--team","example","--service","peti-warisan","--kind","user","--value","flag{synthetic_fixture}")
        self.kw(*args,contains="Added #1")
        self.kw(*args,code=1,contains="Duplicate")
        self.kw("flag-list",contains="pending")
        self.assertNotIn(b"synthetic_fixture",self.kw("flag-list"))
        self.kw("flag-next",contains="flag{synthetic_fixture}")
        self.kw("flag-mark",1,"accepted",contains="1/10")
        self.kw("flag-mark",1,"accepted",code=2)
        self.kw("flag-next",contains="1/10")
        self.kw("flag-stats",contains="accepted")
        self.kw("note","sla","fixture",contains="note #1")
        self.kw("notes",contains="fixture")
        self.kw("task","defense","review",contains="task #1")
        self.kw("tasks",contains="review")
        self.kw("task-done",1,contains="Completed")
        self.kw("tasks","--all",contains="done")
        out=self.base/"report.md"; self.kw("export",out)
        self.assertNotIn("synthetic_fixture",out.read_text())
        self.assertEqual((self.base/"state"/"ledger.sqlite3").stat().st_mode & 0o777,0o600)
    def test_install(self):
        target=self.base/"install"/"kurusetra"
        args=["sh",str(ROOT/"install.sh"),str(target)]
        a=subprocess.run(args,env=self.env,capture_output=True,timeout=30)
        self.assertEqual(a.returncode,0,a.stderr.decode())
        self.assertTrue((target/"kw").is_file())
        a=subprocess.run(args,env=self.env,capture_output=True,timeout=30)
        self.assertEqual(a.returncode,1)
        self.assertIn(b"already exists",a.stderr)

if __name__=="__main__":
    unittest.main()
