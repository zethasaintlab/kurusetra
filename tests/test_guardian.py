"""Test admission logic entirely offline; no service requests."""
from __future__ import annotations
import json
import os
import sqlite3
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parent.parent
KW=ROOT/"kw"

class GuardianTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="kw-guardian-test-")
        self.path=Path(self.tmp.name)
        self.state=self.path/"state"
        self.env=dict(os.environ,KW_STATE=str(self.state),PYTHONDONTWRITEBYTECODE="1")
        self.kw("config","--interval","2")
    def tearDown(self):
        self.tmp.cleanup()
    def kw(self,*args,code=0):
        r=subprocess.run([str(KW),"guardian",*map(str,args)],env=self.env,capture_output=True,text=True,timeout=10)
        self.assertEqual(r.returncode,code,r.stdout+r.stderr)
        return r.stdout.strip()
    def reserve(self,host="example-peti-warisan.ctf",code=0):
        return self.kw("reserve","peti-warisan",host,code=code)
    def status(self):
        return json.loads(self.kw("status"))
    def set_past(self):
        # Only synthetic test database: bypass real waiting for deterministic tests.
        with sqlite3.connect(self.state/"guardian.sqlite3") as db:
            db.execute("UPDATE policy SET blocked_until=0,last_finished=0 WHERE id=1")
    def test_config_and_spacing(self):
        self.assertEqual(self.status()["interval_seconds"],2)
        self.kw("config","--interval","1.5")
        self.kw("config","--interval","nan",code=2)
        self.kw("config","--interval","0.5",code=2)
        self.kw("config","--cooldown","20",code=2)
        permit=self.reserve()
        self.assertEqual(len(permit),16)
        self.kw("config","--interval","5",code=2)
        self.reserve(code=2)
        self.kw("finish",permit,"ok")
        self.reserve(code=2)
        self.set_past()
        second=self.reserve()
        self.assertNotEqual(permit,second)
        self.kw("finish",second,"cancelled")
        self.assertIn("cancelled",self.kw("journal"))
    def test_safety_stop_and_recover(self):
        permit=self.reserve()
        self.kw("finish",permit,"rate-limited","--retry-after","120")
        status=self.status()
        self.assertTrue(status["stopped"])
        self.assertGreater(status["seconds_until_eligible"],110)
        self.kw("resume",code=2)
        self.reserve(code=2)
        self.set_past()
        self.kw("resume")
        permit=self.reserve()
        self.kw("stop")
        self.kw("resume",code=2)
        self.kw("recover",code=2)
        self.kw("recover","--confirm-no-active-request")
        self.assertTrue(self.status()["stopped"])
        self.assertIsNone(self.status()["active_permit"])
        self.kw("finish",permit,"ok",code=2)
        self.assertIn("error",self.kw("journal"))
    def test_scope_and_concurrent_reservation(self):
        self.reserve("unapproved.example.com",code=2)
        self.reserve("wrong-lintasan-waktu.ctf",code=2)
        cmd=[str(KW),"guardian","reserve","peti-warisan","example-peti-warisan.ctf"]
        processes=[subprocess.Popen(cmd,env=self.env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) for _ in range(3)]
        results=[(p,p.communicate(timeout=10)) for p in processes]
        self.assertEqual(sum(p.returncode==0 for p,_ in results),1,results)
        self.assertEqual(sum(p.returncode==2 for p,_ in results),2,results)
        active=self.status()["active_permit"]
        self.kw("finish",active["permit"],"timeout")
        self.assertTrue(self.status()["stopped"])
    def test_state_preserved_separately(self):
        existing=self.state/"sentinel"
        existing.write_text("untouched")
        self.kw("config","--interval","5")
        self.assertEqual(existing.read_text(),"untouched")
        self.assertEqual((self.state/"guardian.sqlite3").stat().st_mode & 0o777,0o600)

if __name__=="__main__":
    unittest.main()
