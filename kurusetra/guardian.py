"""Local, human-operated request admission journal; no sockets or subprocesses."""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import math
import os
import secrets
import sqlite3
import sys
import time

from .core import SERVICES, ToolError, bounded_int, command, json_print, state_dir, verify_host

SCHEMA = """
CREATE TABLE IF NOT EXISTS policy (
    id INTEGER PRIMARY KEY CHECK (id=1),
    interval REAL NOT NULL CHECK (interval BETWEEN 1 AND 10),
    cooldown INTEGER NOT NULL CHECK (cooldown >= 60),
    stopped INTEGER NOT NULL CHECK (stopped IN (0,1)),
    blocked_until REAL NOT NULL,
    last_finished REAL NOT NULL,
    active TEXT
);
INSERT OR IGNORE INTO policy VALUES (1,2,60,0,0,0,NULL);
CREATE TABLE IF NOT EXISTS requests (
    permit TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    service TEXT NOT NULL,
    reserved REAL NOT NULL,
    finished REAL,
    outcome TEXT,
    duration REAL,
    retry_after INTEGER
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    created REAL NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL
);
"""
OUTCOMES = ("ok", "slow", "timeout", "error", "rate-limited", "unavailable", "cancelled")

@contextlib.contextmanager
def transaction():
    path = state_dir() / "guardian.sqlite3"
    if path.is_symlink():
        raise ToolError("Guardian database must not be a symlink.")
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.close(fd)
    path.chmod(0o600)
    db = sqlite3.connect(path, timeout=5)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA busy_timeout=5000")
        db.executescript(SCHEMA)
        db.execute("BEGIN IMMEDIATE")
        yield db
        db.commit()
    except sqlite3.Error as e:
        db.rollback()
        raise ToolError(f"Guardian database: {e}") from e
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()

def policy(db):
    return db.execute("SELECT * FROM policy WHERE id=1").fetchone()

def event(db, action, detail, now):
    db.execute("INSERT INTO events(created,action,detail) VALUES(?,?,?)", (now, action, detail))

def iso(value):
    return dt.datetime.fromtimestamp(value, dt.timezone.utc).isoformat(timespec="seconds") if value else None

def interval_type(s):
    try:
        n = float(s)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("interval must be numeric") from exc
    if not math.isfinite(n) or not 1 <= n <= 10:
        raise argparse.ArgumentTypeError("interval must be 1..10 seconds")
    return n

def config(a):
    if a.interval is None and a.cooldown is None:
        return status(a)
    with transaction() as db:
        p = policy(db)
        if p["active"]:
            raise ToolError("Finish or recover the active permit before changing policy.")
        interval = p["interval"] if a.interval is None else a.interval
        cooldown = p["cooldown"] if a.cooldown is None else a.cooldown
        db.execute("UPDATE policy SET interval=?,cooldown=? WHERE id=1", (interval,cooldown))
        event(db,"config",f"interval={interval:g}, cooldown={cooldown}",time.time())
    print(f"Interval: {interval:g}s; emergency cooldown: {cooldown}s.")

def status(a):
    with transaction() as db:
        p = policy(db)
        now = time.time()
        active = db.execute("SELECT permit,host,service,reserved FROM requests WHERE permit=?", (p["active"],)).fetchone() if p["active"] else None
        remaining = max(0.0, p["blocked_until"]-now, p["last_finished"]+p["interval"]-now)
        data = {
            "interval_seconds": p["interval"], "cooldown_seconds": p["cooldown"],
            "stopped": bool(p["stopped"]), "seconds_until_eligible": round(remaining,3),
            "blocked_until_utc": iso(p["blocked_until"]),
            "active_permit": dict(active) if active else None,
            "can_reserve": not (p["stopped"] or p["active"] or remaining>0),
            "scope": "local database only; no network enforcement",
        }
    json_print(data)

def reserve(a):
    host = verify_host(a.host,a.service)
    with transaction() as db:
        p = policy(db)
        now = time.time()
        if p["stopped"]:
            raise ToolError("Guardian stopped. Resolve the cause and manually resume after cooldown.")
        if p["active"]:
            raise ToolError(f"Permit {p['active']} is already active. Finish it or use confirmed recovery.")
        wait = max(p["blocked_until"],p["last_finished"]+p["interval"])-now
        if wait>0:
            raise ToolError(f"Wait {math.ceil(wait)}s before reserving again; no request sent.")
        permit=secrets.token_hex(8)
        db.execute("INSERT INTO requests(permit,host,service,reserved) VALUES(?,?,?,?)",(permit,host,a.service,now))
        db.execute("UPDATE policy SET active=? WHERE id=1",(permit,))
        event(db,"reserve",f"{permit} {host} {a.service}",now)
    # Only the permit is printed on stdout, so shell capture is unambiguous.
    print(permit)
    print(f"Reserved one manual operation for {host}. No request was sent.",file=sys.stderr)

def finish_transaction(db, permit, outcome, retry_after, now):
    p=policy(db)
    if p["active"] != permit:
        raise ToolError("Permit is not the currently active permit.")
    row=db.execute("SELECT reserved FROM requests WHERE permit=? AND finished IS NULL",(permit,)).fetchone()
    if row is None:
        raise ToolError("Guardian state is inconsistent; stop and inspect the database.")
    duration=max(0.0,now-row["reserved"])
    unsafe=outcome not in {"ok","cancelled"}
    block=max(p["blocked_until"],now+max(p["cooldown"],retry_after or 0)) if unsafe else p["blocked_until"]
    stopped=int(bool(p["stopped"] or unsafe))
    db.execute("UPDATE requests SET finished=?,outcome=?,duration=?,retry_after=? WHERE permit=?",(now,outcome,duration,retry_after,permit))
    db.execute("UPDATE policy SET active=NULL,last_finished=?,stopped=?,blocked_until=? WHERE id=1",(now,stopped,block))
    event(db,"finish",f"{permit} {outcome}",now)
    return stopped,block

def finish(a):
    if a.retry_after is not None and a.outcome not in {"rate-limited","unavailable","error"}:
        raise ToolError("--retry-after is valid only with rate-limited, unavailable, or error.")
    with transaction() as db:
        stopped,block=finish_transaction(db,a.permit,a.outcome,a.retry_after,time.time())
    print(f"Recorded: {a.outcome}.")
    if stopped:
        print(f"Guardian stopped; earliest manual resume: {iso(block)}.")

def stop(a):
    with transaction() as db:
        p=policy(db); now=time.time()
        block=max(p["blocked_until"],now+p["cooldown"])
        db.execute("UPDATE policy SET stopped=1,blocked_until=? WHERE id=1",(block,))
        event(db,"stop","manual emergency stop",now)
    print(f"New permits stopped until at least {iso(block)}. Existing external operations must be stopped manually.")

def resume(a):
    with transaction() as db:
        p=policy(db); now=time.time()
        if p["active"]:
            raise ToolError("An active permit exists; close or recover it first.")
        if p["blocked_until"]>now:
            raise ToolError(f"Cooldown still active for {math.ceil(p['blocked_until']-now)}s.")
        db.execute("UPDATE policy SET stopped=0 WHERE id=1")
        event(db,"resume","manual resume",now)
    print("Guardian resumed; normal minimum interval still applies.")

def recover(a):
    if not a.confirm_no_active_request:
        raise ToolError("Confirm the actual external operation has ended: --confirm-no-active-request")
    with transaction() as db:
        p=policy(db)
        if not p["active"]:
            raise ToolError("No active permit to recover.")
        permit=p["active"]
        # Recovering an ambiguous operation is treated as an error, not a success.
        _,block=finish_transaction(db,permit,"error",None,time.time())
    print(f"Recovered abandoned permit {permit}. Guardian remains stopped until {iso(block)} and explicit resume.")

def journal(a):
    with transaction() as db:
        rows=db.execute("SELECT * FROM requests ORDER BY reserved DESC LIMIT ?",(a.limit,)).fetchall()
    for r in rows:
        prefix=f"{iso(r['reserved'])} {r['permit']} {r['host']} {r['outcome'] or 'ACTIVE'}"
        print(prefix + (f" duration={r['duration']:.2f}s" if r["duration"] is not None else ""))
    if not rows: print("No reservations recorded.")

def register(sub):
    g=sub.add_parser("guardian",help="Manual local request admission, cooldown, and journaling",
                     description="No network calls or command execution. One local permit at a time, shared within this database.")
    s=g.add_subparsers(dest="guardian_command",required=True)
    p=command(s,"config","Set interval (1..10s) and cooldown (>=60s), or display policy",config)
    p.add_argument("--interval",type=interval_type); p.add_argument("--cooldown",type=bounded_int(60,3600))
    command(s,"status","Show current local policy and active permit",status)
    p=command(s,"reserve","Reserve exactly one operation before manually executing it",reserve)
    p.add_argument("service",choices=SERVICES); p.add_argument("host")
    p=command(s,"finish","Record actual outcome and release the local permit",finish)
    p.add_argument("permit"); p.add_argument("outcome",choices=OUTCOMES)
    p.add_argument("--retry-after",type=bounded_int(0,86400),help="manually enter Retry-After seconds if present")
    command(s,"stop","Emergency stop new permits; cannot cancel external requests",stop)
    command(s,"resume","Manually resume after cooldown and no active permit",resume)
    p=command(s,"recover","Release abandoned permit after confirming external operation ended",recover)
    p.add_argument("--confirm-no-active-request",action="store_true")
    p=command(s,"journal","Show manually reserved operation history",journal); p.add_argument("--limit",type=bounded_int(1,1000),default=30)
