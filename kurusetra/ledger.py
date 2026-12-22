from __future__ import annotations
import datetime as dt
import os
import re
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from .core import SERVICES, ToolError, command, state_dir, printable
from .core import bounded_int

SCHEMA="""
CREATE TABLE IF NOT EXISTS flags(
 id INTEGER PRIMARY KEY, value TEXT NOT NULL UNIQUE, team TEXT NOT NULL,
 service TEXT NOT NULL, kind TEXT NOT NULL, captured REAL NOT NULL,
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted','rejected','unknown')),
 submitted REAL
);
CREATE TABLE IF NOT EXISTS sla(
 tick INTEGER NOT NULL, service TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('up','down','degraded','unknown')), note TEXT NOT NULL, recorded REAL NOT NULL,
 PRIMARY KEY(tick, service)
);
CREATE TABLE IF NOT EXISTS notes(
 id INTEGER PRIMARY KEY, created REAL NOT NULL, category TEXT NOT NULL, body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks(
 id INTEGER PRIMARY KEY, created REAL NOT NULL, owner TEXT NOT NULL, title TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','done')), completed REAL
);
"""
@contextmanager

def database():
    p=state_dir()/"ledger.sqlite3"
    # Restrict the operational ledger to the local account.
    if p.is_symlink(): raise ToolError("Ledger cannot be a symbolic link.")
    fd=os.open(p,os.O_CREAT|os.O_RDWR,0o600)
    os.close(fd); p.chmod(0o600)
    db=sqlite3.connect(p,timeout=5)
    db.row_factory=sqlite3.Row
    try:
        db.execute("PRAGMA busy_timeout=5000")
        db.executescript(SCHEMA)
        yield db
        db.commit()
    except sqlite3.Error as e:
        db.rollback(); raise ToolError(f"Ledger: {e}") from e
    finally: db.close()

def iso(ts):
    return dt.datetime.fromtimestamp(ts,dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00","Z")

def init(a):
    with database(): pass
    print(f"Local state: {state_dir()}")

def flag_add(a):
    value=a.value
    if value is None:
        import getpass
        value=getpass.getpass("Flag (hidden): ")
    if not re.fullmatch(r"flag\{[^{}\r\n\x00-\x1f\x7f]{1,512}\}",value):
        raise ToolError("Enter one exact flag{...}; no trimming is performed.")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,62}",a.team):
        raise ToolError("Use one exact team name.")
    with database() as db:
        cursor=db.execute("INSERT OR IGNORE INTO flags(value,team,service,kind,captured) VALUES(?,?,?,?,?)",(value,a.team,a.service,a.kind,time.time()))
        if cursor.rowcount!=1: print("Duplicate flag; existing entry preserved."); return 1
        print(f"Added #{cursor.lastrowid}. Not submitted.")

def flag_list(a):
    with database() as db:
        rows=db.execute("SELECT * FROM flags"+(" WHERE status=?" if a.status else "")+" ORDER BY id LIMIT ?",((a.status,a.limit) if a.status else (a.limit,))).fetchall()
    for r in rows:
        value=r["value"] if a.show else "flag{…}"
        print(f"#{r['id']:04} {r['status']:8} {r['team']:16} {r['service']:22} {r['kind']:7} {value}")
    if not rows: print("No entries.")

def flag_next(a):
    with database() as db:
        used=db.execute("SELECT count(*) FROM flags WHERE submitted>?",(time.time()-60,)).fetchone()[0]
        left=max(0,10-used)
        rows=db.execute("SELECT * FROM flags WHERE status='pending' ORDER BY id LIMIT ?",(min(left,a.limit),)).fetchall()
    print(f"Recorded submissions in last 60 seconds: {used}/10; suggested remaining: {left}.")
    print("Local estimate only; coordinate across all players. No flag is sent.")
    for row in rows:
        print(f"#{row['id']:04} {row['team']} {row['service']} {row['kind']} {row['value']}")

def flag_mark(a):
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        row=db.execute("SELECT status FROM flags WHERE id=?",(a.id,)).fetchone()
        if not row: raise ToolError("Unknown flag ID.")
        if row["status"]!="pending": raise ToolError("Already recorded; duplicate submission is discouraged.")
        db.execute("UPDATE flags SET status=?, submitted=? WHERE id=?",(a.result,time.time(),a.id))
        used=db.execute("SELECT count(*) FROM flags WHERE submitted>?",(time.time()-60,)).fetchone()[0]
    print(f"Recorded #{a.id}: {a.result}; local rolling count {used}/10.")
    if used>10: print("WARNING: local recorded team limit exceeded; stop and coordinate.")

def flag_stats(a):
    with database() as db:
        rows=db.execute("SELECT service,kind,status,count(*) AS n FROM flags GROUP BY service,kind,status ORDER BY service,kind,status").fetchall()
    if not rows: print("No entries.")
    for r in rows: print(f"{r['service']:24} {r['kind']:7} {r['status']:8} {r['n']:5}")

def note(a):
    with database() as db:
        cur=db.execute("INSERT INTO notes(created,category,body) VALUES(?,?,?)",(time.time(),a.category,a.body))
        print(f"Recorded note #{cur.lastrowid}.")

def notes(a):
    with database() as db:
        rows=db.execute("SELECT * FROM notes"+(" WHERE category=?" if a.category else "")+" ORDER BY id DESC LIMIT ?",((a.category,a.limit) if a.category else (a.limit,))).fetchall()
    for r in rows: print(f"#{r['id']} {iso(r['created'])} [{r['category']}] {printable(r['body'])}")

def task(a):
    with database() as db:
        cur=db.execute("INSERT INTO tasks(created,owner,title) VALUES(?,?,?)",(time.time(),a.owner,a.title))
        print(f"Created task #{cur.lastrowid}.")

def tasks(a):
    with database() as db:
        rows=db.execute("SELECT * FROM tasks"+("" if a.all else " WHERE status='open'")+" ORDER BY id").fetchall()
    for r in rows: print(f"#{r['id']} [{r['status']}] {printable(r['owner'])}: {printable(r['title'])}")

def task_done(a):
    with database() as db:
        cur=db.execute("UPDATE tasks SET status='done',completed=? WHERE id=? AND status='open'",(time.time(),a.id))
        if cur.rowcount!=1: raise ToolError("No matching open task.")
    print(f"Completed task #{a.id}.")

def export(a):
    with database() as db:
        notes=db.execute("SELECT * FROM notes ORDER BY id").fetchall()
        tasks=db.execute("SELECT * FROM tasks ORDER BY id").fetchall()
        stats=db.execute("SELECT service,kind,status,count(*) AS n FROM flags GROUP BY service,kind,status").fetchall()
        observations=db.execute("SELECT * FROM sla ORDER BY tick,service").fetchall()
    lines=["# Kurusetra operational log","","## Tasks"]
    for r in tasks: lines.append(f"- #{r['id']} [{r['status']}] {r['owner']}: {r['title']}")
    lines.extend(["","## Notes"])
    for r in notes: lines.append(f"- {iso(r['created'])} [{r['category']}] {r['body']}")
    lines.extend(["","## Manual SLA observations"])
    for r in observations: lines.append(f"- Tick {r['tick']} / {r['service']}: {r['state']} {r['note']}")
    lines.extend(["","## Flag counts (values omitted)"])
    for r in stats: lines.append(f"- {r['service']} / {r['kind']} / {r['status']}: {r['n']}")
    body="\n".join(lines)+"\n"
    with Path(a.out).expanduser().open("x",encoding="utf-8") as f:f.write(body)
    print(f"Saved {a.out}. Review notes manually for sensitive content before sharing.")

def sla_record(a):
    with database() as db:
        cursor=db.execute("INSERT OR IGNORE INTO sla(tick,service,state,note,recorded) VALUES(?,?,?,?,?)",(a.tick,a.service,a.state,a.note,time.time()))
        if cursor.rowcount!=1:
            if not a.replace: raise ToolError("Observation exists; pass --replace to correct your own manual observation.")
            db.execute("UPDATE sla SET state=?,note=?,recorded=? WHERE tick=? AND service=?",(a.state,a.note,time.time(),a.tick,a.service))
    print(f"Recorded tick {a.tick} {a.service}: {a.state}. Manual observation only.")

def sla_summary(a):
    with database() as db:
        rows=db.execute("SELECT * FROM sla ORDER BY tick DESC,service").fetchall()
    latest={}
    counts={}
    for row in rows:
        latest.setdefault(row["service"],row)
        key=(row["service"],row["state"])
        counts[key]=counts.get(key,0)+1
    print("SERVICE                 LATEST   TICK  UP    DOWN  DEGRADED  UNKNOWN")
    for service in SERVICES:
        row=latest.get(service)
        print(f"{service:23} {row['state'] if row else 'none':8} {row['tick'] if row else '-':>4}  {counts.get((service,'up'),0):4}  {counts.get((service,'down'),0):4}  {counts.get((service,'degraded'),0):8}  {counts.get((service,'unknown'),0):7}")
    print("Manual observations, not referee checks or official scores.")

def register(s):
    p=command(s,"sla-record","Record one observed service status for a tick",sla_record); p.add_argument("tick",type=bounded_int(1,240)); p.add_argument("service",choices=SERVICES); p.add_argument("state",choices=["up","down","degraded","unknown"]); p.add_argument("--note",default=""); p.add_argument("--replace",action="store_true")
    command(s,"sla-summary","Review manually recorded service status by service",sla_summary)
    command(s,"init","Initialize private local operational ledger",init)
    p=command(s,"flag-add","Manually record one already obtained flag; never submit it",flag_add); p.add_argument("--value",help="omit to enter through hidden interactive prompt"); p.add_argument("--team",required=True); p.add_argument("--service",choices=SERVICES,required=True); p.add_argument("--kind",choices=["user","root","unknown"],default="unknown")
    p=command(s,"flag-list","List locally recorded flag statuses",flag_list); p.add_argument("--status",choices=["pending","accepted","rejected","unknown"]); p.add_argument("--show",action="store_true"); p.add_argument("--limit",type=bounded_int(1,1000),default=100,metavar="N")
    p=command(s,"flag-next","Show pending flags within manually recorded team rate budget",flag_next); p.add_argument("--limit",type=bounded_int(1,10),default=10)
    p=command(s,"flag-mark","Record the outcome of your manual platform submission",flag_mark); p.add_argument("id",type=int); p.add_argument("result",choices=["accepted","rejected","unknown"])
    command(s,"flag-stats","Summarize recorded flags without displaying values",flag_stats)
    p=command(s,"note","Record a team note locally",note); p.add_argument("category",choices=["defense","attack","sla","general","evidence"]); p.add_argument("body")
    p=command(s,"notes","Read recent team notes",notes); p.add_argument("--category",choices=["defense","attack","sla","general","evidence"]); p.add_argument("--limit",type=bounded_int(1,1000),default=30,metavar="N")
    p=command(s,"task","Create a manually assigned team task",task); p.add_argument("owner"); p.add_argument("title")
    p=command(s,"tasks","List open or all team tasks",tasks); p.add_argument("--all",action="store_true")
    p=command(s,"task-done","Mark a manual team task complete",task_done); p.add_argument("id",type=int)
    p=command(s,"export","Export notes, tasks and counts to a new Markdown file",export); p.add_argument("out")
