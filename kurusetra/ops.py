from __future__ import annotations
import datetime as dt
import importlib.util
import shutil
import sys
from pathlib import Path
from .core import SERVICES, WIB, ROOT, ToolError, command, read_text, verify_host

START = dt.datetime(2026, 12, 23, 8, 15, tzinfo=WIB)
END = dt.datetime(2026, 12, 23, 12, 15, tzinfo=WIB)

def doctor(a):
    print(f"Python: {sys.version.split()[0]} (stdlib only; >=3.10)")
    print(f"Toolkit: {ROOT}")
    for tool in ("ssh", "scp", "curl", "nc", "nmap", "docker", "micro", "tmux", "file", "strings", "xxd", "jq", "openssl", "diff", "git", "tcpdump", "tshark", "status-layanan", "layanan", "kali"):
        found = shutil.which(tool)
        print(f"{tool:18} {found or 'not on PATH (optional)'}")

def rules(a):
    print((ROOT / "docs" / "RULES.md").read_text())

def services(a):
    print(f"{'Service':24} {'Port':>5}  Protocol")
    for s, (port, proto) in SERVICES.items():
        print(f"{s:24} {port:5}  {proto}")

def tick(a):
    now = dt.datetime.fromisoformat(a.at) if a.at else dt.datetime.now(WIB)
    if now.tzinfo is None: now = now.replace(tzinfo=WIB)
    now = now.astimezone(WIB)
    print("Time (WIB):", now.strftime("%Y-%m-%d %H:%M:%S"))
    if now < START:
        print(f"Starts in {START-now}")
    elif now >= END:
        print("Contest window ended.")
    else:
        elapsed = int((now - START).total_seconds())
        print(f"Tick {elapsed//60 + 1}/240 | elapsed in tick {elapsed % 60}s | next boundary in {60-elapsed%60}s")
        print(f"Remaining: {END-now}")
    print("Schedule-derived, not a live scoreboard clock.")

def score(a):
    if not 0 <= a.sla <= 1200 or not 0 <= a.defense_loss <= 4500 or a.flags < 0:
        raise ToolError("SLA checks: 0..1200; defense loss: 0..4500; flags >=0.")
    print(f"SLA earned          {a.sla * 5:>7}")
    print(f"Defense remaining   {4500-a.defense_loss:>7}")
    print(f"Attack raw points   {a.flags * 10:>7}")
    print("Attack total is raw arithmetic only; slides also mention a 900-point maximum without specifying its aggregation.")
    print("Use official scoreboard as authority; score is not fetched.")

def targets(a):
    rows = set()
    for line in read_text(a.hosts).splitlines():
        fields = line.split("#", 1)[0].split()
        if len(fields) < 2: continue
        for host in fields[1:]:
            for service, (port, proto) in SERVICES.items():
                if not host.lower().endswith("-" + service + ".ctf"): continue
                try: host = verify_host(host, service)
                except ToolError: continue
                team = host[:-len("-" + service + ".ctf")]
                if a.team and team != a.team.lower(): continue
                if a.exclude and team == a.exclude.lower(): continue
                if a.service and service != a.service: continue
                rows.add((team, service, host, port, proto))
    print(f"{'TEAM':18} {'SERVICE':24} {'HOST':52} {'PORT':>5} PROTO")
    for row in sorted(rows):
        print(f"{row[0]:18} {row[1]:24} {row[2]:52} {row[3]:5} {row[4]}")
    print(f"{len(rows)} mapped hosts; no requests were sent.")

def command_card(a):
    service = a.service
    port, proto = SERVICES[service]
    host = verify_host(a.host, service)
    if proto == "HTTP":
        print(f"curl -i --connect-timeout 3 --max-time 8 --noproxy '*' 'http://{host}:{port}/'")
    else:
        print(f"nc -v -w 5 {host} {port}")
    print("Generated command only; inspect and run yourself.")

def register(s):
    command(s,"doctor","Check local runtime and optional commands",doctor)
    command(s,"rules","Show competition safety and operating rules",rules)
    command(s,"services","Show the five official services and ports",services)
    p=command(s,"tick","Calculate schedule-based tick locally",tick); p.add_argument("--at",help="ISO timestamp, default now (WIB)")
    p=command(s,"score","Compute score components (not official total)",score); p.add_argument("--sla",type=int,required=True,help="successful service checks"); p.add_argument("--defense-loss",type=int,default=0); p.add_argument("--flags",type=int,default=0)
    p=command(s,"targets","Parse contest hostnames from a local hosts file",targets); p.add_argument("--hosts",default="/etc/hosts"); p.add_argument("--team"); p.add_argument("--exclude"); p.add_argument("--service",choices=SERVICES)
    p=command(s,"command-card","Print one manual curl/nc command; does not execute",command_card); p.add_argument("service",choices=SERVICES); p.add_argument("host")
