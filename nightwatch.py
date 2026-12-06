#!/usr/bin/env python3
"""nightwatch.py — CLI klien tipis untuk NightWatch (lewat API HTTP).

Config (opsional) di ~/.config/nightwatch/config.json:
  {"url": "http://127.0.0.1:5000", "user": "admin", "pass": "..."}
Dapat ditimpa env NW_URL / NW_AUTH_USER / NW_AUTH_PASS, atau flag --url.

Contoh:
  nightwatch status
  nightwatch alerts --unseen
  nightwatch timeline --kind alert
  nightwatch block 203.0.113.9
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from base64 import b64encode
from urllib.parse import urlencode

CONFIG = os.path.expanduser("~/.config/nightwatch/config.json")


def _config(args):
    cfg = {"url": os.environ.get("NW_URL", "http://127.0.0.1:5000"),
           "user": os.environ.get("NW_AUTH_USER", "admin"),
           "pass": os.environ.get("NW_AUTH_PASS", "")}
    try:
        with open(CONFIG) as f:
            cfg.update({k: v for k, v in json.load(f).items() if v})
    except (OSError, ValueError):
        pass
    if args.url:
        cfg["url"] = args.url
    return cfg


def _request(cfg, path, method="GET", payload=None):
    url = cfg["url"].rstrip("/") + path
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data:
        req.add_header("Content-Type", "application/json")
    if cfg["pass"]:
        token = b64encode(f'{cfg["user"]}:{cfg["pass"]}'.encode()).decode()
        req.add_header("Authorization", "Basic " + token)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        sys.exit(f"HTTP {e.code}: {e.read().decode(errors='replace').strip()}")
    except urllib.error.URLError as e:
        sys.exit(f"tidak bisa hubungi {url}: {e.reason}")


def _table(rows, cols):
    for r in rows:
        print("  ".join(str(r.get(c, "") or "-") for c in cols))


def cmd_status(cfg, args):
    d = _request(cfg, "/api/summary")
    print(f"host     : {d.get('hostname')}")
    print(f"kernel   : {d.get('kernel')}")
    print(f"uptime   : {d.get('uptime')}")
    print(f"failed   : {len(d.get('failed_services') or [])} unit")
    print(f"unseen   : {d.get('unseen_alerts', 0)} alert")
    for line in (d.get("disk") or [])[:4]:
        print("disk     : " + line)


def cmd_alerts(cfg, args):
    d = _request(cfg, "/api/alerts" + ("?unseen=1" if args.unseen else ""))
    rows = d.get("alerts", [])[:args.limit]
    _table(rows, ["id", "ts", "severity", "rule", "message"])
    print(f"-- {d.get('unseen', 0)} belum dibaca")


def cmd_events(cfg, args):
    qs = "?" + urlencode({"q": args.q}) if args.q else ""
    d = _request(cfg, "/api/events" + qs)
    _table(d.get("connections", [])[:args.limit], ["ts", "proc", "local", "peer", "pid"])


def cmd_timeline(cfg, args):
    qs = "?" + urlencode({"kind": args.kind}) if args.kind else ""
    d = _request(cfg, "/api/timeline" + qs)
    _table(d.get("timeline", [])[:args.limit], ["ts", "kind", "text"])


def cmd_rules(cfg, args):
    d = _request(cfg, "/api/rules")
    _table(d.get("rules", []), ["rule", "count", "severity", "last"])


def cmd_search(cfg, args):
    qs = urlencode({"q": args.query, "since": args.since})
    d = _request(cfg, "/api/search?" + qs)
    for src in ("journal", "auth", "history"):
        lines = d.get(src) or []
        print(f"== {src} ({len(lines)}) ==")
        for l in lines[:args.limit]:
            print(l)


def cmd_action(cfg, args):
    payload = {"action": args.action, "confirm": "yes"}
    if args.action == "kill":
        payload["pid"] = args.pid
    elif args.action == "restore":
        payload["id"] = args.id
    elif hasattr(args, "path") and args.action in ("quarantine", "rollback"):
        payload["path"] = args.path
    elif hasattr(args, "ip"):
        payload["ip"] = args.ip
    d = _request(cfg, "/api/action", method="POST", payload=payload)
    print(f"{args.action}: {d.get('result', d)}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="nightwatch", description="NightWatch CLI")
    p.add_argument("--url", help="URL API (default env NW_URL / config)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status").set_defaults(fn=cmd_status)

    a = sub.add_parser("alerts"); a.add_argument("--unseen", action="store_true")
    a.add_argument("--limit", type=int, default=50); a.set_defaults(fn=cmd_alerts)

    e = sub.add_parser("events"); e.add_argument("--q", default="")
    e.add_argument("--limit", type=int, default=50); e.set_defaults(fn=cmd_events)

    t = sub.add_parser("timeline"); t.add_argument("--kind", default="")
    k = sub.add_parser("kill"); k.add_argument("pid", type=int)
    k.set_defaults(fn=cmd_action, action="kill")
    q = sub.add_parser("quarantine"); q.add_argument("path")
    q.set_defaults(fn=cmd_action, action="quarantine")
    r = sub.add_parser("restore"); r.add_argument("id", type=int)
    r.set_defaults(fn=cmd_action, action="restore")
    rb = sub.add_parser("rollback"); rb.add_argument("path")
    rb.set_defaults(fn=cmd_action, action="rollback")
    iso = sub.add_parser("isolate")
    iso.set_defaults(fn=cmd_action, action="isolate")
    uni = sub.add_parser("unisolate")
    uni.set_defaults(fn=cmd_action, action="unisolate")
    t.add_argument("--limit", type=int, default=50); t.set_defaults(fn=cmd_timeline)

    sub.add_parser("rules").set_defaults(fn=cmd_rules)

    s = sub.add_parser("search"); s.add_argument("query")
    s.add_argument("--since", default="24 hours ago")
    s.add_argument("--limit", type=int, default=50); s.set_defaults(fn=cmd_search)

    b = sub.add_parser("block"); b.add_argument("ip")
    b.set_defaults(fn=cmd_action, action="block")
    u = sub.add_parser("unblock"); u.add_argument("ip")
    u.set_defaults(fn=cmd_action, action="unblock")

    args = p.parse_args(argv)
    args.fn(_config(args), args)


if __name__ == "__main__":
    main()
