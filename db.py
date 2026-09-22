"""
db.py — Penyimpanan SQLite (snapshot network) + mesin alerting sederhana.
Semua fungsi mengembalikan dict/list siap-JSON untuk Flask.
Aturan alert (v1):
  - new_listening_port : port listening yang belum ada di snapshot sebelumnya
  - ssh_bruteforce      : >= N "Failed password" dalam window
  - failed_services     : ada service systemd yang gagal
Alert di-dedupe via cooldown per rule supaya tidak spam.
"""
import json
import os
import re
import sqlite3
from datetime import datetime

import logcollector as lc

DB_PATH = os.environ.get(
    "NW_DB",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "nightwatch.db"),
)

# ========== Regex helpers ==========
_NETIDS = {"tcp", "udp", "udplite", "sctp", "dccp", "u_dgr", "u_str", "raw"}
_PROCRE = re.compile(r'users:\s*\(\s*\("([^"]+)"\s*,\s*pid=(\d+)')
_IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"
_COOLDOWN_MIN = 5  # berapa menit alert serupa diblokir agar tidak spam


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _port(addr):
    """Ambil nomor port dari '0.0.0.0:22' / '[::]:22' / '*:*'."""
    if addr in ("*:*", ":::*", ":::0"):
        return "*"
    return addr.rsplit(":", 1)[-1]


def _parse(lines):
    """Parse output `ss -tulpn` / `ss -tunp established` menjadi daftar dict."""
    rows = []
    for ln in lines:
        t = ln.split()
        if len(t) < 6 or t[0] not in _NETIDS:
            continue
        m = _PROCRE.search(ln)
        rows.append({
            "proto": t[0],
            "state": t[1],
            "local": t[4],
            "peer": t[5],
            "proc": m.group(1) if m else "?",
            "pid": int(m.group(2)) if m else None,
        })
    return rows


# ========== DB init ==========
def init():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.executescript("""
      CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
      CREATE TABLE IF NOT EXISTS listening_ports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL, proto TEXT, addr TEXT, port TEXT, proc TEXT);
      CREATE TABLE IF NOT EXISTS network_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL, kind TEXT, proto TEXT, state TEXT,
        local TEXT, peer TEXT, proc TEXT, pid INTEGER);
      CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL, severity TEXT, rule TEXT,
        message TEXT, detail TEXT, seen INTEGER DEFAULT 0);
    """)
    con.commit()
    con.close()


def _execute(sql, params=()):
    con = sqlite3.connect(DB_PATH)
    cur = con.execute(sql, params)
    con.commit()
    try:
        return cur.fetchall()
    finally:
        con.close()


def _recent_unseen(rule, minutes=_COOLDOWN_MIN):
    rows = _execute(
        "SELECT id FROM alerts WHERE rule=? AND seen=0 "
        "AND ts >= datetime('now','localtime',?)",
        (rule, f"-{minutes} minutes"),
    )
    return bool(rows)


# ========== Ingest snapshot network ==========
def ensure():
    if not os.path.isfile(DB_PATH):
        init()


def ingest_network(listening_lines, established_lines):
    """Simpan snapshot listening + koneksi dan pruning row > 7 hari."""
    ensure()
    for r in _parse(listening_lines):
        _execute(
            "INSERT INTO listening_ports(ts,proto,addr,port,proc) VALUES(?,?,?,?,?)",
            (_now(), r["proto"], r["local"], _port(r["local"]), r["proc"]),
        )
    for r in _parse(established_lines):
        _execute(
            "INSERT INTO network_events(ts,kind,proto,state,local,peer,proc,pid) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (_now(), "conn", r["proto"], r["state"], r["local"], r["peer"],
             r["proc"], r["pid"]),
        )
    _execute("DELETE FROM listening_ports WHERE ts < datetime('now','localtime','-7 days')")
    _execute("DELETE FROM network_events WHERE ts < datetime('now','localtime','-7 days')")
    return _parse(listening_lines)


def check_new_ports(lp):
    """Alert port listening yang belum ada di snapshot sebelumnya."""
    rows = _execute("SELECT value FROM meta WHERE key='last_ports'")
    prev = json.loads(rows[0][0]) if rows else {}
    cur = {}
    for r in lp:
        p = _port(r["local"])
        if p in ("*", "0"):
            continue
        cur[p] = r["proto"]
    new = set(cur.items()) - set(prev.items())
    _execute(
        "INSERT OR REPLACE INTO meta(key,value) VALUES('last_ports',?)",
        (json.dumps(cur),),
    )
    for p, proto in new:
        procs = ", ".join(sorted({r["proc"] for r in lp if _port(r["local"]) == p})) or "?"
        add_alert("medium", "new_listening_port",
                  f"Port baru terbuka: {proto} :{p}", f"proses: {procs}")


def check_ssh_bruteforce(since="10 min ago", threshold=10):
    if not lc.have("journalctl"):
        return
    out = lc.run(["journalctl", "--since", since, "-g", "Failed password",
                  "--no-pager", "-n", "500"])
    fail = [l for l in out if "Failed password" in l]
    if len(fail) < threshold:
        return
    ips = sorted({ip for l in fail for ip in re.findall(_IPV4, l)})
    src = ", ".join(ips) if ips else "?"
    add_alert("high", "ssh_bruteforce",
              f"{len(fail)} percobaan login SSH gagal dalam {since}",
              f"dari IP: {src}")


def check_failed_services(failed_list):
    names = [l.split()[0] for l in failed_list if l.split()]
    if not names:
        return
    add_alert("medium", "failed_services",
              f"{len(names)} service systemd gagal", ", ".join(names[:10]))


def snapshot():
    """Ambil snapshot network + jalankan seluruh rule alert. Panggil saat poll."""
    net = lc.network()
    lp = ingest_network(net.get("listening") or [], net.get("established") or [])
    check_new_ports(lp)
    check_ssh_bruteforce()
    check_failed_services((lc.summary().get("failed_services") or []))


def add_alert(severity, rule, message, detail=None):
    """Simpan alert. Lewati bila ada alert belum-dibaca dgn rule sama (cooldown)."""
    if _recent_unseen(rule):
        return False
    _execute(
        "INSERT INTO alerts(ts,severity,rule,message,detail) VALUES(?,?,?,?,?)",
        (_now(), severity, rule, message, detail),
    )
    return True


# ========== Query ==========
def list_alerts(limit=200, unseen_only=False):
    sql = "SELECT id,ts,severity,rule,message,detail,seen FROM alerts"
    if unseen_only:
        sql += " WHERE seen=0"
    sql += " ORDER BY id DESC LIMIT ?"
    rows = _execute(sql, (limit,))
    return [
        {"id": r[0], "ts": r[1], "severity": r[2], "rule": r[3],
         "message": r[4], "detail": r[5], "seen": bool(r[6])}
        for r in rows
    ]


def unseen_count():
    return _execute("SELECT COUNT(*) FROM alerts WHERE seen=0")[0][0]


def mark_seen(alert_id=None):
    """Tandai satu alert (atau semua bila alert_id None) sebagai dibaca."""
    if alert_id:
        _execute("UPDATE alerts SET seen=1 WHERE id=?", (alert_id,))
    else:
        _execute("UPDATE alerts SET seen=1 WHERE seen=0")


def recent_connections(limit=200):
    rows = _execute(
        "SELECT ts,kind,state,local,peer,proc,pid FROM network_events "
        "ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    return [
        {"ts": r[0], "kind": r[1], "state": r[2], "local": r[3],
         "peer": r[4], "proc": r[5], "pid": r[6]}
        for r in rows
    ]


def recent_ports(limit=100):
    rows = _execute(
        "SELECT ts,proto,addr,port,proc FROM listening_ports "
        "ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    return [
        {"ts": r[0], "proto": r[1], "addr": r[2], "port": r[3], "proc": r[4]}
        for r in rows
    ]


# ========== Self-check (runnable: python db.py) ==========
if __name__ == "__main__":
    sample = [
        "Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port  Process",
        "tcp   LISTEN 0      4096   0.0.0.0:22           0.0.0.0:*          users:((\"sshd\",pid=955,fd=4))",
        "tcp   LISTEN 0      511    127.0.0.1:5432       0.0.0.0:*          users:((\"postgres\",pid=1204,fd=6))",
        "udp   UNCONN 0      0      *:68                 *:*                users:((\"dhclient\",pid=612))",
    ]
    parsed = _parse(sample)
    assert len(parsed) == 3, parsed
    assert _port("0.0.0.0:22") == "22"
    assert _port("[::]:80") == "80"
    assert _port("127.0.0.1:5432") == "5432"
    assert _port("0.0.0.0:*") == "*"
    assert parsed[0]["proc"] == "sshd" and parsed[0]["pid"] == 955
    print(f"[ok] db.py parse valid ({len(parsed)} baris, assert lulus)")

