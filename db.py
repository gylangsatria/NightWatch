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
import shutil
import sqlite3
import time
import urllib.request
from datetime import datetime

import logcollector as lc
import rules
import translations

DB_PATH = os.environ.get(
    "NW_DB",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "nightwatch.db"),
)


def _envint(name, default):
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


# ========== Konfigurasi (env-driven) ==========
SCHED_SECONDS      = _envint("NW_SCHED_SECONDS", 60)      # interval scheduler (detik)
SSH_THRESHOLD      = _envint("NW_SSH_THRESHOLD", 10)      # login gagal dalam window
SSH_WINDOW         = os.environ.get("NW_SSH_WINDOW", "10 min ago")
SUDO_THRESHOLD     = _envint("NW_SUDO_THRESHOLD", 15)     # sudo dalam window
SUDO_WINDOW        = os.environ.get("NW_SUDO_WINDOW", "10 min ago")
PORTSCAN_MAXPORTS  = _envint("NW_PORTSCAN_MAXPORTS", 5)   # banyak port yang di-hitung utk scan
PORTSCAN_WINDOW_M  = _envint("NW_PORTSCAN_WINDOW_M", 10)  # menit untuk hitung portscan
BASELINE_FACTOR    = _envint("NW_BASELINE_FACTOR", 4)     # lonjakan vs rata2 harian (kali)
BASELINE_MINS      = _envint("NW_BASELINE_MINS", 60)      # jendela lonjakan (menit)
EVENT_RETENTION_DAYS = _envint("NW_EVENT_RETENTION_DAYS", 7)
EXEC_RETENTION_DAYS  = _envint("NW_EXEC_RETENTION_DAYS", 7)
ALERT_RETENTION_DAYS = _envint("NW_ALERT_RETENTION_DAYS", 90)
WEBHOOK_URL        = os.environ.get("NW_WEBHOOK_URL", "")  # Slack/Discord/Telegram/BOT webhook
AUDITD_WATCH_PATH  = os.environ.get("NW_AUDITD_WATCH_PATH",
                                    "/etc,/var/spool/cron/crontabs")
SNAP_MIN_SECONDS   = _envint("NW_SNAPSHOT_MIN", 20)        # jeda minimum antar snapshot berat
FIM_PATHS          = os.environ.get("NW_FIM_PATHS",
                                    "/etc,/root/.ssh,/var/spool/cron/crontabs")
FIM_INTERVAL       = _envint("NW_FIM_INTERVAL", 3600)      # jeda antar pemeriksaan integritas (detik)
FIM_MAX_BYTES      = _envint("NW_FIM_MAX_BYTES", 5_000_000)
FIM_RETENTION_DAYS = _envint("NW_FIM_RETENTION_DAYS", 30)
QUARANTINE_DIR     = os.environ.get("NW_QUARANTINE_DIR",
                                    "/var/lib/nightwatch/quarantine")
MGMT_IPS           = os.environ.get("NW_MGMT_IPS", "")  # IP/CIDR yang selamat saat isolate
RANSOM_THRESHOLD   = _envint("NW_RANSOM_THRESHOLD", 50)   # perubahan file per pass FIM (indikasi ransomware)


def _fim_store():
    """Direktori arsip isi file FIM (konten-addressed, dipakai rollback)."""
    return os.path.join(os.path.dirname(DB_PATH), "fim_store")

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


_STATES = {"ESTAB", "LISTEN", "UNCONN", "SYN-SENT", "SYN-RECV", "TIME-WAIT",
           "CLOSE-WAIT", "FIN-WAIT-1", "FIN-WAIT-2", "LAST-ACK", "CLOSING",
           "CLOSED"}


def _parse(lines):
    """Parse output `ss -tulpn` / `ss -tunp established` menjadi daftar dict.

    `ss` menghilangkan kolom State saat output difilter (`state established`),
    jadi local/peer diambil dari dua token terakhir dan state dikenali namanya.
    """
    rows = []
    for ln in lines:
        # token proses `users:(("sshd",pid=955,fd=4))` tidak mengandung spasi
        t = [x for x in ln.split() if not x.startswith("users:(")]
        if len(t) < 5 or t[0] not in _NETIDS:
            continue
        m = _PROCRE.search(ln)
        rows.append({
            "proto": t[0],
            "state": t[1] if t[1] in _STATES else "",
            "local": t[-2],
            "peer": t[-1],
            "proc": m.group(1) if m else "?",
            "pid": int(m.group(2)) if m else None,
        })
    return rows


# ========== DB init ==========
def init():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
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
      CREATE TABLE IF NOT EXISTS actions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL, actor TEXT, action TEXT, target TEXT,
        result TEXT);
      CREATE TABLE IF NOT EXISTS exec_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL, pid INTEGER, ppid INTEGER, uid INTEGER,
        comm TEXT, exe TEXT, argv TEXT);
      CREATE TABLE IF NOT EXISTS file_hashes (
        path TEXT PRIMARY KEY, sha256 TEXT, size INTEGER, mtime TEXT);
      CREATE TABLE IF NOT EXISTS fim_changes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL, change TEXT, path TEXT, sha256 TEXT);
      CREATE TABLE IF NOT EXISTS fim_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS quarantine (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL, orig_path TEXT, q_path TEXT, sha256 TEXT,
        mode INTEGER, restored INTEGER DEFAULT 0);
      CREATE INDEX IF NOT EXISTS ix_ne_ts ON network_events(ts);
      CREATE INDEX IF NOT EXISTS ix_lp_ts ON listening_ports(ts);
      CREATE INDEX IF NOT EXISTS ix_exec_ts ON exec_events(ts);
      CREATE INDEX IF NOT EXISTS ix_exec_pid ON exec_events(pid);
      CREATE INDEX IF NOT EXISTS ix_fim_ts ON fim_changes(ts);
      CREATE INDEX IF NOT EXISTS ix_alerts_ts ON alerts(ts);
      CREATE INDEX IF NOT EXISTS ix_alerts_rule_seen ON alerts(rule, seen);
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


# ========== Setelan runtime (override env, tersimpan di tabel meta) ==========
def setting(key, env_default=""):
    """Nilai efektif: override di `meta` (key `set:<key>`) bila ada, else env_default."""
    try:
        rows = _execute("SELECT value FROM meta WHERE key=?", (f"set:{key}",))
    except sqlite3.OperationalError:      # tabel belum dibuat
        return env_default
    return rows[0][0] if rows else env_default


def set_setting(key, value):
    """Simpan override setelan (string). value kosong = hapus override (kembali ke env)."""
    ensure()
    if value is None or str(value) == "":
        _execute("DELETE FROM meta WHERE key=?", (f"set:{key}",))
    else:
        _execute("INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)",
                 (f"set:{key}", str(value)))


def all_settings(keys):
    """Dict override yang tersimpan untuk `keys` (hanya yang di-set)."""
    out = {}
    for k in keys:
        rows = _execute("SELECT value FROM meta WHERE key=?", (f"set:{k}",))
        if rows:
            out[k] = rows[0][0]
    return out


def setting_int(key, default):
    """`setting()` dengan konversi int (fallback ke default bila tidak valid)."""
    try:
        return int(setting(key, default))
    except (TypeError, ValueError):
        return default


def ingest_network(listening_lines, established_lines):
    """Simpan snapshot listening + koneksi dan pruning row > 7 hari."""
    ensure()
    ts = _now()
    lp = _parse(listening_lines)
    con = sqlite3.connect(DB_PATH)
    try:
        con.executemany(
            "INSERT INTO listening_ports(ts,proto,addr,port,proc) VALUES(?,?,?,?,?)",
            [(ts, r["proto"], r["local"], _port(r["local"]), r["proc"]) for r in lp],
        )
        con.executemany(
            "INSERT INTO network_events(ts,kind,proto,state,local,peer,proc,pid) "
            "VALUES(?,?,?,?,?,?,?,?)",
            [(ts, "conn", r["proto"], r["state"], r["local"], r["peer"],
              r["proc"], r["pid"]) for r in _parse(established_lines)],
        )
        for tbl, days in (("listening_ports", EVENT_RETENTION_DAYS),
                          ("network_events", EVENT_RETENTION_DAYS),
                          ("alerts", ALERT_RETENTION_DAYS)):
            con.execute(
                f"DELETE FROM {tbl} WHERE ts < datetime('now','localtime',?)",
                (f"-{days} days",),
            )
        con.commit()
    finally:
        con.close()
    return lp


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
                  translations.fmt("alert_new_port", proto=proto, port=p),
                  translations.fmt("detail_procs", procs=procs))


def check_ssh_bruteforce(since=None, threshold=None):
    since = since or SSH_WINDOW
    threshold = threshold or SSH_THRESHOLD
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
              translations.fmt("alert_ssh_brute", n=len(fail), window=since),
              translations.fmt("detail_from_ip", ip=src))


def check_failed_services(failed_list):
    names = [l.split()[0] for l in failed_list if l.split()]
    if not names:
        return
    add_alert("medium", "failed_services",
              translations.fmt("alert_failed_services", n=len(names)),
              ", ".join(names[:10]))


_last_snap = 0.0


def snapshot(force=False):
    """Ambil snapshot network + jalankan rule alert. Dibatasi SNAP_MIN_SECONDS
    agar poll berulang tidak memicu kerja berat terus-menerus."""
    global _last_snap
    now = time.monotonic()
    if not force and now - _last_snap < SNAP_MIN_SECONDS:
        return
    _last_snap = now
    net = lc.network()
    lp = ingest_network(net.get("listening") or [], net.get("established") or [])
    check_new_ports(lp)
    check_ssh_bruteforce()
    check_failed_services(lc.failed_services())


def add_alert(severity, rule, message, detail=None):
    """Simpan alert. Lewati bila ada alert belum-dibaca dgn rule sama (cooldown)
    atau bila rule ada di allowlist."""
    if _recent_unseen(rule) or rule in rules.load_allowlist()["rules"]:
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


def recent_exec_events(minutes=15, limit=500):
    rows = _execute(
        "SELECT ts,pid,ppid,uid,comm,exe,argv FROM exec_events "
        "WHERE ts >= datetime('now','localtime',?) ORDER BY id DESC LIMIT ?",
        (f"-{minutes} minutes", limit),
    )
    return [
        {"ts": r[0], "pid": r[1], "ppid": r[2], "uid": r[3],
         "comm": r[4], "exe": r[5], "argv": r[6]}
        for r in rows
    ]


def recent_connections_since(minutes=15, limit=500):
    rows = _execute(
        "SELECT ts,proc,local,peer,pid FROM network_events "
        "WHERE ts >= datetime('now','localtime',?) ORDER BY id DESC LIMIT ?",
        (f"-{minutes} minutes", limit),
    )
    return [
        {"ts": r[0], "proc": r[1], "local": r[2], "peer": r[3], "pid": r[4]}
        for r in rows
    ]


def timeline(limit=300, kind=None):
    """Linimasa gabungan: eksekusi, koneksi, perubahan file, dan alert."""
    items = []
    if kind in (None, "exec"):
        items += [{"ts": r[0], "kind": "exec",
                   "text": f"{r[1]} {r[2]} {r[3]}".strip()}
                  for r in _execute("SELECT ts,comm,exe,argv FROM exec_events "
                                    "ORDER BY id DESC LIMIT ?", (limit,))]
    if kind in (None, "net"):
        items += [{"ts": r[0], "kind": "net", "text": f"{r[1]} {r[2]} -> {r[3]}"}
                  for r in _execute("SELECT ts,proc,local,peer FROM network_events "
                                    "ORDER BY id DESC LIMIT ?", (limit,))]
    if kind in (None, "file"):
        items += [{"ts": r[0], "kind": "file", "text": f"{r[1]} {r[2]}"}
                  for r in _execute("SELECT ts,change,path FROM fim_changes "
                                    "ORDER BY id DESC LIMIT ?", (limit,))]
    if kind in (None, "alert"):
        items += [{"ts": r[0], "kind": "alert", "severity": r[1],
                   "text": f"[{r[2]}] {r[3]}"}
                  for r in _execute("SELECT ts,severity,rule,message FROM alerts "
                                    "ORDER BY id DESC LIMIT ?", (limit,))]
    items.sort(key=lambda x: x["ts"], reverse=True)
    return items[:limit]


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


def ingest_exec_events(events):
    """Simpan execve baru (dedupe via seq audit). Kembalikan yang benar-benar baru."""
    if not events:
        return []
    ensure()
    row = _execute("SELECT value FROM meta WHERE key='last_exec_seq'")
    last = int(row[0][0]) if row else None
    max_seq = max(e["seq"] for e in events)
    if last is not None and max_seq < last:   # auditd restart / seq wrap
        last = None
    fresh = [e for e in events if last is None or e["seq"] > last]
    if fresh:
        con = sqlite3.connect(DB_PATH)
        try:
            con.executemany(
                "INSERT INTO exec_events(ts,pid,ppid,uid,comm,exe,argv) "
                "VALUES(?,?,?,?,?,?,?)",
                [(e["ts"], e.get("pid"), e.get("ppid"), e.get("uid"),
                  e.get("comm"), e.get("exe"), e.get("argv")) for e in fresh],
            )
            con.execute(
                "DELETE FROM exec_events WHERE ts < datetime('now','localtime',?)",
                (f"-{EXEC_RETENTION_DAYS} days",),
            )
            con.commit()
        finally:
            con.close()
    _execute("INSERT OR REPLACE INTO meta(key,value) VALUES('last_exec_seq',?)",
             (str(max_seq),))
    return fresh


def list_exec_events(limit=200):
    rows = _execute(
        "SELECT ts,pid,ppid,uid,comm,exe,argv FROM exec_events "
        "ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    return [
        {"ts": r[0], "pid": r[1], "ppid": r[2], "uid": r[3],
         "comm": r[4], "exe": r[5], "argv": r[6]}
        for r in rows
    ]


def exec_lineage(pid, depth=8):
    """Rantai induk (parent chain) sebuah pid dari exec_events — process tree."""
    chain, seen = [], set()
    cur = pid
    while cur and cur not in seen and len(chain) < depth:
        seen.add(cur)
        rows = _execute(
            "SELECT pid,ppid,comm,exe,argv FROM exec_events WHERE pid=? "
            "ORDER BY id DESC LIMIT 1", (cur,),
        )
        if not rows:
            break
        p, pp, comm, exe, argv = rows[0]
        chain.append({"pid": p, "ppid": pp, "comm": comm, "exe": exe, "argv": argv})
        cur = pp
    return chain


def exec_descendants(pid, depth=64):
    """Semua keturunan pid dari exec_events (bfs) — untuk kill process tree."""
    out, frontier = [], [pid]
    while frontier and len(out) < depth:
        marks = ",".join("?" for _ in frontier)
        rows = _execute(
            f"SELECT DISTINCT pid FROM exec_events WHERE ppid IN ({marks}) "
            "AND ts >= datetime('now','localtime','-15 minutes')",
            tuple(frontier),
        )
        kids = [r[0] for r in rows if r[0] and r[0] != pid and r[0] not in out]
        out += kids
        frontier = kids
    return out


def fim_check(paths, max_bytes=None):
    """Bandingkan hash file kini vs baseline. Kembalikan daftar (change, path, sha256).

    Run pertama (belum ada baseline) hanya menyimpan baseline, tanpa perubahan.
    """
    max_bytes = max_bytes or FIM_MAX_BYTES
    current = {f["path"]: f for f in lc.hash_tree(paths, max_bytes)}
    old = {r[0]: r[1] for r in _execute("SELECT path, sha256 FROM file_hashes")}
    changes = []
    if old:                                  # baseline pertama = senyap, tanpa banding
        for p, f in current.items():
            prev = old.get(p)
            if prev is None:
                changes.append(("added", p, f["sha256"]))
            elif prev != f["sha256"]:
                changes.append(("modified", p, f["sha256"]))
        changes += [("removed", p, None) for p in old if p not in current]

    con = sqlite3.connect(DB_PATH)
    try:
        store = _fim_store()
        if current and store:
            os.makedirs(store, exist_ok=True)
        prev_hist = {
            p: s for p, s in _execute(
                "SELECT h.path, h.sha256 FROM fim_history h "
                "WHERE h.id=(SELECT MAX(id) FROM fim_history WHERE path=h.path)"
            )
        }
        now, hist_rows = _now(), []
        for p, f in current.items():
            if prev_hist.get(p) != f["sha256"]:
                hist_rows.append((now, p, f["sha256"]))
            dst = os.path.join(store, f["sha256"])
            if not os.path.isfile(dst):     # arsip isi utk rollback (lazily)
                try:
                    shutil.copyfile(p, dst)
                except OSError:
                    pass
        if hist_rows:
            con.executemany("INSERT INTO fim_history(ts,path,sha256) VALUES(?,?,?)",
                            hist_rows)
        con.execute("DELETE FROM file_hashes")
        con.executemany(
            "INSERT INTO file_hashes(path,sha256,size,mtime) VALUES(?,?,?,?)",
            [(p, f["sha256"], f["size"], f["mtime"]) for p, f in current.items()],
        )
        if changes:
            con.executemany(
                "INSERT INTO fim_changes(ts,change,path,sha256) VALUES(?,?,?,?)",
                [(_now(), c, p, h) for c, p, h in changes],
            )
            con.execute("DELETE FROM fim_changes WHERE ts < datetime('now','localtime',?)",
                        (f"-{FIM_RETENTION_DAYS} days",))
        con.commit()
    finally:
        con.close()
    _execute("INSERT OR REPLACE INTO meta(key,value) VALUES('fim_last',?)", (_now(),))
    return changes


def fim_status():
    tracked = _execute("SELECT COUNT(*) FROM file_hashes")[0][0]
    row = _execute("SELECT value FROM meta WHERE key='fim_last'")
    changes = _execute(
        "SELECT ts,change,path FROM fim_changes ORDER BY id DESC LIMIT 50")
    return {
        "tracked": tracked,
        "last": row[0][0] if row else None,
        "changes": [{"ts": c[0], "change": c[1], "path": c[2]} for c in changes],
    }


def fim_rollback(path):
    """Kembalikan versi sebelumnya dari arsip FIM (hanya path yang dipantau)."""
    if not os.path.isabs(path) or os.path.islink(path):
        return "path tidak valid"
    rows = _execute("SELECT sha256 FROM fim_history WHERE path=? ORDER BY id DESC",
                    (path,))
    if not rows:
        return "path tidak dipantau FIM"
    cur = lc._hash_file(path, FIM_MAX_BYTES)
    cur_sha = cur["sha256"] if cur else None
    target = next((s for (s,) in rows if s != cur_sha and
                   re.fullmatch(r"[0-9a-f]{64}", s or "")), None)
    if not target:
        return "tidak ada versi sebelumnya"
    src = os.path.join(_fim_store(), target)
    if not os.path.isfile(src):
        return "arsip tidak ditemukan"
    tmp = path + ".nwrollback"
    try:
        shutil.copyfile(src, tmp)
        os.replace(tmp, path)
    except OSError as e:
        return f"gagal rollback: {e}"
    _execute("UPDATE file_hashes SET sha256=? WHERE path=?", (target, path))
    log_action("web", "fim_rollback", path, target[:12])
    return "ok"


def quarantine_add(orig_path, q_path, sha256, mode):
    _execute(
        "INSERT INTO quarantine(ts,orig_path,q_path,sha256,mode) VALUES(?,?,?,?,?)",
        (_now(), orig_path, q_path, sha256, mode),
    )


def quarantine_list():
    rows = _execute(
        "SELECT id,ts,orig_path,q_path,sha256,mode FROM quarantine "
        "WHERE restored=0 ORDER BY id DESC")
    return [{"id": r[0], "ts": r[1], "orig_path": r[2], "q_path": r[3],
             "sha256": r[4], "mode": r[5]} for r in rows]


def quarantine_get(qid):
    rows = _execute(
        "SELECT id,orig_path,q_path,sha256,mode FROM quarantine "
        "WHERE id=? AND restored=0", (qid,))
    if not rows:
        return None
    r = rows[0]
    return {"id": r[0], "orig_path": r[1], "q_path": r[2],
            "sha256": r[3], "mode": r[4]}


def quarantine_mark_restored(qid):
    _execute("UPDATE quarantine SET restored=1 WHERE id=?", (qid,))


def log_action(actor, action, target, result):
    _execute(
        "INSERT INTO actions(ts,actor,action,target,result) VALUES(?,?,?,?,?)",
        (_now(), actor, action, target, result),
    )


def list_actions(limit=100):
    rows = _execute(
        "SELECT ts,actor,action,target,result FROM actions ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    return [
        {"ts": r[0], "actor": r[1], "action": r[2], "target": r[3],
         "result": r[4]}
        for r in rows
    ]


_BUILTIN_RULES = ("new_listening_port", "ssh_bruteforce", "failed_services",
                  "portscan", "file_access", "execve_suspicious", "sudo_burst",
                  "conn_spike", "file_integrity", "reverse_shell",
                  "suspicious_command", "suspicious_url", "ioc_connection",
                  "credential_access", "persistence", "suid_change",
                  "kernel_module", "promisc_nic", "suspicious_parent",
                  "ransomware_burst")

# MITRE ATT&CK (technique) per rule — untuk laporan; rule eksternal tanpa tag.
_ATTACK = {
    "new_listening_port": "T1049",  "ssh_bruteforce": "T1110",
    "failed_services": "T1489",     "portscan": "T1046",
    "file_access": "T1005",         "execve_suspicious": "T1059",
    "file_integrity": "T1565",      "reverse_shell": "T1059.004",
    "sudo_burst": "T1548.003",      "conn_spike": "T1071",
    "suspicious_command": "T1059",  "suspicious_url": "T1071.001",
    "ioc_connection": "T1071",      "credential_access": "T1552",
    "persistence": "T1543",         "suid_change": "T1548.001",
    "kernel_module": "T1547.006",   "promisc_nic": "T1040",
    "suspicious_parent": "T1059",   "ransomware_burst": "T1486",
}


def rule_stats():
    """Ringkasan rule: bawaan + eksternal (rules.json) + yang pernah memicu alert.

    Rule eksternal ikut tampil walau belum terpicu (count 0) agar terlihat aktif.
    """
    external = {r["name"] for r in rules.load_rules() if r.get("name")}
    names = set(_BUILTIN_RULES) | external
    names.update(row[0] for row in _execute("SELECT DISTINCT rule FROM alerts") if row[0])
    out = []
    for rule in sorted(names):
        row = _execute(
            "SELECT COUNT(*), MAX(ts), "
            "(SELECT severity FROM alerts a2 WHERE a2.rule=r.rule ORDER BY a2.id DESC LIMIT 1), "
            "(SELECT seen FROM alerts a2 WHERE a2.rule=r.rule ORDER BY a2.id DESC LIMIT 1) "
            "FROM alerts r WHERE rule=?", (rule,),
        )[0]
        out.append({
            "rule": rule,
            "count": row[0],
            "last": row[1],
            "severity": row[2],
            "unseen_last": bool(row[3]),
            "external": rule in external,
            "attack": _ATTACK.get(rule, ""),
        })
    return out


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
    assert parsed[0]["state"] == "LISTEN" and parsed[0]["peer"] == "0.0.0.0:*"
    # `ss` tanpa kolom State (mis. `ss -tunp state established`): kolom bergeser
    estab = [
        "Netid Recv-Q Send-Q Local Address:Port Peer Address:Port Process",
        'tcp   0      0      10.1.80.11:54704   162.159.198.2:8443  users:(("firefox",pid=42,fd=9))',
    ]
    e = _parse(estab)[0]
    assert e["local"] == "10.1.80.11:54704" and e["peer"] == "162.159.198.2:8443", e
    assert e["state"] == "" and e["proc"] == "firefox" and e["pid"] == 42, e
    print(f"[ok] db.py parse valid ({len(parsed)} baris, assert lulus)")

    # exec_events: ingest + dedupe seq + lineage (pakai DB sementara)
    import tempfile
    globals()["DB_PATH"] = os.path.join(tempfile.mkdtemp(), "t.db")
    init()
    ev = [
        {"seq": 10, "ts": _now(), "pid": 100, "ppid": 1,
         "uid": 0, "comm": "bash", "exe": "/bin/bash", "argv": "bash"},
        {"seq": 11, "ts": _now(), "pid": 101, "ppid": 100,
         "uid": 0, "comm": "curl", "exe": "/usr/bin/curl", "argv": "curl x"},
    ]
    assert len(ingest_exec_events(ev)) == 2
    assert len(ingest_exec_events(ev)) == 0            # seq sama -> dedupe
    assert len(list_exec_events()) == 2
    assert [c["pid"] for c in exec_lineage(101)] == [101, 100]
    print("[ok] db.py exec_events ingest/dedupe/lineage valid")

    # FIM: baseline senyap, lalu deteksi modifikasi
    d = tempfile.mkdtemp()
    fp = os.path.join(d, "cfg.conf")
    with open(fp, "w") as fh:
        fh.write("a")
    assert fim_check([d]) == []                        # baseline pertama = senyap
    assert fim_status()["tracked"] == 1
    assert fim_status()["changes"] == []               # baseline tak menulis perubahan
    with open(fp, "w") as fh:
        fh.write("b")
    ch = fim_check([d])
    assert len(ch) == 1 and ch[0][0] == "modified", ch
    assert fim_status()["changes"][0]["change"] == "modified"
    print("[ok] db.py FIM baseline/detect valid")
    # rollback dari arsip FIM: versi baseline ("a") kembali dari fim_store
    assert fim_rollback(fp) == "ok", fim_rollback(fp)
    with open(fp) as fh:
        assert fh.read() == "a", fh.read()
    assert fim_rollback("/etc/passwd.bukanfim") != "ok"   # path asing ditolak
    print("[ok] db.py fim_rollback valid")

    # descendants (kill tree): 100 -> 101 -> 102
    ingest_exec_events([{"seq": 12, "ts": _now(), "pid": 102, "ppid": 101,
                         "uid": 0, "comm": "sh", "exe": "/bin/sh", "argv": "sh"}])
    assert exec_descendants(100) == [101, 102], exec_descendants(100)
    assert exec_descendants(999) == []
    print("[ok] db.py exec_descendants valid")

    # quarantine (tabel): tambah -> tampil -> tandai restore
    quarantine_add("/tmp/x", "/q/x", "a" * 64, 0o644)
    q = quarantine_list()
    assert len(q) == 1 and q[0]["orig_path"] == "/tmp/x", q
    assert quarantine_get(q[0]["id"])["mode"] == 0o644
    quarantine_mark_restored(q[0]["id"])
    assert quarantine_get(q[0]["id"]) is None
    print("[ok] db.py quarantine tabel valid")


    # rule_stats: rule eksternal (rules.json) harus muncul walau belum terpicu
    rules.DEFAULT_RULES = os.path.join(tempfile.mkdtemp(), "rules.json")
    with open(rules.DEFAULT_RULES, "w") as fh:
        json.dump([{"name": "my_custom", "source": "exec", "match": "x"}], fh)
    rules._rules_cache = (None, [])
    stats = {s["rule"]: s for s in rule_stats()}
    assert "my_custom" in stats and stats["my_custom"]["external"], stats.keys()
    assert "suspicious_url" in stats and not stats["suspicious_url"]["external"]
    assert stats["ransomware_burst"]["attack"] == "T1486" and not stats["ransomware_burst"]["external"]
    assert stats["my_custom"]["attack"] == ""
    print("[ok] db.py rule_stats (bawaan + eksternal + ATT&CK) valid")

