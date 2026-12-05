"""
monitor.py — Scheduler kontinyu, aturan lanjutan, notifikasi & respons aktif.
Berjalan sebagai thread daemon agar deteksi mengalir meski UI tak dibuka:
  tick() = db.snapshot() (rule ringan) + rule berat (auditd, portscan, sudo,
           lonjakan koneksi) + kirim webhook untuk alert baru.

Aksi respons aktif (Layer 4) dipanggil dari API (/api/action) dan di-audit
ke tabel `actions`:
  kill  : terminate_proc(pid, name)  -> kill -9
  block : block_ip(ip)               -> iptables -A INPUT -s IP -j DROP
"""
import ipaddress
import json
import os
import re
import subprocess
import threading
import time
import urllib.request

import logcollector as lc
import db
import translations

_IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"
_EXE = re.compile(r'exe="([^"]+)"')


# ========== Helper parse ==========
def _host(peer):
    """Ambil host dari '1.2.3.4:5555' / '[::1]:port' / '*:*'."""
    if not peer or peer == "?":
        return "?"
    if peer.startswith("["):
        end = peer.find("]")
        return peer[1:end] if end > 1 else "?"
    if peer.count(":") == 1 and not peer.endswith(":"):
        return peer.split(":")[0]
    return peer


def _audit_available():
    return lc.have("ausearch") and os.path.isdir("/var/log/audit")


_RULES_FILE = "/etc/audit/rules.d/nightwatch.rules"


def _persist_audit_rules(paths):
    """Tulis rule watch ke rules.d agar bertahan lintas reboot (butuh root)."""
    if os.geteuid() != 0 or not paths:
        return
    if not os.path.isdir(os.path.dirname(_RULES_FILE)):
        return
    try:
        with open(_RULES_FILE, "w") as f:
            f.write("# dikelola NightWatch — jangan edit manual\n")
            for p in paths:
                f.write(f"-w {p} -p wa -k nw_watch\n")
    except OSError as e:
        db.log_action("scheduler", "audit_rules", _RULES_FILE, f"gagal tulis: {e}")
        return
    if lc.have("augenrules"):
        lc.run(["augenrules", "--load"])


# ========== Notifikasi webhook (Slack / Discord / Telegram) ==========
def _send_webhook(text):
    if not db.WEBHOOK_URL:
        return
    data = json.dumps({"text": text}).encode("utf-8")
    req = urllib.request.Request(db.WEBHOOK_URL, data=data,
                                 headers={"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=5).read()
    except Exception as e:  # gagal kirim jangan mematahkan loop
        db.log_action("web", "webhook", "send", f"gagal: {e}")


def notify_new_alerts():
    """Kirim webhook untuk setiap alert baru (id > terakhir terkirim)."""
    row = db._execute("SELECT value FROM meta WHERE key='last_notified_id'")
    last = int(row[0][0]) if row else 0
    rows = db._execute(
        "SELECT id,severity,rule,message FROM alerts WHERE id>? ORDER BY id",
        (last,),
    )
    for rid, sev, rule, msg in rows:
        _send_webhook(f"[{sev.upper()}] {msg} (rule: {rule})")
        last = rid
    if rows:
        db._execute(
            "INSERT OR REPLACE INTO meta(key,value) VALUES('last_notified_id',?)",
            (str(last),),
        )

# ========== Aturan lanjutan ==========
def check_file_access():
    """Delta file-access via auditd (data sensitif diubah/di-access)."""
    if not _audit_available():
        return
    paths = [p.strip() for p in db.AUDITD_WATCH_PATH.split(",") if p.strip()]
    if not paths:
        return
    # pasang rule auditd sekali (runtime), ingat di meta
    row = db._execute("SELECT value FROM meta WHERE key='audit_watchers'")
    done = set(json.loads(row[0][0])) if row else set()
    for p in paths:
        if p in done:
            continue
        existing = " ".join(lc.run(["auditctl", "-l"], use_sudo=True))
        if f"-w {p}" in existing:
            done.add(p)
            continue
        out = lc.run(["auditctl", "-w", p, "-p", "wa", "-k", "nw_watch"],
                     use_sudo=True)
        if not out:  # sukses = tidak ada output
            done.add(p)
    db._execute("INSERT OR REPLACE INTO meta(key,value) VALUES('audit_watchers',?)",
                (json.dumps(sorted(done)),))
    cur_paths = ",".join(sorted(done))
    prow = db._execute("SELECT value FROM meta WHERE key='audit_rules_paths'")
    if cur_paths and (not prow or prow[0][0] != cur_paths):
        _persist_audit_rules(sorted(done))
        db._execute("INSERT OR REPLACE INTO meta(key,value) VALUES('audit_rules_paths',?)",
                    (cur_paths,))
    if not done:
        return
    lines = lc.run(["ausearch", "-k", "nw_watch", "-ts", "today"], use_sudo=True)
    count = len(lines)
    base = db._execute("SELECT value FROM meta WHERE key='audit_watch_count'")
    prev = int(base[0][0]) if base else None
    db._execute("INSERT OR REPLACE INTO meta(key,value) VALUES('audit_watch_count',?)",
                (str(count),))
    if prev is None or count <= prev:  # baseline pertama, atau tak ada pertumbuhan
        return
    exes = sorted({m.group(1) for line in lines[-20:] for m in [_EXE.search(line)]
                   if m})
    db.add_alert("medium", "file_access",
                 translations.fmt("alert_file_access", n=count - prev,
                                  paths=", ".join(paths[:3])),
                 "exe: " + ", ".join(exes or ["?"]))


def check_execve_suspicious(events=None):
    """Eksekusi binary dari direktori serba-bisa (/tmp, /dev/shm, /var/tmp)."""
    if events is None:
        if not _audit_available():
            return
        events = lc.exec_events("recent")
    susp = [e for e in events
            if e.get("exe") and re.match(r"^/(?:tmp|dev/shm|var/tmp|run)/", e["exe"])]
    if not susp:
        return
    detail = "; ".join(f"{e['exe']} {e['argv']}".strip() for e in susp[:5])
    db.add_alert("high", "execve_suspicious",
                 translations.fmt("alert_execve", n=len(susp)), detail)


def check_portscan():
    """IP yang tersambung ke > PORTSCAN_MAXPORTS port lokal kita -> suspek scan."""
    net = lc.network()
    counts = {}
    for r in _parse_estab(net.get("established") or []):
        home = _host(r["peer"])
        if home in ("?", "*", "0.0.0.0"):
            continue
        counts.setdefault(home, set()).add(r["local"])
    suspects = {h: ps for h, ps in counts.items() if len(ps) > db.PORTSCAN_MAXPORTS}
    for h, ps in list(suspects.items()):
        db.add_alert("high", "portscan",
                     translations.fmt("alert_portscan", ip=h, n=len(ps)),
                     translations.fmt("detail_local_ports",
                                      ports=", ".join(sorted(ps)[:10])))


def _parse_estab(lines):
    """Parse `ss -tunp state established` -> dict(local, peer)."""
    out = []
    for ln in lines:
        t = ln.split()
        if len(t) < 6 or t[0] not in db._NETIDS:
            continue
        out.append({"local": t[4], "peer": t[5]})
    return out



def check_sudo_burst():
    if not lc.have("journalctl"):
        return
    out = lc.run(["journalctl", "--since", db.SUDO_WINDOW, "-g", "sudo:",
                  "--no-pager", "-n", "2000"])
    sudo = [l for l in out if "sudo:" in l]
    if len(sudo) >= db.SUDO_THRESHOLD:
        cmds = sorted({re.search(r"(sudo:.+)$", l).group(1) for l in sudo
                       if re.search(r"(sudo:.+)$", l)})[:5]
        db.add_alert("medium", "sudo_burst",
                     translations.fmt("alert_sudo_burst", n=len(sudo),
                                      window=db.SUDO_WINDOW),
                     "; ".join(cmds) if cmds else None)


def check_conn_spike():
    """Per-IP: jendela kini vs rata-rata harian -> alert bila >> baseline."""
    cur = {}
    rows = db._execute(
        "SELECT peer FROM network_events WHERE ts >= datetime('now','localtime',?)",
        (f"-{db.BASELINE_MINS} minutes",),
    )
    for (peer,) in rows:
        h = _host(peer)
        if h in ("?", "*", "0.0.0.0"):
            continue
        cur[h] = cur.get(h, 0) + 1
    if not cur:
        return
    for h, cnt in list(cur.items()):
        avg = db._execute(
            "SELECT COUNT(*)/? FROM network_events WHERE peer LIKE ?",
            (db.EVENT_RETENTION_DAYS, f"{h}:%"),
        )[0][0]
        if avg and cnt >= avg * db.BASELINE_FACTOR and cnt >= 10:
            db.add_alert("medium", "conn_spike",
                         translations.fmt("alert_conn_spike", ip=h, n=cnt,
                                          mins=db.BASELINE_MINS, avg=int(avg)))


# ========== Respons aktif ==========
_BLOCK_CHAIN = "NW_BLOCK"


def _valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except (ValueError, TypeError):
        return False


def _iptables_rc(*args):
    """Jalankan iptables, kembalikan exit code (0 = sukses)."""
    cmd = ["iptables", *args]
    if os.geteuid() != 0:
        cmd = ["sudo", "-n"] + cmd
    try:
        return subprocess.run(cmd, capture_output=True, text=True,
                              timeout=10).returncode
    except Exception:
        return 1


def terminate_proc(pid, name="?"):
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        pid = -1
    if pid <= 1:                    # 0/1/negatif = init/self, tolak
        result = "pid tidak valid"
    else:
        out = lc.run(["kill", "-9", str(pid)], use_sudo=True)
        result = "ok" if not out else "; ".join(out)
    db.log_action("web", "kill_9", f"{name}({pid})", result)
    return result


def block_ip(ip):
    """Tambah DROP ke chain NW_BLOCK agar tidak mengacak rule iptables lain."""
    if not _valid_ip(ip):
        result = "IP tidak valid"
    elif not lc.have("iptables"):
        result = "iptables tidak tersedia"
    else:
        _iptables_rc("-N", _BLOCK_CHAIN)                        # buat bila belum ada
        if _iptables_rc("-C", "INPUT", "-j", _BLOCK_CHAIN) != 0:
            _iptables_rc("-A", "INPUT", "-j", _BLOCK_CHAIN)     # sambungkan sekali
        result = "ok" if _iptables_rc("-I", _BLOCK_CHAIN, "1", "-s", ip,
                                      "-j", "DROP") == 0 else "gagal"
    db.log_action("web", "block_ip", ip, result)
    return result


def unblock_ip(ip):
    if not _valid_ip(ip):
        result = "IP tidak valid"
    elif not lc.have("iptables"):
        result = "iptables tidak tersedia"
    else:
        result = "ok" if _iptables_rc("-D", _BLOCK_CHAIN, "-s", ip,
                                      "-j", "DROP") == 0 else "rule tidak ditemukan"
    db.log_action("web", "unblock_ip", ip, result)
    return result


def dispatch(action, payload):
    """Titik masuk /api/action. Hanya izinkan action yang dikenal."""
    a = action
    if a == "kill":
        return {"result": terminate_proc(payload.get("pid"),
                                         payload.get("name", "?"))}
    if a == "block":
        return {"result": block_ip(payload.get("ip"))}
    if a == "unblock":
        return {"result": unblock_ip(payload.get("ip"))}
    return {"result": f"action tidak dikenal: {a}"}


# ========== Scheduler ==========
_sched_on = False


def tick():
    db.snapshot()           # rule ringan (network, ssh, failed_services)
    check_file_access()
    if _audit_available():
        fresh = db.ingest_exec_events(lc.exec_events("recent"))
        check_execve_suspicious(fresh)
    check_portscan()
    check_sudo_burst()
    check_conn_spike()
    notify_new_alerts()


def _loop():
    while True:
        try:
            tick()
        except Exception:
            pass
        time.sleep(max(5, db.SCHED_SECONDS))


def start():
    global _sched_on
    if _sched_on or os.environ.get("NW_SCHEDULER", "1") == "0":
        return
    _sched_on = True
    threading.Thread(target=_loop, daemon=True).start()

