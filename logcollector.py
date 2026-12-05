"""
logcollector.py — Kumpulkan log dari berbagai sumber bawaan Linux.
Semua fungsi mengembalikan dict/list siap-JSON untuk Flask.
"""
import os
import re
import subprocess
import shutil
import time
from datetime import datetime

_cache = {}


def cached(ttl):
    """Memo sederhana: pakai ulang hasil kolektor dalam `ttl` detik."""
    def deco(fn):
        def wrap(*a, **k):
            key = (fn.__name__, a, tuple(sorted(k.items())))
            hit = _cache.get(key)
            now = time.monotonic()
            if hit and now - hit[0] < ttl:
                return hit[1]
            val = fn(*a, **k)
            _cache[key] = (now, val)
            return val
        wrap.__name__ = fn.__name__
        return wrap
    return deco


# ========== Helper ==========
def run(cmd, timeout=10, use_sudo=False):
    """Jalankan perintah shell, kembalikan stdout sebagai list baris."""
    try:
        if use_sudo and os.geteuid() != 0:
            cmd = ["sudo", "-n"] + cmd  # -n = non-interactive; lewati bila sudah root
        out = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return (out.stdout or "").splitlines()
    except Exception as e:
        return [f"[error] {e}"]


def have(cmd):
    return shutil.which(cmd) is not None


def hostname():
    try:
        with open("/etc/hostname", "r") as f:
            v = f.read().strip()
            if v:
                return v
    except Exception:
        pass
    lines = run(["hostname"])
    return lines[0] if lines else "-"


def read_file(path, tail=200):
    if not os.path.isfile(path) or not os.access(path, os.R_OK):
        return [f"(tidak bisa baca {path})"]
    try:
        with open(path, "r", errors="ignore") as f:
            lines = f.readlines()
        return [l.rstrip("\n") for l in lines[-tail:]]
    except Exception as e:
        return [f"[error] {e}"]


# ========== Summary ==========
def _disk():
    """Tampilkan disk HOST bila /hostfs ter-mount, else filesystem container."""
    if os.path.isdir("/hostfs"):
        return run(["df", "-h", "/hostfs"])
    return run(["df", "-h", "/", "/home"])


@cached(5)
def failed_services():
    return run(["systemctl", "list-units", "--failed", "--no-pager", "--no-legend"])


@cached(5)
def summary():
    return {
        "hostname": hostname(),
        "kernel":   (run(["uname", "-r"]) or ["-"])[0],
        "uptime":   " ".join(run(["uptime", "-p"])) or "-",
        "time":     datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "who":      run(["who"]),
        "last":     run(["last", "-n", "8"])[:-1],   # buang baris wtmp kosong
        "lastb":    run(["lastb", "-n", "8"], use_sudo=True)[:8] if have("lastb") else [],
        "failed_services": failed_services(),
        "disk":     _disk(),
    }


# ========== Auth ==========
@cached(5)
def auth(since="24 hours ago"):
    return {
        "journal": run([
            "journalctl", "--since", since,
            "-u", "ssh", "-u", "sshd", "-u", "sudo", "-u", "systemd-logind",
            "--no-pager", "-n", "200"
        ]),
        "auth_log": read_file("/var/log/auth.log", tail=200),
    }


# ========== Syslog ==========
@cached(5)
def syslog(since="2 hours ago"):
    return {
        "errors": run(["journalctl", "--since", since, "-p", "err", "--no-pager", "-n", "200"]),
        "dmesg":  run(["dmesg", "-T"], use_sudo=True)[-100:],
    }


# ========== Audit ==========
@cached(10)
def audit():
    if not have("ausearch"):
        return {"available": False, "message": "alat audit tidak tersedia di image"}
    if not os.path.isdir("/var/log/audit"):
        return {"available": False,
                "message": "/var/log/audit tidak ada di host (auditd belum diaktifkan di host)"}
    return {
        "available": True,
        "summary": run(["aureport", "--summary"], use_sudo=True),
        "execve":  run(["ausearch", "-m", "execve", "-ts", "today"], use_sudo=True)[-200:],
        "logins":  run(["ausearch", "-m", "USER_LOGIN", "-ts", "today"], use_sudo=True)[-100:],
    }


# ========== Network ==========
@cached(5)
def network():
    return {
        "listening":   run(["ss", "-tulpn"]),
        "established": run(["ss", "-tunp", "state", "established"]),
        "lsof":        run(["lsof", "-i", "-P", "-n"])[:50] if have("lsof") else [],
    }


# ========== Processes ==========
@cached(5)
def processes():
    return {
        "top_cpu":  run(["ps", "aux", "--sort=-%cpu"])[:20],
        "top_mem":  run(["ps", "aux", "--sort=-%mem"])[:20],
        "user_proc": run(["ps", "-u", os.environ.get("USER", "root"),
                          "-o", "pid,ppid,stat,etime,cmd"])[:40],
    }


# ========== History (semua user) ==========
def _homes():
    """Direktori home untuk scan: /root + /host_home/* (mount dari host /home)."""
    homes = ["/root"]
    for base in ("/host_home", "/home"):
        if os.path.isdir(base):
            for u in sorted(os.listdir(base)):
                p = os.path.join(base, u)
                if os.path.isdir(p) and not u.startswith("."):
                    homes.append(p)
    # dedupe, urut stabil
    seen, out = set(), []
    for h in homes:
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out


def _fish_commands(home, tail=200):
    """Baca fish_history lalu ambil baris perintah (format '- cmd: ...')."""
    p = os.path.join(home, ".local", "share", "fish", "fish_history")
    cmds = []
    for l in read_file(p, tail=tail * 2):
        l = l.strip()
        if l.startswith("- cmd:"):
            cmds.append(l[len("- cmd:"):].strip())
    return cmds[-tail:]


@cached(10)
def history():
    homes = _homes()
    bash = [l for h in homes for l in read_file(os.path.join(h, ".bash_history"), tail=100)]
    zsh = [l for h in homes for l in read_file(os.path.join(h, ".zsh_history"), tail=100)]
    fish = [c for h in homes for c in _fish_commands(h, tail=100)]
    return {
        "users": [os.path.basename(h) if h != "/root" else "root" for h in homes],
        "bash":  bash[-200:],
        "zsh":   zsh[-200:],
        "fish":  fish[-200:],
    }


# ========== Packages ==========
@cached(10)
def packages():
    return {
        "dpkg":        read_file("/var/log/dpkg.log", tail=100),
        "apt_history": read_file("/var/log/apt/history.log", tail=100),
    }


# ========== Keyword search (lintas sumber) ==========
def keyword_search(keyword, since="24 hours ago"):
    """Cari keyword di journalctl + auth.log + bash_history."""
    if not keyword:
        return {}
    safe = re.escape(keyword)
    jargs = ["journalctl", "--no-pager", "-g", safe, "-n", "100"]
    if since and since != "all":
        jargs = ["journalctl", "--since", since, "--no-pager", "-g", safe, "-n", "100"]
    hist = []
    for h in _homes():
        hist += [l for l in read_file(os.path.join(h, ".bash_history"), tail=500) if keyword in l]
        hist += [l for l in read_file(os.path.join(h, ".zsh_history"), tail=500) if keyword in l]
        hist += [c for c in _fish_commands(h, tail=250) if keyword in c]
    return {
        "journal": run(jargs),
        "auth":    [l for l in read_file("/var/log/auth.log", tail=1000) if keyword in l][-100:],
        "history": hist[-100:],
    }