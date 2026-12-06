"""
logcollector.py — Kumpulkan log dari berbagai sumber bawaan Linux.
Semua fungsi mengembalikan dict/list siap-JSON untuk Flask.
"""
import hashlib
import os
import re
import shutil
import stat
import subprocess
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


# ========== File Integrity Monitoring ==========
def _hash_file(path, max_bytes):
    """sha256 + metadata sebuah file biasa; None bila bukan regular file/terlalu besar."""
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return {
            "path": path,
            "sha256": h.hexdigest(),
            "size": st.st_size,
            "mtime": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
        }
    except OSError:
        return None


def hash_tree(paths, max_bytes=5_000_000):
    """Hash semua regular file di bawah `paths` (file atau direktori)."""
    out, seen = [], set()
    for root in paths:
        if os.path.isfile(root):
            candidates = [root]
        elif os.path.isdir(root):
            candidates = [os.path.join(dp, n) for dp, _, ns in os.walk(root) for n in ns]
        else:
            continue
        for f in candidates:
            if f in seen:
                continue
            seen.add(f)
            info = _hash_file(f, max_bytes)
            if info:
                out.append(info)
    return out


# ========== Summary ==========
# Filesystem pseudo yang tak perlu ditampilkan di "disk usage".
_PSEUDO_FS = {"tmpfs", "devtmpfs", "overlay", "squashfs", "ramfs", "efivarfs",
              "proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue",
              "hugetlbfs", "debugfs", "tracefs", "securityfs", "pstore", "bpf",
              "configfs", "fusectl", "nsfs", "udev", "shm", "none", "systemd-1",
              "binfmt_misc", "autofs"}


def _filter_df(lines):
    """Sisakan disk/media nyata dari output `df` (buang tmpfs/overlay/proc/...).

    Block device (/dev/*), jaringan (NFS/CIFS), dan mount media (`/media`,
    `/mnt`, `/run/media`) dipertahankan; baris header tetap di depan.
    """
    if not lines:
        return []
    keep = [lines[0]]
    for ln in lines[1:]:
        parts = ln.split()
        if len(parts) < 6:
            continue
        fs, mount = parts[0], parts[-1]
        if fs in _PSEUDO_FS:
            continue
        if mount.startswith(("/proc", "/sys", "/dev")) \
                or mount == "/run" \
                or (mount.startswith("/run/") and not mount.startswith("/run/media")):
            continue
        keep.append(ln)
    return keep


def _disk():
    """Semua disk/media nyata + usage. Dinamis: mengikuti mount saat perangkat
    dihubungkan/dilepas. Bila /hostfs (Docker) ter-mount, pakai itu."""
    if os.path.isdir("/hostfs"):
        host = run(["df", "-hP", "/hostfs"])
        if len(host) > 1:
            return host
    return _filter_df(run(["df", "-hP"]))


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


# ========== Exec events (process tree + argv) ==========
_AUDIT_ID = re.compile(r"audit\((\d+)(?:\.\d+)?:(\d+)\)")
_KV = re.compile(r'(\w+)=("[^"]*"|[^\s"]+)')
# execve=59 / execveat=322 (x86_64), execve=221 / execveat=281 (aarch64)
_EXEC_SYSCALLS = {"59", "322", "221", "281"}


def _decode(v):
    """auditd menulis argumen sebagai \"quoted\" atau hex bila ada non-printable."""
    if v.startswith('"') and v.endswith('"'):
        return v[1:-1]
    try:
        return bytes.fromhex(v).decode("utf-8", "replace")
    except ValueError:
        return v


def _parse_execve(lines):
    """Gabungkan record SYSCALL + EXECVE per audit-id jadi satu event execve.

    Record SYSCALL non-execve (mis. dari rule file-watch `nw_watch`) dibuang —
    tanpa filter itu setiap penulisan file tampak sebagai proses baru.
    """
    events = {}
    for line in lines:
        m = _AUDIT_ID.search(line)
        if not m:
            continue
        seq = int(m.group(2))
        kind = re.match(r"type=(\w+)", line)
        kname = kind.group(1) if kind else ""
        fields = dict(_KV.findall(line))
        if kname == "SYSCALL" and fields.get("syscall") not in _EXEC_SYSCALLS:
            events.pop(seq, None)
            continue
        ev = events.setdefault(seq, {"seq": seq, "epoch": int(m.group(1)), "argv": []})
        if kname == "SYSCALL":
            for k in ("pid", "ppid", "uid"):
                if fields.get(k, "").isdigit():
                    ev[k] = int(fields[k])
            ev["comm"] = _decode(fields.get("comm", ""))
            ev["exe"] = _decode(fields.get("exe", ""))
        elif kname == "EXECVE":
            argc = int(fields.get("argc", 0) or 0)
            ev["argv"] = [_decode(fields[f"a{i}"]) for i in range(argc) if f"a{i}" in fields]
    out = []
    for ev in events.values():
        if "pid" not in ev:
            continue
        ev["ts"] = datetime.fromtimestamp(ev["epoch"]).strftime("%Y-%m-%d %H:%M:%S")
        ev["argv"] = " ".join(ev["argv"])
        out.append(ev)
    out.sort(key=lambda e: e["seq"])
    return out


def exec_events(since="recent"):
    """Eksekusi proses (execve) dari auditd: pid, ppid, comm, exe, argv."""
    if not have("ausearch"):
        return []
    return _parse_execve(run(["ausearch", "-m", "execve", "-ts", since],
                             use_sudo=True))[-200:]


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


# ========== Self-check (runnable: python logcollector.py) ==========
if __name__ == "__main__":
    sample = [
        'type=SYSCALL msg=audit(1733392800.10:456): arch=c000003e syscall=59 '
        'success=yes ppid=1234 pid=5678 auid=1000 uid=0 gid=0 comm="curl" '
        'exe="/usr/bin/curl" key=(null)',
        'type=EXECVE msg=audit(1733392800.10:456): argc=3 a0="curl" a1="-s" '
        'a2=2f746d702f782e7368',
        'type=SYSCALL msg=audit(1733392800.20:457): syscall=59 success=yes '
        'ppid=5678 pid=5679 uid=0 comm="x.sh" exe="/tmp/x.sh" key=(null)',
        'type=EXECVE msg=audit(1733392800.20:457): argc=1 a0=2f746d702f782e7368',
    ]
    ev = _parse_execve(sample)
    assert len(ev) == 2, ev
    assert ev[0]["pid"] == 5678 and ev[0]["ppid"] == 1234, ev[0]
    assert ev[0]["argv"] == "curl -s /tmp/x.sh", ev[0]["argv"]
    assert ev[1]["exe"] == "/tmp/x.sh", ev[1]["exe"]
    print(f"[ok] logcollector _parse_execve valid ({len(ev)} event)")

    df = [
        "Filesystem      Size  Used Avail Use% Mounted on",
        "/dev/sdb1       932G  512G  373G  58% /",
        "/dev/sdb2       512M  6.1M  506M   2% /boot/efi",
        "/dev/sdc1        15G   10G  5.0G  67% /media/usb",
        "overlay         932G  512G  373G  58% /var/lib/docker/overlay2/x",
        "tmpfs           3.2G  1.1M  3.2G   1% /run",
        "devtmpfs        3.1G     0  3.1G   0% /dev",
        "proc               0     0     0    - /proc",
    ]
    real = _filter_df(df)
    assert real[0].startswith("Filesystem"), real
    devs = [l.split()[0] for l in real[1:]]
    assert devs == ["/dev/sdb1", "/dev/sdb2", "/dev/sdc1"], devs
    print(f"[ok] logcollector _filter_df valid ({len(devs)} media nyata)")
