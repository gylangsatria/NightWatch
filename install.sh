#!/usr/bin/env bash
# Pasang & jalankan NightWatch langsung di host (tanpa Docker).
# Pakai: ./install.sh   (sudo dipakai otomatis untuk apt/systemd bila perlu)
set -euo pipefail

cd "$(dirname "$0")"
root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi; }

PY="${PYTHON:-python3}"
command -v "$PY" >/dev/null || { echo "butuh $PY (>= 3.12)" >&2; exit 1; }
ver=$("$PY" -c 'import sys;print("%d.%d"%sys.version_info[:2])')
[ "$(printf '%s\n%s\n' 3.12 "$ver" | sort -V | head -1)" = 3.12 ] \
    || { echo "butuh Python >= 3.12, ada $ver" >&2; exit 1; }

# Alat yang dibaca logcollector/monitor; lewati bila bukan Debian/Ubuntu
if command -v apt-get >/dev/null; then
    root apt-get update -qq || true
    root apt-get install -y --no-install-recommends \
        procps iproute2 util-linux lsof auditd iptables >/dev/null 2>&1 || true
fi

"$PY" -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -r requirements.txt
echo "venv siap. Jalan manual:  .venv/bin/python app.py   ->  http://127.0.0.1:5000"

# Deny-list persisten (IP/proses/path) & direktori karantina (root).
if [ ! -f denylist.json ]; then
    printf '{\n  "ips": [],\n  "procs": [],\n  "paths": []\n}\n' > denylist.json
    echo "denylist.json dibuat (IP/proses/path yang diblokir & dipaksakan)"
fi
root mkdir -p /var/lib/nightwatch/quarantine && root chmod 700 /var/lib/nightwatch/quarantine || true

# Rule auditd execve: sumber argv untuk deteksi command/URL & IoC domain.
# Tanpa ini auditd hanya menulis record file-watch -> argv selalu kosong.
if command -v auditctl >/dev/null && command -v augenrules >/dev/null; then
    root mkdir -p /etc/audit/rules.d
    root tee /etc/audit/rules.d/nightwatch.rules >/dev/null <<'EOF'
# dikelola NightWatch — jangan edit manual
-a always,exit -F arch=b64 -S execve -S execveat -F key=nw_exec
-a always,exit -F arch=b32 -S execve -S execveat -F key=nw_exec
-w /etc/shadow -p r -k nw_cred
-w /etc/gshadow -p r -k nw_cred
-w /etc/sudoers -p r -k nw_cred
EOF
    root systemctl enable --now auditd >/dev/null 2>&1 || true
    root augenrules --load >/dev/null 2>&1 || true
    echo "rule auditd dipasang (execve + read kredensial)"
fi


# Mode service (root, agar bisa baca journal/dmesg/lastb) bila systemd tersedia
if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
    here=$(pwd)
    envf=/etc/nightwatch.env
    # Password dashboard: simpan di berkas 600 (bukan di unit yang world-readable)
    if root test -f "$envf"; then
        pw=$(root sed -n 's/^NW_AUTH_PASS=//p' "$envf")
    else
        pw="${NW_AUTH_PASS:-$("$PY" -c 'import secrets;print(secrets.token_urlsafe(18))')}"
        root tee "$envf" >/dev/null <<EOF
NW_AUTH_USER=admin
NW_AUTH_PASS=$pw
NW_ALLOW_ACTIONS=0
NW_AUTO_RESPONSE=0
EOF
        root chmod 600 "$envf"
    fi
    root tee /etc/systemd/system/nightwatch.service >/dev/null <<EOF
[Unit]
Description=NightWatch log & security monitor
After=network.target

[Service]
WorkingDirectory=$here
EnvironmentFile=$envf
Environment=HOST=127.0.0.1
Environment=PORT=5000
Environment=NW_SCHED_SECONDS=60
ExecStart=$here/.venv/bin/python $here/app.py
Restart=on-failure
User=root
NoNewPrivileges=yes
ProtectHome=read-only

[Install]
WantedBy=multi-user.target
EOF
    root systemctl daemon-reload
    root systemctl enable --now nightwatch.service
    echo "service aktif: systemctl status nightwatch"
    echo "login dashboard: admin / $pw   (ubah di $envf; NW_ALLOW_ACTIONS=0 = kill/block NONAKTIF)"
fi
