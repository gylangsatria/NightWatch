#!/usr/bin/env bash
# Cek komponen yang dibutuhkan NightWatch. Non-destruktif.
# Kode keluar 1 bila ada komponen WAJIB yang hilang.
set -uo pipefail
cd "$(dirname "$0")"

miss=0
ok()  { printf '  OK      %s\n' "$1"; }
no()  { printf '  HILANG  %s\n' "$1"; miss=$((miss + 1)); }
opt() { printf '  --      %s (opsional)\n' "$1"; }

echo "== Python =="
if command -v python3 >/dev/null; then
    ver=$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])')
    if [ "$(printf '%s\n%s\n' 3.12 "$ver" | sort -V | head -1)" = 3.12 ]; then
        ok "python3 $ver"
    else
        no "python3 >= 3.12 (ada $ver)"
    fi
    python3 -c 'import venv'    2>/dev/null && ok "modul venv"    || no "modul venv (apt: python3-venv)"
    python3 -c 'import sqlite3' 2>/dev/null && ok "modul sqlite3" || no "modul sqlite3"
else
    no "python3"
fi

echo "== Perintah wajib =="
for c in uname uptime hostname who last lastb df ps ss lsof journalctl systemctl dmesg kill; do
    command -v "$c" >/dev/null && ok "$c" || no "$c"
done

echo "== Perintah opsional (fitur audit/block) =="
for c in ausearch aureport auditctl iptables; do
    command -v "$c" >/dev/null && ok "$c" || opt "$c"
done

echo "== Berkas/sumber =="
[ -r /etc/hostname ] && ok "/etc/hostname" || no "/etc/hostname"
for p in /var/log/auth.log /var/log/dpkg.log /var/log/apt/history.log /var/run/utmp; do
    [ -r "$p" ] && ok "$p" || opt "$p"
done
for d in /var/log/audit /run/systemd/journal; do
    [ -d "$d" ] && ok "$d/" || opt "$d/"
done

echo "== Hak akses =="
if [ "$(id -u)" = 0 ]; then
    ok "root (akses penuh: lastb/dmesg/ausearch)"
else
    printf '  --      bukan root; butuh sudo -n untuk lastb/dmesg/ausearch\n'
fi

echo
if [ "$miss" = 0 ]; then
    echo "Semua komponen wajib tersedia."
else
    echo "$miss komponen wajib hilang."
fi
exit "$(( miss > 0 ))"
