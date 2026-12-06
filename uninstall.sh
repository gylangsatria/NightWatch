#!/usr/bin/env bash
# Hapus total instalasi NightWatch: service, env, venv, data, container,
# rule auditd, dan chain iptables NW_BLOCK (bila ada).
# Pakai: ./uninstall.sh [-y]
set -euo pipefail
cd "$(dirname "$0")"
root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi; }

if [ "${1:-}" != "-y" ]; then
    read -r -p "Hapus service, .venv, dan data/ (riwayat alert hilang)? [y/N] " a || true
    case "${a:-}" in y|Y) ;; *) echo "batal."; exit 0 ;; esac
fi

if command -v systemctl >/dev/null && [ -f /etc/systemd/system/nightwatch.service ]; then
    root systemctl disable --now nightwatch.service || true
    root rm -f /etc/systemd/system/nightwatch.service
    root systemctl daemon-reload || true
    echo "service nightwatch dihapus"
fi
if [ -f /etc/nightwatch.env ]; then
    root rm -f /etc/nightwatch.env
    echo "env rahasia (/etc/nightwatch.env) dihapus"
fi

rm -rf .venv data __pycache__ */__pycache__
echo "venv & data dihapus"

# Rule auditd yang dipasang NightWatch (file rules.d + watch runtime)
rules_file=/etc/audit/rules.d/nightwatch.rules
if [ -f "$rules_file" ]; then
    if command -v auditctl >/dev/null; then
        for p in $(awk '/^-w /{print $2}' "$rules_file"); do
            root auditctl -W -w "$p" -p wa -k nw_watch 2>/dev/null || true
        done
    fi
    root rm -f "$rules_file"
    if command -v augenrules >/dev/null; then root augenrules --load || true; fi
    echo "rule auditd NightWatch dihapus"
fi

# Chain iptables NW_BLOCK (jump di INPUT + rule DROP di dalamnya)
if command -v iptables >/dev/null; then
    root iptables -D INPUT -j NW_BLOCK 2>/dev/null || true
    root iptables -F NW_BLOCK 2>/dev/null || true
    root iptables -X NW_BLOCK 2>/dev/null || true
    root iptables -D INPUT -j NW_ISO 2>/dev/null || true
    root iptables -F NW_ISO 2>/dev/null || true
    root iptables -X NW_ISO 2>/dev/null || true
    echo "chain iptables NW_BLOCK & NW_ISO dihapus (bila ada)"
fi

if command -v docker >/dev/null && [ -f docker-compose.yml ]; then
    docker compose down -v --rmi local >/dev/null 2>&1 || true
    echo "container/volume/image docker dihapus (bila ada)"
fi

echo "Selesai. Berkas sumber, rules.json/allowlist.json, dan paket apt (lsof, auditd, iptables) tidak dihapus karena dipakai sistem/dimiliki user."
