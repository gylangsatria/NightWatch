#!/usr/bin/env bash
# Hapus total instalasi NightWatch: service, venv, data, container (bila ada).
# Pakai: ./uninstall.sh [-y]
set -euo pipefail
cd "$(dirname "$0")"
root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi; }

if [ "${1:-}" != "-y" ]; then
    read -r -p "Hapus service, .venv, dan data/ (riwayat alert hilang)? [y/N] " a
    case "$a" in y|Y) ;; *) echo "batal."; exit 0 ;; esac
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

if command -v docker >/dev/null && [ -f docker-compose.yml ]; then
    docker compose down -v --rmi local >/dev/null 2>&1 || true
    echo "container/volume/image docker dihapus (bila ada)"
fi

echo "Selesai. Berkas sumber tetap utuh; paket apt (lsof, auditd, iptables) tidak dihapus karena dipakai sistem."
