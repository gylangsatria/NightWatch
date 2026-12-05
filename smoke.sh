#!/usr/bin/env bash
# Smoke test end-to-end: nyalakan server (DB sementara), uji UI + API + CLI + fail-closed.
# Non-destruktif. Kode keluar 1 bila ada kegagalan.
set -uo pipefail
cd "$(dirname "$0")"

command -v curl >/dev/null || { echo "curl tidak ada"; exit 1; }

PORT="${SMOKE_PORT:-5099}"
URL="http://127.0.0.1:$PORT"
DB="$(mktemp -u /tmp/nw_smoke_XXXXXX.db)"
VENV="$(mktemp -d /tmp/nw_smoke_venv_XXXXXX)"
fail=0
pass() { printf '  OK      %s\n' "$1"; }
bad()  { printf '  GAGAL   %s\n' "$1"; fail=$((fail + 1)); }

cleanup() { [ -n "${SRV:-}" ] && kill "$SRV" 2>/dev/null; rm -rf "$DB"* "$VENV"; }
trap cleanup EXIT

wait_ready() {
    for _ in $(seq 1 40); do
        curl -fsS "$URL/api/summary" >/dev/null 2>&1 && return 0
        sleep 0.5
    done
    return 1
}

echo "== Siapkan venv & dependensi =="
python3 -m venv "$VENV" && "$VENV/bin/pip" -q install -r requirements.txt \
    || { echo "gagal menyiapkan venv"; exit 1; }

echo "== Nyalakan server (PORT=$PORT) =="
PORT="$PORT" NW_DB="$DB" NW_SCHEDULER=0 "$VENV/bin/python" app.py >/tmp/nw_smoke.log 2>&1 &
SRV=$!
wait_ready || { echo "server tak siap; log:"; cat /tmp/nw_smoke.log; exit 1; }
pass "server siap"

echo "== Halaman UI =="
for p in / /auth /syslog /network /processes /audit /history /packages /alerts /events /timeline /rules /search /settings; do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$URL$p")
    [ "$code" = 200 ] && pass "GET $p" || bad "GET $p (HTTP $code)"
done

echo "== API (harus JSON valid) =="
for e in summary alerts events rules auth network processes search syslog history packages audit exec fim timeline settings; do
    body=$(curl -fsS --max-time 10 "$URL/api/$e") || { bad "GET /api/$e"; continue; }
    if python3 -c 'import sys, json; json.loads(sys.argv[1])' "$body" 2>/dev/null; then
        pass "GET /api/$e"
    else
        bad "GET /api/$e (JSON tak valid)"
    fi
done

echo "== Fail-closed: aksi tanpa NW_ALLOW_ACTIONS =="
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -X POST \
    -H 'Content-Type: application/json' \
    -d '{"action":"block","ip":"203.0.113.9","confirm":"yes"}' "$URL/api/action")
[ "$code" = 403 ] && pass "POST /api/action ditolak (403)" || bad "POST /api/action (HTTP $code, harusnya 403)"

echo "== CLI nightwatch.py =="
for cmd in status rules timeline alerts; do
    python3 nightwatch.py --url "$URL" $cmd >/dev/null 2>&1 \
        && pass "CLI $cmd" || bad "CLI $cmd"
done
python3 nightwatch.py --url "$URL" search cron >/dev/null 2>&1 \
    && pass "CLI search" || bad "CLI search"
python3 nightwatch.py --url "$URL" block 203.0.113.9 >/dev/null 2>&1 \
    && bad "CLI block harusnya gagal-tertutup" || pass "CLI block gagal-tertutup"

echo "== Basic auth (NW_AUTH_PASS) =="
kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null
PORT="$PORT" NW_DB="$DB" NW_AUTH_PASS="rahasia" NW_SCHEDULER=0 "$VENV/bin/python" app.py \
    >>/tmp/nw_smoke.log 2>&1 &
SRV=$!
for _ in $(seq 1 40); do curl -s -o /dev/null "$URL/api/summary" 2>/dev/null && break; sleep 0.5; done
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$URL/api/summary")
[ "$code" = 401 ] && pass "tanpa kredensial -> 401" || bad "tanpa kredensial (HTTP $code)"
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -u admin:rahasia "$URL/api/summary")
[ "$code" = 200 ] && pass "kredensial benar -> 200" || bad "kredensial benar (HTTP $code)"

echo
if [ "$fail" = 0 ]; then
    echo "Smoke test lulus."
else
    echo "$fail pemeriksaan gagal."
fi
exit "$(( fail > 0 ))"
