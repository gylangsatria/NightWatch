# Roadmap — NightWatch menuju EDR

> **Arsip (2026-12-05).** Roadmap ini sudah selesai: MVP 1–9 (kecuali TUI opsional)
> terimplementasi. Disimpan sebagai catatan historis; lihat README untuk status terkini.

Dokumen kerja. Fokus: dari "log dashboard + 8 rule threshold + kill/block" menjadi
host-based EDR (telemetri dalam, deteksi behavioral, response, investigasi).

Prinsip: telemetri dulu (process tree, file integrity, persistence), baru deteksi,
lalu response & investigasi. Deteksi harus bisa ditambah tanpa ubah kode.

---

## Gap saat ini

- Telemetri execve hanya ambil `exe=` (`monitor.py`), **tanpa `ppid`/argv** → tak ada process tree.
- Rule **hardcoded** di `db.py`/`monitor.py` → tak bisa ditambah tanpa ubah kode.
- Auditd rule dipasang **runtime** (`auditctl -w`) → **hilang saat reboot**.
- Tak ada **File Integrity Monitoring** (deteksi akses, bukan perubahan isi).
- Response: `kill -9` per-PID (bukan tree), `block` per-IP (bukan isolasi).
- Auth single-user, nonaktif default; tak ada **RBAC**.
- Tak ada **timeline/korelasi** & **case grouping**.

---

## Tier 1 — fondasi EDR

| Tambahan | Kenapa | Sentuh |
| --- | --- | --- |
| **Process tree + argv** (parse `ppid`, `comm`, `proctitle`/`a0..a3` dari ausearch) | Inti EDR: lihat "nginx → sh → curl 1.2.3.4" | `monitor.py`, tabel baru `exec_events` |
| **Persist auditd rules** ke `/etc/audit/rules.d/nightwatch.rules` | rule bertahan lintas reboot | `monitor.py`, `install.sh` |
| **FIM** (hash sha256 baseline + diff pada `/etc`, `/bin`, `/usr/bin`, `~/.ssh/authorized_keys`, `crontabs`, `systemd/*.service`) | Deteksi modifikasi, bukan sekadar akses | `monitor.py`, tabel `file_hashes` |
| **Rule eksternal** (YAML/JSON) | Tambah deteksi tanpa ubah kode | loader di `db.py` |
| **Allowlist** (IP/proses/kriteria) | Cegah auto-block melukai diri sendiri | `monitor.py` |

## Tier 2 — deteksi behavioral

- **Reverse shell**: shell (`sh`/`bash`/`nc`) punya socket keluar ke IP eksternal → join `exec_events` + `network_events` by pid.
- **LOLBins / piped execution**: `curl|bash`, `wget|sh`, `base64 -d|sh` (dari argv).
- **Persistence**: user baru, perubahan sudoers, authorized_keys baru, systemd unit baru, `ld.so.preload`.
- **Credential access**: baca `/etc/shadow`, `~/.ssh/id_*`.
- **Crypto-miner**: CPU tinggi + koneksi ke port pool umum.
- **Rare-process / rare-peer baseline** (perluas pola `conn_spike`).
- **Threat-intel lokal** (file IoC: IP/hash/domain) dicek ke network + hash execve.
- **Tag MITRE ATT&CK** per rule (untuk laporan).

## Tier 3 — response & investigasi

- **Kill process tree** (process group/descendants), **network isolation** (drop semua kecuali management), **quarantine file** (pindah + simpan hash).
- **Playbook/auto-response** dengan guard allowlist (mis. auto-block `ssh_bruteforce`).
- **Timeline view** terpadu (auth + execve + network + file per host, bisa difilter).
- **Case grouping + catatan analis** (status open/triage/closed) di atas tabel `alerts`.
- **Pivot**: klik PID → lihat ancestry + koneksi + file yang disentuh.

## Tier 4 — platform (bila multi-host)

- **Arsitektur server+agent** atau kirim ke SIEM (**syslog CEF/JSON**); webhook sudah ada, tinggal tambah forwarder.
- **RBAC** (viewer/analyst/admin) + auth default-on, agar kill/block tak sembarang orang.
- **Tamper protection** (proteksi agent/DB/log) + audit trail aksi append-only.

---

## Optimasi performa & arsitektur

Beban ada di **pengumpulan data** (spawn `journalctl`/`ss`/`ps`/`lsof`/`auditctl`), bukan di UI.
Ganti front-end tak menurunkan beban; yang menurunkan adalah arsitektur & cara pengumpulan.

| Tambahan | Kenapa | Sentuh |
| --- | --- | --- |
| **Pisah core collector (daemon) dari UI**; klien tipis baca API/SQLite | arsitektur EDR; klien apa pun jadi ringan | `app.py` → `core/` + `api.py` |
| **Event-driven** (`journalctl -f`, auditd realtime/netlink) ganti poll berkala | hapus spawn subprocess berulang | `logcollector.py`, `monitor.py` |
| **Self-host Tailwind** (buang CDN `cdn.tailwindcss.com`) | cepat, offline, tanpa dependensi eksternal | `templates/base.html`, `static/` |
| **WSGI ringan** (mis. `waitress`, pure-Python) ganti dev server | stabil & multi-worker, tanpa C deps | `app.py`, `requirements.txt`, `entrypoint.sh` |
| **Akses dari mesin lain** (bind `127.0.0.1`) | browser + service root tak menambah attack surface di host terpantau | `install.sh`, docs |

## Rasa aplikasi Linux (CLI/TUI)

Klien tipis di atas API/SQLite yang sama — tanpa deps GUI. Pakai `argparse` + `urllib` (stdlib),
exit code untuk scripting; endpoint/token di `~/.config/nightwatch/`.

| Perintah | Fungsi |
| --- | --- |
| `nightwatch status` | ringkasan host (hostname, uptime, failed services, disk) |
| `nightwatch alerts [--unseen] [--watch]` | daftar alert; `--watch` poll berkala |
| `nightwatch events [--kind conn\|port] [--follow]` | riwayat koneksi/port; `--follow` tail |
| `nightwatch search <kata> [--since]` | pencarian lintas sumber |
| `nightwatch rules` | status rule + log aksi |
| `nightwatch block <ip>` / `unblock <ip>` | via API; tetap kena `NW_ALLOW_ACTIONS` + `confirm` |
| `nightwatch kill <pid>` | via API; butuh konfirmasi |
| TUI (curses) | opsional, panel dashboard + alerts |

Prinsip: **web tetap klien utama** (remote, lintas OS); CLI/TUI adalah klien tambahan, bukan pengganti.

## MVP (urutan implementasi)

Status: **1–9 selesai** (TUI opsional belum). Event-driven execve via `tail audit.log` (`NW_STREAM`), pemisahan peran `NW_ROLE` (all/collector/web), CLI `nightwatch.py`.

1. Process tree + argv (`exec_events` + parser ausearch) → membuka hampir semua deteksi Tier 2.
2. Persist auditd rules + perluas watch (`/var/spool/cron`, `/etc/cron*`, `authorized_keys`).
3. FIM (baseline hash + alert perubahan).
4. Rule eksternal (YAML) + allowlist.
5. Timeline view + reverse-shell rule.
6. Optimasi murah: self-host Tailwind, WSGI ringan, bind `127.0.0.1`.
7. Event-driven collection (journalctl -f / auditd realtime) ganti polling.
8. Pisah core collector (daemon) + API.
9. CLI `nightwatch` (klien tipis) + TUI opsional.

Alasan urutan: 1–2 menutup lubang telemetri; 3–4 membuat deteksi bisa dikembangkan tanpa sentuh
kode; 5 UI investigasi; 6–9 menurunkan beban dan menambah rasa aplikasi Linux tanpa mengubah model
web yang sudah jalan.


---

## Threat model & catatan

- Host-based, asumsi penyerang lokal/remote yang sudah dapat foothold.
- Auto-response **wajib** punya allowlist (IP manajemen, proses kritis) agar tidak menendang diri sendiri.
- Cron saat ini hanya terpantau lewat efek samping (lihat Tier 1–2); perubahan crontab user di
  `/var/spool/cron/crontabs/*` belum terawasi (di luar default watch `/etc`).
