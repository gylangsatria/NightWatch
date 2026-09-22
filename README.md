# NightWatch

Log & security monitoring dashboard berbasis web untuk Linux. Menampilkan kondisi **host** (bukan hanya container) — log, proses, jaringan, sejarah shell, paket, plus **snapshot network & alerting berbasis SQLite** — melalui antarmuka Flask ber-UI Tailwind CSS.

`logcollector.py` mengumpulkan data dari alat/berkas bawaan Linux; `db.py` menyimpan riwayat snapshot ke SQLite dan mengevaluasi aturan alert. Seluruh antarmuka dapat berjalan lokal atau di dalam Docker.

---

## Fitur & sumber data

| Halaman | Data yang ditampilkan | Sumber |
| --- | --- | --- |
| Dashboard | hostname, kernel, uptime, sesi aktif, login terakhir, percobaan login gagal, service gagal, penggunaan disk | `hostname`, `uname`, `uptime`, `who`, `last`, `lastb`, `systemctl`, `df` |
| Authentication | journal ssh/sshd/sudo/logind + `/var/log/auth.log` | `journalctl`, `/var/log/auth.log` |
| Syslog | error journal + kernel dmesg | `journalctl -p err`, `dmesg -T` |
| Network | port listening, koneksi established, file terbuka | `ss`, `lsof` |
| Processes | top CPU, top memori, proses user | `ps aux` |
| Audit | ringkasan aureport, execve, login | `aureport`, `ausearch` (butuh auditd di host) |
| Shell History | `bash`, `zsh`, dan `fish` untuk semua user | `~/.bash_history`, `~/.zsh_history`, `~/.local/share/fish/fish_history` |
| Packages | aktivitas dpkg & apt | `/var/log/dpkg.log`, `/var/log/apt/history.log` |
| Alerts | deteksi: port baru terbuka, brute-force SSH, service gagal — tersimpan di SQLite | mesin rule di `db.py` (`ss`, `journalctl`, `systemctl`) |
| Search | kata kunci lintas sumber (journal, auth.log, seluruh history) | `journalctl -g`, `auth.log`, shell history |

Halaman di-refresh otomatis setiap 10–15 detik lewat endpoint API `/api/*`. Snapshot network & alerting disimpan ke **SQLite** (`data/nightwatch.db`) sehingga muncul riwayat lintas polling, bukan hanya sesaat.

---

## Persyaratan

- Python 3.12+ (bila berjalan lokal)
- Linux dengan penunjang: `journalctl` (systemd), `ps`, `ss`, `who`, `last`, `df`, `lsof` (opsional), `systemctl` (untuk alert service gagal)
- SQLite3 (stdlib Python, tanpa dependency tambahan)
- Docker + Docker Compose (opsional, untuk mode container)

---

## Konfigurasi (environment variable)

| Variabel | Default | Keterangan |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | interface Flask; di Docker jadi `0.0.0.0` |
| `PORT` | `5000` | port Flask |
| `TZ` | — | zona waktu (mis. `Asia/Jakarta`); dipakai `datetime('now','localtime')` di SQLite |
| `NW_DB` | `data/nightwatch.db` | lokasi berkas SQLite (relative terhadap direktori proyek) |

---

## Menjalankan secara lokal

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python app.py
# buka http://127.0.0.1:5000
```

Semua perintah berjalan tanpa `sudo` bila user sudah `root`. Bila bukan root, perintah yang butuh akses (mis. `lastb`, `dmesg`) otomatis memakai `sudo -n` — pastikan user memiliki hak tanpa kata sandi (`sudo` non-interactive).

---

## Menjalankan dengan Docker (lihat kondisi HOST)

`docker-compose.yml` terkonfigurasi agar container membaca resource host, bukan hanya isi container:

```bash
docker compose up -d --build
# buka http://<IP-host>:5000
```

Yang dibagikan/tambahan pada container:

- `pid: "host"` — `ps`/`lsof` melihat proses host (lewat `/proc` host).
- `network_mode: "host"` — `ss`/`lsof` melihat socket & koneksi host. Karena itu tidak ada `ports:` di compose; port `5000` dipakai langsung di host.
- Mount read-only: `/var/log` (journal, auth.log, dpkg/apt, wtmp/btmp), `/etc/passwd`+`/etc/group` (resolve nama user), `/etc/hostname`, `/etc/machine-id`, `/run/log/journal`, `/run/systemd/journal`, `/var/run/utmp`, history root, `/home` (sebagai `/host_home`), dan `/:` (sebagai `/hostfs`).
- `cap_add: SYS_PTRACE, SYSLOG` + `seccomp=unconfined` — izin baca `dmesg` dan proses lain.

## Mode container vs host

| Aspek | Tanpa mount | Dengan `docker-compose.yml` ini |
| --- | --- | --- |
| Proses | hanya container | seluruh host |
| Network | namespace container | socket host |
| Disk | filesystem overlay container | `/hostfs` = disk host |
| Journal/log | — | journal + `/var/log` host |
| History | — | `bash`/`zsh`/`fish` semua user |

---

## Batasan

- **Audit** hanya tampil bila auditd benar-benar aktif di host (perlu `/var/log/audit`). Pesan peringatan akan tampil bila belum aktif.
- Mount `/home:/host_home:ro` dan `/:` membutuhkan izin Docker yang memadai.
- `network_mode: host` memakai port `5000` langsung di host — pastikan tidak bentrok.
- Alert & snapshot tersimpan di volume named `nightwatch-data` (mount ke `/app/data`); bila dijalankan lokal, DB ada di `data/nightwatch.db` (di-gitignore).
- **Poll-driven**: snapshot & aturan alert hanya berjalan saat ada yang membuka halaman (pemicu `/api/alerts`, `/api/events`). Bila ingin evaluasi mengalir tanpa UI dibuka, tambahkan scheduler (`cron`/`asyncio`) — belum ada.
- Saat menambah berkas `.py` baru, image perlu dibangun ulang (`docker compose up -d --build`) karena Dockerfile hanya menyalin file yang terdaftar eksplisit.

## Alerting (SQLite)

`db.py` menyimpan snapshot listening & koneksi, lalu mengevaluasi aturan alert pada setiap polling:

| Rule | Sumber | Trigger |
| --- | --- | --- |
| `new_listening_port` | `ss -tulpn` (dibanding snapshot sebelumnya) | port yang belum pernah terlihat terbuka |
| `ssh_bruteforce` | `journalctl -g "Failed password"` | ≥ 10 login gagal dalam 10 menit |
| `failed_services` | `systemctl list-units --failed` | ada service gagal |

Alert di-dedupe via **cooldown** (5 menit per rule + hanya saat belum dibaca) agar tidak spam. Tandai dibaca lewat halaman `/alerts`; jumlah belum-dibaca tampil sebagai badge merah di menu.

---

## Struktur proyek

```
app.py            # Aplikasi Flask: halaman & endpoint API
logcollector.py   # Pengumpul data dari alat/berkas Linux (return siap-JSON)
db.py             # SQLite (snapshot network, riwayat) + mesin alerting
templates/        # Halaman Jinja2 dengan Tailwind CSS
static/logo.svg   # Logo aplikasi
Dockerfile        # Image container + alat log yang dibutuhkan
docker-compose.yml# Konfigurasi container agar melihat host
entrypoint.sh     # Set env HOST/PORT lalu jalankan flask
```

---

## API

| Endpoint | Keterangan |
| --- | --- |
| `/api/summary` | Ringkasan dashboard |
| `/api/auth` | journal auth + auth.log |
| `/api/syslog` | error journal + dmesg |
| `/api/network` | listening, established, lsof |
| `/api/processes` | top CPU/memori, proses user |
| `/api/audit` | ringkasan audit |
| `/api/history` | bash/zsh/fish semua user |
| `/api/packages` | dpkg + apt |
| `/api/search?q=...&since=...` | pencarian lintas sumber |
| `/api/alerts[?unseen=1]` | daftar alert (atau hanya yang belum dibaca) |
| `/api/alerts/seen` (POST) | tandai alert dibaca (`{"id":...}` atau tandai semua) |
| `/api/events` | riwayat koneksi & port listening dari SQLite |
