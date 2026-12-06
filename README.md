# NightWatch

Log & security monitoring dashboard berbasis web untuk Linux. Menampilkan kondisi **host** (bukan hanya container) — log, proses, jaringan, sejarah shell, paket, plus **snapshot network & alerting berbasis SQLite** — melalui antarmuka Flask ber-UI Tailwind CSS.

`logcollector.py` mengumpulkan data dari alat/berkas bawaan Linux; `db.py` menyimpan riwayat snapshot ke SQLite dan mengevaluasi aturan alert. Seluruh antarmuka dapat berjalan lokal atau di dalam Docker.

Pertanyaan umum soal pemasangan, konfigurasi, deteksi, dan keamanan ada di **[F.A.Q.md](F.A.Q.md)**.

---

Pertanyaan umum soal pemasangan, konfigurasi, deteksi, dan keamanan ada di **[F.A.Q.md](F.A.Q.md)**.

## Tampilan

| | |
| --- | --- |
| ![Dashboard](docs/screenshots/dashboard.png) | ![Peringatan](docs/screenshots/alerts.png) |
| **Dasbor** — kondisi host & sesi | **Peringatan** — alert & log aksi respons |
| ![Proses](docs/screenshots/processes.png) | ![Jaringan](docs/screenshots/network.png) |
| **Proses** — top CPU/memori & kill tree | **Jaringan** — port listening & koneksi |
| ![Audit](docs/screenshots/audit.png) | ![Pengaturan](docs/screenshots/settings.png) |
| **Audit** — execve, process tree & FIM | **Pengaturan** — allowlist, IoC & deny-list |

---
## Fitur & sumber data

| Halaman | Data yang ditampilkan | Sumber |
| --- | --- | --- |
| Dashboard | hostname, kernel, uptime, sesi aktif, login terakhir, percobaan login gagal, service gagal, penggunaan disk | `hostname`, `uname`, `uptime`, `who`, `last`, `lastb`, `systemctl`, `df` |
| Authentication | journal ssh/sshd/sudo/logind + `/var/log/auth.log` | `journalctl`, `/var/log/auth.log` |
| Syslog | error journal + kernel dmesg | `journalctl -p err`, `dmesg -T` |
| Network | port listening, koneksi established, file terbuka | `ss`, `lsof` |
| Processes | top CPU, top memori, proses user | `ps aux` |
| Audit | ringkasan aureport, execve, login, **process tree** (execve terstruktur: pid/ppid/argv), **FIM** (hash file vs baseline) | `aureport`, `ausearch` (butuh auditd di host), hashing sha256 |
| Shell History | `bash`, `zsh`, dan `fish` untuk semua user | `~/.bash_history`, `~/.zsh_history`, `~/.local/share/fish/fish_history` |
| Packages | aktivitas dpkg & apt | `/var/log/dpkg.log`, `/var/log/apt/history.log` |
| Events | riwayat koneksi & port dari SQLite (bisa difilter) | `db.py` (`ss` snapshot setiap polling) |
| Timeline | linimasa gabungan: eksekusi, koneksi, perubahan file, alert | `db.py` (`exec_events`, `network_events`, `fim_changes`, `alerts`) |
| Rules | status aturan + log aksi respons | `db.py`/`monitor.py` |
| Alerts | deteksi: port baru, brute-force SSH, service gagal + rule lanjutan — tersimpan di SQLite | mesin rule di `db.py`/`monitor.py` (`ss`, `journalctl`, `systemctl`, `ausearch`) |
| Search | kata kunci lintas sumber (journal, auth.log, seluruh history) | `journalctl -g`, `auth.log`, shell history |

Halaman di-refresh otomatis setiap 10–15 detik lewat endpoint API `/api/*`. Snapshot network & alerting disimpan ke **SQLite** (`data/nightwatch.db`) sehingga muncul riwayat lintas polling, bukan hanya sesaat.

Tailwind CSS disajikan **lokal** dari `static/tailwind.js` (offline; fallback ke CDN bila berkas hilang). Saat dijalankan sebagai aplikasi, server memakai **waitress** (WSGI produksi) bila terpasang, jika tidak jatuh ke dev server Flask.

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
| `NW_SCHEDULER` | `1` | aktifkan scheduler kontinyu; `0` mematikan (hanya poll saat UI dibuka) |
| `NW_SCHED_SECONDS` | `60` | interval scheduler (detik) |
| `NW_ROLE` | `all` | peran proses: `all` (UI+collector), `collector` (daemon saja), `web` (UI saja) |
| `NW_STREAM` | `1` | `1` = ingest execve event-driven (tail `audit.log`); `0` = poll `ausearch` |
| `NW_SSH_THRESHOLD` / `NW_SSH_WINDOW` | `10` / `10 min ago` | ambang brute-force SSH |
| `NW_SUDO_THRESHOLD` / `NW_SUDO_WINDOW` | `15` / `10 min ago` | ambang ledakan sudo |
| `NW_PORTSCAN_MAXPORTS` / `NW_PORTSCAN_WINDOW_M` | `5` / `10` | deteksi port scan per IP |
| `NW_BASELINE_FACTOR` / `NW_BASELINE_MINS` | `4` / `60` | lonjakan koneksi vs rata-rata harian |
| `NW_EVENT_RETENTION_DAYS` / `NW_ALERT_RETENTION_DAYS` | `7` / `90` | lama simpan event & alert |
| `NW_EXEC_RETENTION_DAYS` | `7` | lama simpan execve (`exec_events`) |
| `NW_FIM_PATHS` | `/etc,/root/.ssh,/var/spool/cron/crontabs` | path FIM (pisah koma); file/direktori |
| `NW_FIM_INTERVAL` | `3600` | jeda antar pemeriksaan FIM (detik) |
| `NW_FIM_MAX_BYTES` / `NW_FIM_RETENTION_DAYS` | `5000000` / `30` | batas ukuran file di-hash / lama simpan riwayat FIM |
| `NW_RULES_FILE` / `NW_ALLOWLIST_FILE` | `rules.json` / `allowlist.json` | berkas aturan eksternal & allowlist (relatif direktori proyek) |
| `NW_IOC_FILE` | `iocs.json` | daftar threat-intel lokal (`domains`/`ips`/`regex`) |
| `NW_WEBHOOK_URL` | — | webhook eksternal (Slack/Discord/Telegram/BOT) utk kirim alert |
| `NW_RULES_FILE` / `NW_ALLOWLIST_FILE` | `rules.json` / `allowlist.json` | berkas aturan eksternal & allowlist (relatif direktori proyek) |
| `NW_IOC_FILE` | `iocs.json` | daftar threat-intel lokal (`domains`/`ips`/`regex`) |
| `NW_DENYLIST_FILE` | `denylist.json` | deny-list persisten (`ips`/`procs`/`paths`) — diterapkan ulang saat start |
| `NW_QUARANTINE_DIR` | `/var/lib/nightwatch/quarantine` | direktori karantina file (chmod 700) |
| `NW_AUTO_RESPONSE` | `0` | `1` = playbook auto-response aktif (wajib `NW_ALLOW_ACTIONS=1`) |
| `NW_MGMT_IPS` | — | IP/CIDR manajemen yang selamat saat `isolate` (pisah koma) |
| `NW_AUDITD_WATCH_PATH` | `/etc,/var/spool/cron/crontabs` | path dipantau auditd (pisah koma); kosong = nonaktif |
| `NW_AUTH_USER` / `NW_AUTH_PASS` | `admin` / — | Basic auth dashboard; `NW_AUTH_PASS` kosong = auth nonaktif |
| `NW_ALLOW_ACTIONS` | `0` | `1` = aktifkan kill/block (respons aktif); default nonaktif |
| `NW_ALLOW_CONFIG_EDIT` | `0` | `1` = izinkan mengubah config dari GUI `/settings` (wajib `NW_AUTH_PASS` aktif) |
| `NW_LANG` | `id` | bahasa default UI + bahasa pesan alert (`id`/`en`) |

---

## Menjalankan secara lokal (install di host)

Cara cepat — pasang venv, deps, dan service systemd sekaligus:

```bash
chmod +x install.sh && ./install.sh
# service jalan sebagai root di http://127.0.0.1:5000
# kelola: systemctl status|stop|restart nightwatch
```

`install.sh` memakai `sudo` otomatis untuk `apt` (paket `lsof`, `auditd`, `iptables`, dll.) dan pemasangan unit `nightwatch.service`. Tanpa systemd, venv tetap dibuat dan bisa dijalankan manual.

Cek komponen sebelum/sesudah pasang (non-destruktif; keluar `1` bila ada yang wajib hilang):

```bash
./check.sh
```

Smoke test fungsional (nyalakan server + DB sementara, uji UI/API/CLI/auth, lalu bersihkan):

```bash
./smoke.sh
```

Hapus total (service + `/etc/nightwatch.env` + venv + data + container + rule auditd NightWatch + chain iptables `NW_BLOCK`):

```bash
./uninstall.sh        # minta konfirmasi
./uninstall.sh -y     # tanpa konfirmasi
```

Yang sengaja **tidak** dihapus: berkas sumber, `rules.json`/`allowlist.json` (config milik user), dan paket apt (`lsof`, `auditd`, `iptables`) karena dipakai sistem.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python app.py
# buka http://127.0.0.1:5000
```

Semua perintah berjalan tanpa `sudo` bila user sudah `root`. Bila bukan root, perintah yang butuh akses (mis. `lastb`, `dmesg`) otomatis memakai `sudo -n` — pastikan user memiliki hak tanpa kata sandi (`sudo` non-interactive).

---

## Mode peran & CLI

Satu basis kode dapat dipecah peran lewat `NW_ROLE`:

- `all` (default) — UI web + collector (scheduler) dalam satu proses.
- `collector` — daemon saja: mengumpulkan data, mengevaluasi rule, menulis SQLite, tanpa web (`NW_ROLE=collector python app.py`). Jalankan sebagai service terpisah bila UI diakses dari host lain.
- `web` — UI/API saja (tanpa collector); membaca SQLite yang sudah diisi collector.

`NW_STREAM=1` (default) membuat pengumpulan **execve event-driven**: thread men-`tail -F /var/log/audit/audit.log` dan menyimpan event begitu muncul (bukan poll `ausearch` tiap tick). Bila `audit.log` tak terbaca, otomatis fallback ke poll.

**CLI** `nightwatch.py` (stdlib, tanpa dependensi) — klien tipis via API:

```bash
python3 nightwatch.py status
python3 nightwatch.py alerts --unseen
python3 nightwatch.py timeline --kind alert
python3 nightwatch.py events --q ssh
python3 nightwatch.py search cron
python3 nightwatch.py block 203.0.113.9   # butuh NW_ALLOW_ACTIONS=1
python3 nightwatch.py quarantine /tmp/payload.sh
python3 nightwatch.py isolate             # panic: drop semua kecuali loopback/mgmt
python3 nightwatch.py block 203.0.113.9   # butuh NW_ALLOW_ACTIONS=1
```

Konfigurasi di `~/.config/nightwatch/config.json` (`{"url","user","pass"}`) atau env `NW_URL`/`NW_AUTH_USER`/`NW_AUTH_PASS`; flag `--url` menimpa. Aksi (`block`/`unblock`/`kill`) tetap tunduk `NW_ALLOW_ACTIONS` + `confirm` (gagal-tertutup bila dinonaktifkan).

---

## Keamanan (terutama saat jalan sebagai root)

App ini bisa `kill` proses dan mengubah `iptables` host, jadi jalankan dengan pengaman berikut:

- **Auth**: isi `NW_AUTH_PASS` → seluruh halaman dilindungi HTTP Basic. `install.sh` membuat password acak di `/etc/nightwatch.env` (mode `600`).
- **Bind lokal**: biarkan `HOST=127.0.0.1` (default). Jangan expose `:5000`; pakai reverse proxy ber-auth bila perlu.
- **Aksi destruktif nonaktif**: `NW_ALLOW_ACTIONS=0` (default) → `/api/action` menolak `kill`/`block`. Nyalakan hanya bila memang butuh.
- **Konfirmasi wajib**: `/api/action` butuh `"confirm":"yes"` di body; UI juga menampilkan dialog konfirmasi.
- **Anti-CSRF**: request `POST`/`PUT`/`DELETE` lintas-situs ditolak (cek `Origin`/`Referer`).
- **Block reversibel**: `block` menambah DROP ke chain khusus `NW_BLOCK` (bukan `INPUT` langsung), jadi rule lain tidak tersentuh. Batalkan dengan `{"action":"unblock","ip":"x","confirm":"yes"}`.
- **Validasi input**: `ip` diverifikasi via `ipaddress` (stdlib), `pid` harus `> 1` (tolak init/self).
- **Hardening systemd**: unit memakai `NoNewPrivileges=yes` dan `ProtectHome=read-only`.

Alternatif paling aman: jalankan sebagai user non-root + `NOPASSWD` terbatas (lihat batasan di atas) agar bug/exploit tidak otomatis = root.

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
- **Poll-driven vs kontinyu**: snapshot & aturan ringan juga berjalan saat UI dibuka; aturan lanjutan (auditd, portscan, sudo, lonjakan) + notifikasi berjalan di thread scheduler setiap `NW_SCHED_SECONDS`. Set `NW_SCHEDULER=0` bila hanya mau on-demand.
- Aturan `file_access` & `execve_suspicious` hanya aktif bila **auditd** berjalan di host; rule auditd ditambahkan runtime via `auditctl` **dan** ditulis ke `/etc/audit/rules.d/nightwatch.rules` agar bertahan lintas reboot (butuh root).
- FIM (`file_integrity`), `reverse_shell`, aturan eksternal, dan Timeline **tidak** butuh auditd — sumbernya SQLite (`exec_events`, `network_events`, `fim_changes`).
- Berkas `rules.json`/`allowlist.json` tidak ikut disalin ke image; untuk Docker, mount sebagai volume atau lewat `NW_RULES_FILE`/`NW_ALLOWLIST_FILE`.
- Ingest execve event-driven (`NW_STREAM=1`) mengandalkan `tail -F` pada `audit.log`; event yang terbelah antar-batch bisa kehilangan sebagian argumen. Set `NW_STREAM=0` untuk kembali ke poll `ausearch`.
- Respons `block` butuh `NET_ADMIN`; tanpa itu hasil dicatat sebagai error di log aksi.
- Saat menambah berkas `.py` baru, image perlu dibangun ulang (`docker compose up -d --build`) karena Dockerfile hanya menyalin file yang terdaftar eksplisit.

## Alerting (SQLite + scheduler kontinyu)

`db.py`/`monitor.py` menyimpan snapshot listening & koneksi, lalu mengevaluasi aturan. Scheduler **`monitor.py`** (`NW_SCHEDULER=1`) berjalan sebagai thread daemon setiap `NW_SCHED_SECONDS` agar deteksi mengalir meski UI tak dibuka; bila `0`, hanya berjalan saat ada yang membuka halaman.

| Rule | Sumber | Trigger |
| --- | --- | --- |
| `new_listening_port` | `ss -tulpn` (dibanding snapshot sebelumnya) | port yang belum pernah terlihat terbuka |
| `ssh_bruteforce` | `journalctl -g "Failed password"` | ≥ 10 login gagal dalam window |
| `failed_services` | `systemctl list-units --failed` | ada service gagal |
| `portscan` | `ss` established per IP | 1 IP terhubung ke > 5 port lokal |
| `file_access` | auditd `-w PATH -p wa` | akses/modifikasi path sensitif (delta sejak baseline) |
| `execve_suspicious` | `ausearch -m execve` (argv dari `exec_events`) | binary dieksekusi dari `/tmp`, `/dev/shm`, `/var/tmp` |
| `file_integrity` | sha256 tree (FIM) vs baseline | file di path terpantau ditambah/diubah/dihapus |
| `reverse_shell` | `exec_events` + `network_events` | shell/net-tool (sh/bash/nc/socat/…) punya koneksi keluar ke IP non-loopback |
| `sudo_burst` | `journalctl -g "sudo:"` | ≥ 15 pemakaian sudo dalam window |
| `conn_spike` | agregasi `network_events` per IP | lonjakan koneksi > 4× rata-rata harian |
| `suspicious_command` | `exec_events` (argv) | pipe ke shell, `curl\|wget \| sh`, `nc -e`, `socat exec:`, `awk system()`, `openssl s_client`, download ke `/tmp`, `chmod +x /tmp`, hapus history |
| `suspicious_url` | `exec_events` (argv) | URL di command: cocok IoC, host berupa IP mentah, TLD berisiko, domain acak (DGA) |
| `ioc_connection` | `network_events` peer vs IoC | koneksi keluar ke IP di `iocs.json` |
| `credential_access` | auditd read watch `-p r` (`nw_cred`) | baca berkas kredensial baru/berubah (`/etc/shadow`, `/etc/sudoers`, `~/.ssh/id_*`) |
| `persistence` | inventaris `/etc/systemd`, cron, `sudoers.d`, `authorized_keys`, user, `ld.so.preload` | titik autostart **baru** vs baseline |
| `suid_change` | walk dir penting untuk bit SUID/SGID | biner SUID/SGID baru (atau mode berubah) vs baseline |
| `kernel_module` | `lsmod` | modul kernel baru dimuat vs baseline |
| `promisc_nic` | `/sys/class/net/*/flags` | interface dalam mode promiscuous (sniffing) |
| `suspicious_parent` | `exec_events` (ppid) | web/db/mail server men-spawn shell/net-tool (nginx→bash) |
| `ransomware_burst` | hasil pass FIM | perubahan file massal (≥ `NW_RANSOM_THRESHOLD`) dalam satu pemindaian |

Setiap rule punya tag **MITRE ATT&CK** (peta di `db._ATTACK`) yang tampil di kolom ATT&CK halaman `/rules`.

`credential_access` menyimpan **detail per akses** di kolom detail alert (tampil multi-baris di `/alerts`) dengan format `auid=<user> uid=<uid> <proses>(<pid>) -> <file>` — jadi terlihat siapa (audit user) membuka berkas kredensial apa, mis. `auid=1000 uid=0 bash(99) -> /etc/shadow`. Baseline saat start senyap; hanya event baru (berdasarkan nomor urut auditd) yang dialert. Proses di `allowlist.procs` diredam.

Alert di-dedupe via **cooldown** (5 menit per rule + hanya saat belum dibaca). Tandai dibaca lewat halaman `/alerts`; jumlah belum-dibaca tampil sebagai badge merah di menu. Bila `NW_WEBHOOK_URL` diisi, setiap alert baru di-POST sebagai JSON `{"text": ...}` ke URL tersebut (Slack/Discord/Telegram/inbound webhook).

Execve terstruktur (`pid`/`ppid`/`comm`/`exe`/`argv`) disimpan ke tabel `exec_events` (retensi `NW_EXEC_RETENTION_DAYS`, default 7 hari), ditampilkan sebagai **process tree** di halaman `/audit`, dan rantai induk tersedia via `/api/exec?pid=<pid>`. Rule watch auditd juga ditulis ke `/etc/audit/rules.d/nightwatch.rules` agar bertahan lintas reboot (butuh root; path default `/etc,/var/spool/cron/crontabs`).

**FIM** membandingkan hash sha256 (baseline) path terpantau (`NW_FIM_PATHS`, default `/etc,/root/.ssh,/var/spool/cron/crontabs`) pada interval `NW_FIM_INTERVAL` (default 3600 dtk). Perubahan (added/modified/removed) memicu rule `file_integrity` dan tampil di panel FIM halaman `/audit` (`/api/fim`).

## Aturan eksternal & allowlist

Deteksi tambahan ditulis **tanpa mengubah kode** lewat `rules.json` (atau `.yml` bila PyYAML terpasang) — lihat `rules.example.json`:

```json
[{"name": "netcat_reverse_shell", "severity": "high", "source": "exec",
  "match": "(?i)\\b(nc|ncat|socat)\\b.*\\s(-e|--exec)", "threshold": 1, "window": 15,
  "message": "netcat -e (possible reverse shell)"}]
```

- `source`: `exec` (kolom `exe`/`argv` dari `exec_events`), `network` (`proc`/`local`/`peer`), atau `journal` (baris `journalctl`).
- `match`: regex; `threshold` (jumlah match minimum), `window` (menit), `severity`, `message`.

**Allowlist** (`allowlist.json`, lihat `allowlist.example.json`) meredam false-positive:
`{"ips": [...], "procs": [...], "rules": [...], "paths": ["regex", ...]}` — `ips`/`procs`/`rules` exact-match, `paths` regex. Efek: IP di `ips` ditolak `block` **dan tidak memicu alert network** (`ioc_connection`, `portscan`, `conn_spike`), proc di `procs` diabaikan `execve_suspicious`/`suspicious_command`, path di `paths` diabaikan FIM, rule di `rules` tidak pernah alert. Berkas dimuat ulang otomatis saat berubah.

## Threat-intel & command mencurigakan

Tiga rule bawaan mendeteksi command tak biasa (sumber `exec_events.argv`) dan koneksi ke IP jahat:

- `suspicious_command` — pipe ke shell (`… | bash`), download-lalu-eksekusi (`curl … | sh`), `nc -e`, download ke dir temporer, `chmod +x` di `/tmp`, abaikan verifikasi TLS.
- `suspicious_url` — URL di command: cocok daftar IoC, host berupa **IP mentah**, TLD berisiko tinggi (`.tk/.top/.xyz/…`), atau domain tampak acak (heuristik DGA).
- `ioc_connection` — koneksi keluar (`network_events.peer`) ke IP di daftar IoC.

Daftar IoC lokal (`iocs.json`, lihat `iocs.example.json`; override via `NW_IOC_FILE`):

```json
{"domains": ["evil.tk"], "ips": ["203.0.113.9"], "regex": ["(?i)\\.(?:top|xyz)$"]}
```

`domains`/`ips` exact-match (domain case-insensitive), `regex` diuji ke host. Dimuat ulang otomatis saat berubah. Redam false-positive lewat `allowlist.json`: `ips` (alert network untuk IP itu tidak dibuat), `procs` (untuk `suspicious_command`), `paths` (FIM), `rules` (mematikan rule tertentu). **Tanpa `iocs.json`**, `ioc_connection` nonaktif dan `suspicious_url` hanya memakai heuristik (IP mentah/TLD/DGA).

Cakupan tiap jenis IoC (penting agar tidak salah harap):

- **`ips`** hanya cocok bila koneksi ke IP itu **berstatus ESTABLISHED pada saat snapshot** (`ss -tunp`, tiap `NW_SCHED_SECONDS`, default 60s). Koneksi sekejap (mis. `curl` lalu selesai) biasanya sudah tertutup sebelum snapshot → tak terlihat. `ss` tidak punya nama domain, jadi koneksi keluar hanya bisa dicocokkan lewat IP.
- **`domains`** dan **`regex`** dicocokkan terhadap **argv** proses (`suspicious_url`), jadi butuh rule auditd `execve`. Rule itu dipasang `install.sh` (dan dijaga monitor) di `/etc/audit/rules.d/nightwatch.rules`; tanpa itu `audit.log` hanya berisi record file-watch dan `argv` selalu kosong.
- IP rentang dokumentasi/RFC 5737 (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`) tidak bisa dijangkau, jadi tak akan pernah menghasilkan koneksi — pakai IP yang benar-benar bisa dihubungi saat menguji.

Verifikasi cepat: `python3 db.py` (parser `ss`), lalu `curl -s http://evil.tk/` setelah menambah `evil.tk` ke `domains` → alert `suspicious_url`.

## Pengaturan (GUI)

Halaman `/settings` mengedit config langsung dari browser:

- **Umum** — webhook URL, interval scheduler, aktifkan aksi, stream event-driven, path watch auditd, path + interval FIM. Disimpan sebagai override di tabel `meta` (dibaca ulang saat runtime, tanpa restart); kosongkan untuk kembali ke nilai env.
- **Aturan / Allowlist / Threat-intel** — editor JSON untuk `rules.json`, `allowlist.json`, `iocs.json` (validasi server: JSON + regex harus kompilasi; tulis atomik via file sementara).
## Respons aktif

Halaman **Events** menampilkan tombol *Kill* per proses (PID) dari snapshot koneksi; **Rules** menampilkan log aksi. Aksi berjalan via `/api/action` dan diaudit ke tabel `actions`:

| Aksi | Perintah | Catatan |
| --- | --- | --- |
| `kill` | `kill -9 <pid>` + **seluruh keturunannya** | process tree: dari `ps` live + `exec_events` (15 menit); anak dibunuh lebih dulu |
| `block` / `unblock` | `iptables` chain `NW_BLOCK` | IP yang diblokir **disimpan ke `denylist.json`** dan diterapkan ulang saat start |
| `quarantine` / `restore` | pindah ke `NW_QUARANTINE_DIR`, `chmod 000`, simpan hash | restore menolak bila hash berubah atau tujuan sudah terisi |
| `isolate` / `unisolate` | chain `NW_ISO`: drop semua INPUT kecuali loopback, koneksi established, dan `NW_MGMT_IPS`/allowlist | containment insiden; hati-hati — bisa memutus akses remote Anda sendiri |
| `rollback` | kembalikan file ke versi sebelumnya dari arsip FIM | hanya path yang dipantau FIM; isi diarsipkan konten-addressed di `data/fim_store` |

Ini operasi-destruktif dan menyentuh host langsung (`network_mode: host`) — <b>gunakan hanya untuk tujuan yang disengaja</b>.

### Deny-list persisten

`denylist.json` (`{"ips": [...], "procs": [...], "paths": [...]}`) bertahan lintas reboot: saat start, setiap IP diterapkan ulang ke iptables dan proses di daftar yang masih terlihat di `exec_events` dibunuh (butuh `NW_ALLOW_ACTIONS=1`; procs di allowlist diabaikan). `block`/`unblock` memperbarui berkas ini otomatis.

### Auto-response playbook (default nonaktif)

Set `NW_AUTO_RESPONSE=1` **dan** `NW_ALLOW_ACTIONS=1` untuk mengaktifkan. Playbook berjalan di scheduler, allowlist-guarded, semua aksi actor `auto` di log `actions`:

| Alert | Respons otomatis |
| --- | --- |
| `ssh_bruteforce` | block IP sumber (kecuali IP di allowlist) |
| `execve_suspicious` | kill tree proses yang dieksekusi dari `/tmp|/dev/shm|/var/tmp|/run` (kecuali proc di allowlist) |
| `file_integrity` | karantina file pada path yang ada di `denylist.json.paths` |

Tanpa kedua env itu playbook tidak pernah berjalan (fail-closed); rule di `allowlist.rules` diabaikan.

**Fail-closed**: mengubah dari GUI hanya aktif bila `NW_AUTH_PASS` diisi **dan** `NW_ALLOW_CONFIG_EDIT=1`. Tanpa itu halaman bersifat read-only dan `POST /api/settings/<section>` menolak (403) — mencegah siapa pun melumpuhkan deteksi lewat UI yang terbuka. Baca config (`GET /api/settings`) tetap diizinkan.

---

## Struktur proyek
**Fail-closed**: mengubah dari GUI hanya aktif bila `NW_AUTH_PASS` diisi **dan** `NW_ALLOW_CONFIG_EDIT=1`. Tanpa itu halaman bersifat read-only dan `POST /api/settings/<section>` menolak (403) — mencegah siapa pun melumpuhkan deteksi lewat UI yang terbuka. Baca config (`GET /api/settings`) tetap diizinkan.


---

## Struktur proyek

```
app.py            # Aplikasi Flask: halaman & endpoint API
logcollector.py   # Pengumpul data dari alat/berkas Linux (return siap-JSON)
db.py             # SQLite (snapshot, riwayat, konfigurasi env) + rule dasar + alert
monitor.py        # Scheduler kontinyu, rule lanjutan, notifikasi webhook, respons aktif
rules.py          # Loader aturan eksternal (JSON/YAML) + allowlist
nightwatch.py     # CLI klien tipis (stdlib, via API)
F.A.Q.md          # pertanyaan umum (instalasi, config, deteksi, keamanan)
templates/        # Halaman Jinja2 dengan Tailwind CSS
static/logo.svg   # Logo aplikasi
static/tailwind.js# Salinan lokal Tailwind (fallback ke CDN bila hilang)
rules.example.json / allowlist.example.json  # contoh aturan eksternal & allowlist
Dockerfile        # Image container + alat log yang dibutuhkan
docker-compose.yml# Konfigurasi container agar melihat host
entrypoint.sh     # Set env HOST/PORT lalu jalankan app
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
| `/api/events[?q=...]` | riwayat koneksi & port dari SQLite; `q` menyaring proc/ip/port |
| `/api/timeline[?kind=...]` | linimasa gabungan (kind: `exec`/`net`/`file`/`alert`) |
| `/api/exec[?pid=...]` | execve terstruktur; `pid` → rantai induk (process tree) |
| `/api/fim` | status FIM: jumlah file dipantau, scan terakhir, daftar perubahan |
| `/api/action` (POST) | respons aktif: `kill` (pid), `block`/`unblock` (ip), `quarantine` (path), `restore` (id), `isolate`/`unisolate`, `rollback` (path FIM) |
| `/api/rules` | status tiap rule (trigger, terakhir) + log aksi respons |
| `/api/action` (POST) | respons aktif: `{"action":"kill","pid":N}` atau `{"action":"block","ip":"x"}` |
