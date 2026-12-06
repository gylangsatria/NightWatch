# F.A.Q. NightWatch

Pertanyaan yang paling sering muncul soal pemasangan, konfigurasi, deteksi, dan keamanan NightWatch. Semua jawaban merujuk perilaku kode di repo ini, bukan asumsi. Detail fitur ada di [README](README.md); rencana ada di [docs/ROADMAP-v2.md](docs/ROADMAP-v2.md).

## Daftar isi

- [Instalasi & menjalankan](#instalasi--menjalankan)
- [Akses & keamanan](#akses--keamanan)
- [Konfigurasi](#konfigurasi)
- [Deteksi & alert](#deteksi--alert)
- [Data & retensi](#data--retensi)
- [Troubleshooting](#troubleshooting)
- [Batasan yang diketahui](#batasan-yang-diketahui)

---

## Instalasi & menjalankan

**Apa saja yang dipasang `install.sh` ke sistem saya?**

- Paket apt: `procps`, `iproute2`, `util-linux`, `lsof`, `auditd`, `iptables` (lewati bila bukan Debian/Ubuntu).
- `venv/` di direktori proyek + dependensi dari `requirements.txt`.
- `/etc/nightwatch.env` (mode `600`, berisi `NW_AUTH_USER`/`NW_AUTH_PASS`).
- `/etc/systemd/system/nightwatch.service`, lalu `systemctl enable --now nightwatch`.
- `/etc/audit/rules.d/nightwatch.rules` + `augenrules --load` (rule `execve` dan file-watch).

Tidak menyentuh `/etc/sysctl*`, `sshd_config`, `/etc/hosts`, `resolv.conf`, user/group, crontab, firewall non-NightWatch, SELinux/AppArmor, mount, atau kernel module.

**Haruskah jalan sebagai root?**

Unit systemd memakai `User=root` supaya bisa membaca `journalctl`, `dmesg`, `lastb`, dan `/var/log/audit/audit.log`. Tanpa systemd/root, venv tetap bisa dijalankan manual; perintah yang butuh hak akan memakai `sudo -n` dan gagal-tertutup bila tak tersedia. Alternatif lebih aman: jalankan sebagai user non-root dengan `NOPASSWD` terbatas untuk `ausearch`/`dmesg`/`lastb`.

**Docker atau langsung di host?**

| Aspek | Host (`install.sh`) | Docker (`docker-compose.yml`) |
| --- | --- | --- |
| Proses/jaringan | host (native) | host lewat `pid: host` + `network_mode: host` |
| Respons aktif (`kill`/`block`) | langsung | butuh `cap_add: NET_ADMIN` |
| Berkas config | `rules.json` dkk di repo | tidak ikut ke image; mount atau `NW_RULES_FILE` |
| `ProtectHome` | read-only | tidak ada |

Kalau tujuannya memonitor host, keduanya melihat host; jalur native lebih sederhana karena `ss` dan `audit.log` sudah berada di namespace yang sama.

**Cara hapus total?**

```bash
./uninstall.sh        # minta konfirmasi
./uninstall.sh -y     # tanpa konfirmasi
```

Menghapus: service + unit, `/etc/nightwatch.env`, `.venv`, `data/`, rule auditd NightWatch (per-path `auditctl -W`, hapus `rules.d/nightwatch.rules`, `augenrules --load`), chain iptables `NW_BLOCK`, dan container/volume Docker. Yang **sengaja dibiarkan**: berkas sumber, `rules.json`/`allowlist.json`/`iocs.json`, dan paket apt (dipakai sistem).

**Kenapa `install.sh` memasang auditd?**

Tanpa auditd: `execve_suspicious`, `file_access`, `suspicious_command`, `suspicious_url`, dan IoC `domains`/`regex` tidak punya data (`argv` selalu kosong). auditd juga yang membuat `/var/log/audit/audit.log` ada sehingga mode `NW_STREAM=1` bekerja.

**Bagaimana memastikan komponen lengkap?**

```bash
./check.sh     # non-destruktif, exit 1 bila komponen wajib hilang
./smoke.sh     # nyalakan server + DB sementara, uji UI/API/CLI/auth, lalu bersihkan
```

---

## Akses & keamanan

**Bagaimana login dan di mana passwordnya?**

Isi `NW_AUTH_PASS` → seluruh halaman dilindungi HTTP Basic (`NW_AUTH_USER` default `admin`). `install.sh` membuat password acak dan menyimpannya di `/etc/nightwatch.env` (mode `600`):

```bash
sudo grep -E '^NW_AUTH_(USER|PASS)=' /etc/nightwatch.env
```

`NW_AUTH_PASS` kosong = auth nonaktif. Jangan biarkan begitu bila `HOST` bukan `127.0.0.1`.

**Kenapa halaman `/settings` read-only atau simpan gagal 403?**

Gate `_config_writable()` di `app.py`: tulis config via web hanya bila `NW_AUTH_PASS` **diisi** **dan** `NW_ALLOW_CONFIG_EDIT=1`. Ini fail-closed — tanpa itu siapa pun yang menjangkau UI bisa mematikan deteksi. `GET /api/settings` tetap boleh (hanya membaca).

**Kenapa tombol Kill/Block tidak berfungsi?**

Tiga hal, cek berurutan:

1. `NW_ALLOW_ACTIONS=0` (default) atau setelan `allow_actions` di `/settings` = `0` → `/api/action` balas 403.
2. Body harus memuat `"confirm":"yes"` (anti salah-klik).
3. `block` butuh `iptables` tersedia dan hak `NET_ADMIN`; `kill` butuh hak atas proses target (`pid <= 1` selalu ditolak).

**Aman diekspos ke jaringan lain?**

Tidak disarankan. Default `HOST=127.0.0.1` dan service jalan sebagai **root**; ia bisa `kill` proses dan mengubah `iptables` host. Kalau memang perlu diakses jauh, taruh di belakang reverse proxy ber-TLS + auth tambahan, dan tetap biarkan `NW_ALLOW_ACTIONS=0`.

**Apakah konfigurasi aplikasi ini mengubah komponen sistem?**

Konfigurasi app tidak. `rules.json`, `allowlist.json`, `iocs.json`, dan setelan di `/settings` (tabel `meta` di `data/nightwatch.db`) semuanya berkas di direktori proyek.

Yang menyentuh sistem hanya 4 titik, semuanya di luar alur konfigurasi:

| Titik | Aksi | Kapan aktif |
| --- | --- | --- |
| `install.sh` | paket apt, `/etc/nightwatch.env`, unit systemd, `rules.d/nightwatch.rules` | sekali saat pemasangan |
| Rule auditd runtime | `auditctl -w PATH -p wa -k nw_watch` + tulis `rules.d` + `augenrules --load` | saat `NW_AUDITD_WATCH_PATH` diisi |
| Aksi responsif | iptables chain `NW_BLOCK`, `kill -9` | hanya bila aksi diaktifkan |
| FIM/hashing, `ss`, `ausearch`, `journalctl` | read-only | selalu |

Bukti dari kode: `open(..., "w")` di luar blok self-check hanya ada di `rules.py` (berkas config di repo, tulis atomik via file sementara) dan `monitor.py` (`/etc/audit/rules.d/nightwatch.rules`). Tidak ada penulisan lain ke luar direktori proyek.

Catatan jujur: unit memakai `ProtectHome=read-only` tetapi **tidak** `ProtectSystem=strict`, jadi secara kapabilitas proses root ini bisa menulis ke `/etc` — yang membatasi hanya kodenya. Kalau mau jaminan keras, tambahkan di unit:

```ini
ProtectSystem=strict
ReadWritePaths=/path/ke/repo /etc/audit/rules.d
```

`/etc/audit/rules.d` perlu tetap writable karena `monitor.py` menulis rule auditd di sana.

---

## Konfigurasi

**Di mana config disimpan?**

| Yang diubah | Lokasi | Dibaca ulang |
| --- | --- | --- |
| `rules.json` (aturan eksternal) | direktori proyek (`NW_RULES_FILE`) | otomatis saat mtime berubah |
| `allowlist.json` | direktori proyek (`NW_ALLOWLIST_FILE`) | otomatis saat mtime berubah |
| `iocs.json` (threat-intel) | direktori proyek (`NW_IOC_FILE`) | otomatis saat mtime berubah |
| Setelan umum (`/settings` → Umum) | tabel `meta`, key `set:<nama>` di `data/nightwatch.db` | otomatis tiap tick |
| Env (`NW_*`) | `/etc/nightwatch.env` / unit systemd | hanya saat service restart |

**Perlu restart setelah mengubah sesuatu?**

- `rules.json`, `allowlist.json`, `iocs.json` → tidak. Loader membandingkan mtime berkas.
- Setelan Umum dari `/settings` → tidak. `monitor.py` memanggil `db.setting(...)` tiap tick.
- Env (`NW_*`), perubahan kode (mis. `git pull`) → ya: `sudo systemctl restart nightwatch`.
- Menambah berkas `.py` baru di mode Docker → `docker compose up -d --build`.

**Setelan Umum menimpa env. Bagaimana kembali ke nilai env?**

Kosongkan field-nya lalu simpan — `monitor.py` memakai `db.setting(nama, default_env)`, jadi nilai kosong otomatis kembali ke env. Nilai disimpan sebagai `set:<nama>` di tabel `meta`; menghapus baris itu juga mengembalikan ke env:

```bash
sqlite3 data/nightwatch.db "DELETE FROM meta WHERE key='set:fim_interval'"
```

**Format `rules.json`?**

```json
[{"name": "netcat_reverse_shell", "severity": "high", "source": "exec",
  "match": "(?i)\\b(nc|ncat|socat)\\b.*\\s(-e|--exec)", "threshold": 1, "window": 15,
  "message": "netcat -e (possible reverse shell)"}]
```

`source`: `exec` (kolom `exe`/`argv` dari `exec_events`), `network` (`proc`/`local`/`peer`), atau `journal` (baris `journalctl`). `threshold` = jumlah match minimum, `window` = menit. Validasi server menolak: `name` kosong, `source` di luar ketiga nilai itu, `match` kosong, atau regex yang tidak bisa dikompilasi.

**Format `allowlist.json` dan efek tiap kunci?**

```json
{"ips": ["10.1.80.11"], "procs": ["backup-agent"], "rules": ["conn_spike"], "paths": ["^/etc/ssl/"]}
```

| Kunci | Cocok | Efek |
| --- | --- | --- |
| `ips` | exact, termasuk IPv6 | aksi `block` ditolak **dan** `ioc_connection`/`portscan`/`conn_spike` tidak alert untuk IP itu |
| `procs` | exact (`comm`) | `execve_suspicious` dan `suspicious_command` melewati proses itu |
| `paths` | regex | FIM mengabaikan path itu |
| `rules` | exact | rule itu tidak pernah alert (global mute) |

**Format `iocs.json` dan seberapa jauh cakupannya?**

```json
{"domains": ["evil.tk"], "ips": ["203.0.113.9"], "regex": ["(?i)\\.(?:top|xyz)$"]}
```

- `ips` → dibandingkan dengan `peer` koneksi; hanya cocok bila koneksinya **ESTABLISHED saat snapshot** (tiap `NW_SCHED_SECONDS`).
- `domains` dan `regex` → dibandingkan dengan **argv** proses (`suspicious_url`), jadi butuh auditd + rule `execve`.
- `regex` diuji ke host (bukan seluruh URL). Domain case-insensitive.

---

## Deteksi & alert

**Saya menambah rule lewat `/settings`, tapi halaman `/rules` tidak berubah. Kenapa?**

Pernah jadi bug: `db.rule_stats()` dulu memakai daftar nama rule yang di-hardcode (10 rule bawaan) dan hanya menghitung baris di tabel `alerts`, jadi rule dari `rules.json` tidak pernah muncul. Sekarang sudah diperbaiki: halaman `/rules` menampilkan rule bawaan + rule eksternal dari `rules.json` + rule yang pernah memicu alert.

Rule eksternal tampil dengan `count 0` dan badge `eksternal` sampai benar-benar terpicu. Kalau rule-mu tetap tidak muncul, periksa: ada `name`, `source` di antara `exec`/`journal`/`network`, `match` regex valid, dan namanya tidak ada di `allowlist.rules`.

**Saya menambah IoC dari `/settings`, tapi tidak jadi alert. Kenapa?**

Tergantung jenis IoC-nya:

- **IP** hanya cocok bila koneksi ke IP itu masih **ESTABLISHED saat snapshot** `ss` (tiap `NW_SCHED_SECONDS`, default 60 detik). Koneksi sekejap (`curl` yang selesai dalam milidetik) sudah tertutup sebelum snapshot → tidak terlihat.
- **Domain** dan **regex** hanya dicocokkan terhadap **argv** proses, jadi butuh auditd dengan rule `execve`. `ss` tidak menyimpan nama domain, jadi koneksi keluar tidak bisa dicocokkan lewat domain.
- IP rentang dokumentasi RFC 5737 (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`) tidak bisa dijangkau — tidak akan pernah menghasilkan koneksi. Saat menguji, pakai IP/domain yang benar-benar hidup.

**`exec_events` kosong atau kolom `argv` selalu kosong. Kenapa?**

Tidak ada rule auditd `execve`, sehingga `audit.log` hanya berisi record file-watch. Cek:

```bash
grep -c 'syscall=59' /var/log/audit/audit.log    # 0 = rule execve belum terpasang
```

Pasang dengan menjalankan `./install.sh` (sudah termasuk rule execve), atau manual:

```bash
sudo tee /etc/audit/rules.d/nightwatch.rules >/dev/null <<'EOF'
# dikelola NightWatch — jangan edit manual
-a always,exit -F arch=b64 -S execve -S execveat -F key=nw_exec
-a always,exit -F arch=b32 -S execve -S execveat -F key=nw_exec
EOF
sudo augenrules --load
```

Setelah itu `execve_suspicious`, `suspicious_command`, `suspicious_url`, dan IoC `domains`/`regex` baru punya data. Kalau `NW_STREAM=1`, event masuk begitu muncul; `NW_STREAM=0` beralih ke poll `ausearch` tiap tick.

**Alert yang sama tidak muncul berkali-kali. Memang begitu?**

Ya, dedupe di `db.add_alert()`: alert dengan rule sama diblokir selama masih ada alert **belum dibaca** dalam 5 menit terakhir (`_COOLDOWN_MIN`). Tandai alert dibaca di `/alerts` (atau `POST /api/alerts/seen`) untuk mengizinkan alert berikutnya.

**Alert terus muncul padahal aktivitas itu aman. Bagaimana meredamnya?**

Tambahkan ke `allowlist.json` lewat `/settings`:

- satu IP dianggap aman → `ips` (meredam `ioc_connection`/`portscan`/`conn_spike` **dan** menolak aksi `block` untuk IP itu)
- proses internal (mis. agen backup) → `procs`
- path yang memang sering berubah → `paths`
- mematikan satu rule sepenuhnya → `rules`

**Bisa whitelist langsung dari halaman `/alerts`?**

Belum. Saat ini harus lewat editor JSON di `/settings`. Untuk false positive yang sifatnya per-kejadian (bukan per-IP/proses/path), satu-satunya cara adalah `rules` — mematikan rule itu secara global.

**Kenapa `portscan` / `conn_spike` memberi angka aneh atau salah? (versi lama)**

Pernah jadi bug: `ss -tunp state established` tidak mencetak kolom State, sehingga parser menggeser kolom dan menaruh alamat remote di `local` serta blob `users:((...))` di `peer`. Akibatnya alert dihitung per-fd, bukan per-IP, dan IoC IP tidak akan pernah cocok. Sudah diperbaiki di `db._parse()` (local/peer dari dua token terakhir, state dikenali dari namanya). Setelah `sudo systemctl restart nightwatch`, halaman Network dan rule network kembali benar.

**Alert tidak terkirim ke Slack/Discord/Telegram?**

Setel `NW_WEBHOOK_URL` (atau field webhook di `/settings` → Umum). Payload-nya `{"text": "..."}` — cocok untuk Slack, Discord, Telegram Bot API, dan inbound webhook umum. Kegagalan kirim dicatat di log aksi (halaman `/rules`), bukan mematahkan scheduler.

**Berapa cepat deteksi berjalan?**

Aturan ringan ikut berjalan saat UI dibuka; aturan lanjutan berjalan di thread scheduler setiap `NW_SCHED_SECONDS` (default 60 detik). Jadi alert bukan real-time — jendela deteksinya menit, bukan detik. `NW_SCHEDULER=0` membuat semua hanya berjalan saat halaman dibuka.

---

## Data & retensi

**Database-nya di mana dan isinya apa?**

`data/nightwatch.db` (ubah lewat `NW_DB`). Tabel: `meta` (setelan runtime + penanda internal), `listening_ports`, `network_events`, `exec_events`, `fim_changes`, `file_hashes` (baseline FIM), `alerts`, `actions` (log aksi respons).

**Berapa lama data disimpan?**

| Data | Retensi (default) | Variabel |
| --- | --- | --- |
| `network_events`, `listening_ports` | 7 hari | `NW_EVENT_RETENTION_DAYS` |
| `exec_events` | 7 hari | `NW_EXEC_RETENTION_DAYS` |
| `fim_changes` | 30 hari | `NW_FIM_RETENTION_DAYS` |
| `alerts` | 90 hari | `NW_ALERT_RETENTION_DAYS` |

Pruning dijalankan setiap kali snapshot/ingest baru masuk, jadi tidak ada cron terpisah.

**DB membesar terus. Boleh dihapus?**

Boleh, tapi sadari konsekuensinya: seluruh riwayat hilang, dan baseline FIM (`file_hashes`) ikut hilang sehingga scan FIM berikutnya hanya membentuk baseline baru **tanpa** memicu alert (memang begitu perilakunya agar tidak spam di awal). Hentikan service dulu, lalu:

```bash
sudo systemctl stop nightwatch
sudo rm -f data/nightwatch.db data/nightwatch.db-wal data/nightwatch.db-shm
sudo systemctl start nightwatch
```

Kalau hanya ingin memangkas tabel besar: `DELETE FROM network_events;` (SQLite tidak otomatis mengecilkan berkas tanpa `VACUUM`).

**Kenapa query `sqlite3 data/nightwatch.db` saya gagal dengan "attempt to write a readonly database"?**

Mode WAL dan berkas `-wal`/`-shm` dimiliki root (service jalan sebagai root). Jalankan sebagai root, atau salin berkasnya ke `/tmp` lalu buka salinannya untuk query read-only.

---

## Troubleshooting

**Sudah `git pull` / mengubah kode, tapi perilaku masih lama.**

Service memuat kode saat start. Restart:

```bash
sudo systemctl restart nightwatch
systemctl show nightwatch -p ExecMainStartTimestamp   # pastikan sudah start ulang
```

**Di mana saya melihat error?**

```bash
journalctl -u nightwatch -n 50 --no-pager
```

Kegagalan aksi (kill/block/webhook) juga tercatat di tabel `actions` dan tampil di halaman `/rules`.

**Cek cepat tanpa menyalakan server?**

```bash
python3 db.py        # parser ss, exec_events, FIM, rule_stats
python3 monitor.py   # heuristik command/url + allowlist
python3 rules.py     # loader rules/allowlist/iocs + save
./check.sh           # kelengkapan komponen (exit 1 bila ada yang wajib hilang)
```

**Port 5000 sudah dipakai.**

Ubah `PORT` (dan `HOST` bila perlu) di `/etc/nightwatch.env` atau unit systemd, lalu restart. Ingat: di mode Docker, `network_mode: host` berarti port itu milik host.

**Halaman Network menampilkan `local`/`peer` yang aneh.**

Pastikan sudah memakai kode terbaru (bug parser `ss` sudah diperbaiki). Kalau masih aneh, laporkan keluaran `ss -tunp state established | head -3` — parser mengambil local/peer dari dua token terakhir, jadi format `ss` yang tidak biasa akan terlihat langsung dari barisnya.

**Auth menolak padahal password benar (401).**

Cek `NW_AUTH_USER` (default `admin`) dan pastikan tidak ada spasi/kutip liar di `/etc/nightwatch.env`. `NW_AUTH_PASS` kosong berarti auth mati, bukan ditolak.

---

## Batasan yang diketahui

- **Bukan real-time.** Jendela deteksi mengikuti `NW_SCHED_SECONDS` (default 60 detik).
- **IoC IP** hanya terdeteksi bila koneksinya masih ESTABLISHED saat snapshot. Koneksi singkat sering terlewat — ini batas arsitektur `ss`, bukan setelan.
- **IoC domain/regex** hanya lewat argv proses (`curl`/`wget`), bukan lewat koneksi. `ss` tidak menyimpan nama domain.
- **Rule `execve` menambah volume `audit.log`** dan `data/nightwatch.db` akan terus tumbuh (dipangkas retensi).
- **`NW_STREAM=1`** mengandalkan `tail -F audit.log`; record yang terbelah antar-batch bisa kehilangan sebagian argumen. `NW_STREAM=0` kembali ke poll `ausearch` (lebih lambat, lebih utuh).
- **FIM** membandingkan hash sha256; file besar (> `NW_FIM_MAX_BYTES`) dilewati.
- **Allowlist per-kejadian belum ada** — hanya per IP/proses/path/rule.
- **Service berjalan sebagai root** agar bisa membaca journal/audit.log. Kalau itu tidak bisa diterima, jalankan non-root dengan `sudo -n` terbatas (lihat bagian Keamanan di README).

---

Lihat juga: [README](README.md) (fitur, env, API), [docs/ROADMAP-v2.md](docs/ROADMAP-v2.md) (rencana lanjutan), `rules.example.json` / `allowlist.example.json` / `iocs.example.json`.
