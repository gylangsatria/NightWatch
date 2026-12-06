# Roadmap v2 — NightWatch: dari monitoring ke proteksi (EDR)

Status: **rencana**. Fase berikutnya setelah MVP 1–9 (lihat `docs/archive/ROADMAP-edr.md`).
Fokus: menambah kemampuan **bertindak** (response/remediasi), **deteksi behavioral** yang lebih dalam,
**antimalware**, dan **posture/SIEM plumbing** — meniru sebagian SIEM/Wazuh/SentinelOne secara ringan.

## Kondisi saat ini (sudah ada)

- Telemetri: `exec_events` (process tree + argv), `network_events`, `listening_ports`, FIM (`file_hashes`, `fim_changes`).
- Deteksi: 8 rule threshold + rule eksternal (exec/journal/network) + allowlist + `reverse_shell`.
- UI: dashboard, events, timeline, rules, audit, search (Flask + Tailwind self-host).
- Response: `kill -9` 1 PID, `block`/`unblock` IP (iptables `NW_BLOCK`) — **manual**, runtime (hilang saat reboot).
- Platform: SQLite, webhook, REST API, CLI `nightwatch.py`, peran `NW_ROLE`.

Prinsip: telemetri dulu, baru deteksi, lalu response. Setiap auto-response **wajib** allowlist.

---

## P0 — Response & remediasi (inti "mengamankan")

Status: **selesai** (kill tree, deny-list persisten, quarantine+restore, auto-response
playbook, network isolation, rollback FIM — self-check di `python3 db.py` / `python3 monitor.py`).
## P0 — Response & remediasi (inti "mengamankan")

Sekarang hanya `kill -9` satu PID + block IP manual. Ini yang membuat NightWatch "bertindak".

| Fitur | Kenapa | Sentuh | Effort |
| --- | --- | --- | --- |
| Kill **process tree** (descendants), bukan 1 PID | malware spawn anak; bunuh induk saja sia-sia | `monitor.py`, `db.exec_lineage` | S |
| **Persist deny-list** (IP/proses/path) ke file + reload saat start | iptables runtime hilang saat reboot | `monitor.py`, `install.sh` | S |
| **Quarantine file** (pindah ke `/var/lib/nightwatch/quarantine`, chmod 000, simpan hash) + restore | antimalware tanpa karantina = tak guna | `monitor.py`, `db.py` | M |
| **Auto-response playbook** (allowlist-guarded): `ssh_bruteforce`→auto-block, `execve_suspicious`→auto-kill tree | EDR sesungguhnya bertindak sendiri | `monitor.py`, `rules.py` | M |
| **Network isolation** (panic: drop semua kecuali management/allowlist) | containment saat insiden | `monitor.py` | S |
| **Rollback file** dari baseline FIM | pemulihan, bukan sekadar deteksi | `monitor.py`, `db.py` | M/L |

## P1 — Deteksi behavioral (ala SentinelOne/Wazuh)

Status: **implementasi inti** — LOLBin/piped exec, persistence baru, credential access,
rootcheck (SUID/modul/promisc), ransomware burst, anomali parent-child, tag MITRE
(self-check di `python3 db.py` / `python3 monitor.py`). **Ditunda**: Sigma (YAML→sumber
log, effort L), rare-process/rare-peer (butuh baseline lebih panjang), on-access fanotify.

| Fitur | Catatan | Sentuh | Effort |
| --- | --- | --- | --- |
| **LOLBin / piped exec** (`curl\|bash`, `wget\|sh`, `base64 -d\|sh`, socat exec, awk system) | argv sudah tersimpan → rule `suspicious_command` | `monitor.py` | S |
| **Persistence**: unit systemd baru, cron baru, `authorized_keys`, `sudoers`, `ld.so.preload`, user baru, shell rc | diff inventaris vs baseline (`check_persistence`) | `monitor.py` | M |
| **Credential access**: baca `/etc/shadow`, `~/.ssh/id_*` | auditd read watch (`-p r`, key `nw_cred`) → `credential_access` | `monitor.py` | S/M |
| **Rootkit/host-integrity** (ala rootcheck): SUID/SGID baru, modul kernel baru, iface promisc | baca `/proc`/`lsmod`/`/sys` (`check_rootcheck`) | `monitor.py` | M |
| **Ransomware behavior**: mass modify dalam satu pass FIM | heuristik burst FIM (`ransomware_burst`), belum inotify/fanotify | `monitor.py` | M |
| **Anomali**: parent-child aneh (nginx→bash, db→shell) | `check_anomaly`; rare-process/rare-peer ditunda | `monitor.py`, `db.py` | M |
| **MITRE ATT&CK tag** per rule | dipetakan di `db._ATTACK`, tampil di `/rules` | `rules.py`, `db.py` | S |
| **Sigma (YAML)** → map ke sumber log | ditunda — effort L, butuh logsource translator | `rules.py` | L |

## P2 — Antimalware

Belum ada sama sekali (hanya heuristik exe dari `/tmp`).

| Fitur | Catatan | Sentuh | Effort |
| --- | --- | --- | --- |
| **YARA scan** on-demand + on-new-file | shell ke `yara` binary (hindari C-dep) | `monitor.py` | M |
| **Hash reputation**: known-bad list lokal + opsional MalwareBazaar/VT | kirim hash keluar → privacy, **opt-in** | `monitor.py`, `db.py` | M |
| **Heuristik statik** ELF/script (packed, base64 obfuscated) | deteksi awal tanpa signature | `monitor.py` | M |
| **On-access scan** (fanotify) | butuh root+kernel, berat | `monitor.py` | L |
| Quarantine + restore | sama dgn P0 | `monitor.py` | M |

## P3 — Posture, hardening & plumbing SIEM

| Fitur | Catatan | Sentuh | Effort |
| --- | --- | --- | --- |
| **Security Config Assessment (CIS-lite)**: sshd_config, perms, sysctl (ASLR, `kptr_restrict`, `ip_forward`), empty password, service bind `0.0.0.0` → skor+temuan | murah (baca file), dampak besar | `monitor.py`, `templates/` | M |
| **Vulnerability scan**: versi dpkg/apt vs CVE feed (**OSV.dev** API gratis) | butuh matching + cache feed | `monitor.py` | M |
| Compliance mapping (CIS/PCI/HIPAA) | reporting di atas SCA | `templates/` | M |
| **Forwarding** syslog CEF/JSON, Elastic/HTTP bulk | webhook sudah ada | `monitor.py` | S/M |
| Skema event ternormalisasi (ECS-like) + export | fondasi integrasi SIEM | `db.py` | S |
| **Query language** / saved search (ala Deep Visibility) | pencarian terstruktur | `app.py`, `templates/` | M |
| **Case management / storyline** + catatan analis (tabel `cases`) | grouping alert, status triage | `db.py`, `app.py` | M |
| **RBAC** (viewer/analyst/admin) + auth default-on | kill/block tak sembarang orang | `app.py` | M |
| **Tamper protection**: proteksi DB/binary/config, audit trail append-only, watchdog | attacker root tetap bisa; mitigasi terbaik | `monitor.py`, `install.sh` | M |
| Multi-host agent→server (transport) | `NW_ROLE` sudah di-scaffold | `app.py`, `monitor.py` | L |

---

## Batasan jujur

Paritas penuh dengan SentinelOne (driver kernel + ML + cloud) atau Wazuh (agent + feed CVE + SCA besar)
**tidak realistis** di app Python single-host. Target realistis: **lightweight host EDR** — deteksi +
auto-response + antimalware dasar + posture. Fitur yang butuh kernel (eBPF/fanotify/on-access) ditandai
opsional dan butuh root.

## Caveat keamanan

- Auto-response **wajib** allowlist (management IP, CIDR, proses kritis) — kalau tidak, bisa memblokir/
  membunuh diri sendiri atau memutus akses. Allowlist dasar sudah ada; perlu diperluas.
- Jalankan sebagai root = blast radius besar; batasi aksi dari web (`NW_ALLOW_ACTIONS` + confirm sudah ada),
  tambah RBAC sebelum di-expose.
- VT/MalwareBazaar = data keluar (hash/URL) → opt-in eksplisit.
- Tamper protection tak bisa menahan attacker yang sudah root; mitigasi = systemd watchdog +
  self-integrity check + `chattr +i` pada DB.

## Threat model

Host-based, asumsi penyerang lokal/remote yang sudah dapat foothold. Response otomatis harus
fail-safe: default nonaktif, allowlist-guarded, dan setiap aksi tercatat di tabel `actions`.

