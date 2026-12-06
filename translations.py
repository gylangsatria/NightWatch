"""Terjemahan UI (EN/ID): nav, judul, heading, dan pesan alert."""
import os

# kode bahasa -> nama ditampilkan di selector
LANGUAGES = {
    "id": "Bahasa Indonesia",
    "en": "English",
}

# Bahasa default (UI awal & bahasa pesan alert yang di-generate scheduler).
DEFAULT = os.environ.get("NW_LANG", "id")
if DEFAULT not in LANGUAGES:
    DEFAULT = "id"

# key -> {lang: teks}
STRINGS = {
    # Navigasi (sidebar)
    "dashboard":  {"id": "Dasbor",           "en": "Dashboard"},
    "auth":       {"id": "Autentikasi",      "en": "Authentication"},
    "syslog":     {"id": "Syslog",           "en": "Syslog"},
    "network":    {"id": "Jaringan",         "en": "Network"},
    "processes":  {"id": "Proses",           "en": "Processes"},
    "audit":      {"id": "Audit",            "en": "Audit"},
    "history":    {"id": "Riwayat Shell",    "en": "Shell History"},
    "packages":   {"id": "Paket",            "en": "Packages"},
    "search":     {"id": "Pencarian",        "en": "Search"},
    "events":     {"id": "Peristiwa",        "en": "Events"},
    "timeline":   {"id": "Linimasa",         "en": "Timeline"},
    "rules":      {"id": "Aturan",           "en": "Rules"},
    "alerts":     {"id": "Peringatan",       "en": "Alerts"},
    "settings":   {"id": "Pengaturan",       "en": "Settings"},

    # Heading halaman
    "auth_log":        {"id": "Log Autentikasi",        "en": "Authentication Log"},
    "syslog_heading":  {"id": "Syslog & Kernel",       "en": "Syslog & Kernel"},
    "network_heading": {"id": "Koneksi Jaringan",       "en": "Network Connections"},
    "audit_heading":   {"id": "Audit (auditd)",         "en": "Audit (auditd)"},
    "packages_heading":{"id": "Aktivitas Paket",        "en": "Package Activity"},
    "search_heading":  {"id": "Cari Kata Kunci",        "en": "Keyword Search"},
    "events_heading":  {"id": "Peristiwa Jaringan",     "en": "Network Events"},
    "timeline_heading":{"id": "Linimasa Peristiwa",     "en": "Event Timeline"},
    "rules_heading":   {"id": "Aturan & Respons",       "en": "Rules & Response"},
    "settings_heading":{"id": "Pengaturan",              "en": "Settings"},
    "alerts_heading":  {"id": "Peringatan Keamanan",    "en": "Security Alerts"},

    # Elemen layout
    "tagline":   {"id": "Log & Monitor Keamanan", "en": "Log & Security Monitor"},
    "open_menu": {"id": "Buka menu",              "en": "Open menu"},
    "live":      {"id": "LIVE",                   "en": "LIVE"},

    # Umum
    "units_failed":          {"id": "unit yang gagal",              "en": "failed units"},
    "sessions_login":        {"id": "Sesi Login",                   "en": "Login Sessions"},
    "active_users":          {"id": "pengguna aktif",               "en": "active users"},
    "active_sessions":       {"id": "Sesi Aktif",                   "en": "Active Sessions"},
    "last_logins":           {"id": "Login Terakhir",               "en": "Recent Logins"},
    "failed_logins":         {"id": "Percobaan Login Gagal",        "en": "Failed Login Attempts"},
    "no_btmp":               {"id": "Tidak ada data (butuh akses read /var/log/btmp)",
                              "en": "No data (needs read access to /var/log/btmp)"},
    "failed_services_title": {"id": "Service Gagal",                "en": "Failed Services"},
    "no_failed_services":    {"id": "Tidak ada layanan yang gagal", "en": "No failed services"},
    "disk_usage":            {"id": "Penggunaan Disk",              "en": "Disk Usage"},
    "users_suffix":          {"id": "pengguna",                     "en": "users"},
    "last_100_lines":        {"id": "100 baris terakhir",           "en": "last 100 lines"},
    "last_200_lines":        {"id": "200 baris terakhir",           "en": "last 200 lines"},

    # Autentikasi
    "auto_refresh_10s": {"id": "Perbarui otomatis tiap 10 detik", "en": "Auto-refreshes every 10 seconds"},

    # Syslog
    "error_journal": {"id": "Error Journal",             "en": "Journal Errors"},
    "err_2h":        {"id": "level err, 2 jam terakhir", "en": "err level, last 2 hours"},

    # Jaringan
    "port_listening":   {"id": "Port Listening",          "en": "Listening Ports"},
    "established_conn": {"id": "Koneksi Established",     "en": "Established Connections"},
    "lsof_50_lines":    {"id": "lsof -i -P -n, 50 baris", "en": "lsof -i -P -n, 50 lines"},
    "lsof_missing":     {"id": "lsof tidak terpasang",    "en": "lsof not installed"},

    # Proses
    "top_20":             {"id": "ps aux, 20 teratas",       "en": "ps aux, top 20"},
    "top_mem":            {"id": "Top Memori",               "en": "Top Memory"},
    "current_user_procs": {"id": "Proses Pengguna Saat Ini", "en": "Current User Processes"},

    # Audit
    "auditd_unavailable": {"id": "auditd tidak tersedia.", "en": "auditd is not available."},
    "install_auditd":     {"id": "Pasang paket auditd di sistem untuk mengaktifkan fitur ini.",
                           "en": "Install the auditd package to enable this feature."},
    "summary_aureport":   {"id": "Ringkasan (aureport)", "en": "Summary (aureport)"},
    "execve_title":       {"id": "Eksekusi (execve)",    "en": "Executions (execve)"},
    "exec_tree_title":    {"id": "Eksekusi (process tree)", "en": "Executions (process tree)"},
    "exec_tree_sub":      {"id": "dari auditd — proses induk & argumen",
                           "en": "from auditd — parent & arguments"},
    "th_ppid":            {"id": "PPID",     "en": "PPID"},
    "th_argv":            {"id": "Argumen",  "en": "Arguments"},
    "no_exec":            {"id": "Belum ada data eksekusi.", "en": "No execution data yet."},
    "fim_title":          {"id": "Integritas File (FIM)", "en": "File Integrity (FIM)"},
    "fim_tracked":        {"id": "file dipantau", "en": "files tracked"},
    "fim_last":           {"id": "scan terakhir", "en": "last scan"},
    "fim_no_changes":     {"id": "Tidak ada perubahan sejak baseline.",
                           "en": "No changes since baseline."},
    "th_change":          {"id": "Perubahan", "en": "Change"},
    "th_path":            {"id": "Path",      "en": "Path"},

    # Riwayat Shell
    "scanned_users":      {"id": "User yang di-scan:",              "en": "Scanned users:"},
    "last_200_all_users": {"id": "200 baris terakhir (semua user)", "en": "last 200 lines (all users)"},
    "no_zsh":             {"id": "Tidak ada file .zsh_history",     "en": "No .zsh_history file"},
    "last_200_fish":      {"id": "200 baris terakhir (semua user, dari .local/share/fish)",
                           "en": "last 200 lines (all users, from .local/share/fish)"},
    "no_fish":            {"id": "Tidak ada file fish_history", "en": "No fish_history file"},

    # Peringatan
    "active_rules":  {"id": "Aturan aktif:", "en": "Active rules:"},
    "cooldown_note": {"id": "Cooldown 5 menit/rule; tersimpan di SQLite.",
                      "en": "5-min cooldown per rule; stored in SQLite."},
    "mark_all_read": {"id": "Tandai semua dibaca", "en": "Mark all as read"},
    "alert_log":     {"id": "Log Alert",           "en": "Alert Log"},
    "unseen_suffix": {"id": "belum dibaca",        "en": "unread"},
    "no_alerts":     {"id": "Belum ada alert.",    "en": "No alerts yet."},

    # Aturan
    "rule_status":     {"id": "Status Rule", "en": "Rule Status"},
    "rule_status_sub": {"id": "jumlah trigger & terakhir kali per rule",
                        "en": "trigger count & last seen per rule"},
    "th_rule":         {"id": "Rule",     "en": "Rule"},
    "th_trigger":      {"id": "Trigger",  "en": "Triggers"},
    "th_severity":     {"id": "Severity", "en": "Severity"},
    "th_attack":       {"id": "ATT&CK",   "en": "ATT&CK"},
    "th_last":         {"id": "Terakhir", "en": "Last"},
    "rule_external":   {"id": "eksternal", "en": "external"},
    "action_log":      {"id": "Log Aksi Respons", "en": "Response Action Log"},
    "action_log_sub":  {"id": "operasi kill / block IP / webhook (diaudit)",
                        "en": "kill / block IP / webhook operations (audited)"},
    "no_actions":      {"id": "Belum ada aksi.", "en": "No actions yet."},

    # Peristiwa
    "conn_history":       {"id": "Koneksi (riwayat SQLite)", "en": "Connections (SQLite history)"},
    "filter_placeholder": {"id": "cari proc / ip / port…",   "en": "filter proc / ip / port…"},
    "th_time":            {"id": "Waktu",  "en": "Time"},
    "th_state":           {"id": "State",  "en": "State"},
    "th_proc":            {"id": "Proses", "en": "Process"},
    "th_pid":             {"id": "PID",    "en": "PID"},
    "th_local":           {"id": "Lokal",  "en": "Local"},
    "th_peer":            {"id": "Peer",   "en": "Peer"},
    "th_action":          {"id": "Aksi",   "en": "Action"},
    "events_warning":     {"id": "Aksi respons aktif membutuhkan izin sudo/iptables dan menyerang host secara langsung — gunakan dengan hati-hati.",
                           "en": "Active response actions require sudo/iptables privileges and touch the host directly — use with care."},

    # Linimasa
    "timeline_sub": {"id": "gabungan eksekusi, koneksi, perubahan file & alert",
                     "en": "merged executions, connections, file changes & alerts"},
    "th_kind":      {"id": "Jenis",     "en": "Kind"},
    "tl_event":     {"id": "Peristiwa", "en": "Event"},
    "tl_all":       {"id": "Semua",     "en": "All"},
    "tl_exec":      {"id": "Eksekusi",  "en": "Exec"},
    "tl_net":       {"id": "Jaringan",  "en": "Network"},
    "tl_file":      {"id": "File",      "en": "File"},
    "tl_alert":     {"id": "Alert",     "en": "Alert"},

    # Pencarian
    "search_placeholder": {"id": "Cari kata kunci di journalctl, auth.log, dan bash_history...",
                           "en": "Search keywords in journalctl, auth.log, and bash_history..."},
    "search_btn":         {"id": "Cari", "en": "Search"},
    "time_range":         {"id": "Jangka waktu:", "en": "Time range:"},
    "range_1h":           {"id": "1 jam",   "en": "1 hour"},
    "range_24h":          {"id": "24 jam",  "en": "24 hours"},
    "range_7d":           {"id": "7 hari",  "en": "7 days"},
    "range_30d":          {"id": "30 hari", "en": "30 days"},
    "range_all":          {"id": "Semua",   "en": "All"},
    "search_hint":        {"id": "Masukkan kata kunci di atas untuk mencari catatan di seluruh sumber log.",
                           "en": "Enter a keyword above to search across all log sources."},
    "no_results":         {"id": "Tidak ada hasil.", "en": "No results."},
    "searching":          {"id": "Mencari...",       "en": "Searching..."},
    "journal_all_units":  {"id": "Journal (semua unit)", "en": "Journal (all units)"},
    "shell_history_all":  {"id": "Shell history (bash/zsh/fish)", "en": "Shell history (bash/zsh/fish)"},
    "lines_found":        {"id": "baris ditemukan untuk", "en": "lines found for"},
    "error_occurred":     {"id": "Terjadi kesalahan:", "en": "An error occurred:"},
    "kill_confirm_pre":   {"id": "Kill -9 proses ", "en": "Kill -9 process "},

    # Pengaturan
    "set_tab_general":   {"id": "Umum",           "en": "General"},
    "set_tab_rules":     {"id": "Aturan",         "en": "Rules"},
    "set_tab_allow":     {"id": "Allowlist",      "en": "Allowlist"},
    "set_tab_iocs":      {"id": "Threat-intel",   "en": "Threat-intel"},
    "set_save":          {"id": "Simpan",         "en": "Save"},
    "set_saved":         {"id": "Tersimpan",      "en": "Saved"},
    "set_readonly":      {"id": "Editor nonaktif (read-only)", "en": "Editor disabled (read-only)"},
    "set_readonly_hint": {"id": "Untuk mengubah dari GUI: set NW_AUTH_PASS dan NW_ALLOW_CONFIG_EDIT=1, lalu restart.",
                          "en": "To edit from the GUI: set NW_AUTH_PASS and NW_ALLOW_CONFIG_EDIT=1, then restart."},
    "set_file":          {"id": "Berkas",         "en": "File"},
    "set_general_hint":  {"id": "Kosongkan untuk memakai nilai default/env.", "en": "Leave empty to use the default/env value."},
    "set_webhook":       {"id": "Webhook URL",    "en": "Webhook URL"},
    "set_sched":         {"id": "Interval scheduler (detik)", "en": "Scheduler interval (sec)"},
    "set_allow_actions": {"id": "Aktifkan aksi (kill/block)", "en": "Enable actions (kill/block)"},
    "set_stream":        {"id": "Ingest event-driven (stream)", "en": "Event-driven ingest (stream)"},
    "set_auditd_paths":  {"id": "Path watch auditd (pisah koma)", "en": "auditd watch paths (comma)"},
    "set_fim_paths":     {"id": "Path FIM (pisah koma)", "en": "FIM paths (comma)"},
    "set_fim_interval":  {"id": "Interval FIM (detik)", "en": "FIM interval (sec)"},
    "set_auto_response": {"id": "Auto-response playbook", "en": "Auto-response playbook"},
    "set_mgmt_ips":      {"id": "IP manajemen saat isolate (pisah koma)",
                          "en": "Management IPs when isolated (comma)"},
    # Pesan alert (di-generate scheduler; bahasa dari NW_LANG)
    "alert_new_port":       {"id": "Port baru terbuka: {proto} :{port}",
                             "en": "New port open: {proto} :{port}"},
    "alert_ssh_brute":      {"id": "{n} percobaan login SSH gagal dalam {window}",
                             "en": "{n} failed SSH login attempts within {window}"},
    "alert_failed_services":{"id": "{n} layanan systemd gagal",
                             "en": "{n} systemd service(s) failed"},
    "alert_file_access":    {"id": "{n} akses baru ke {paths}",
                             "en": "{n} new access to {paths}"},
    "alert_execve":         {"id": "{n} eksekusi mencurigakan (tmp/devshm)",
                             "en": "{n} suspicious executions (tmp/devshm)"},
    "alert_fim":            {"id": "{n} perubahan file (integritas) terdeteksi",
                             "en": "{n} file integrity change(s) detected"},
    "alert_reverse_shell":  {"id": "Kemungkinan shell balik: {proc} -> {peer}",
                             "en": "Possible reverse shell: {proc} -> {peer}"},
    "alert_portscan":       {"id": "Kemungkinan pemindaian port dari {ip} ({n} port)",
                             "en": "Possible port scan from {ip} ({n} ports)"},
    "alert_sudo_burst":     {"id": "{n} pemakaian sudo dalam {window}",
                             "en": "{n} sudo uses within {window}"},
    "alert_conn_spike":     {"id": "Lonjakan koneksi dari {ip}: {n} dalam {mins} mnt (rata2 {avg}/hari)",
                             "en": "Connection spike from {ip}: {n} in {mins} min (avg {avg}/day)"},
    "alert_suspicious_cmd": {"id": "Perintah mencurigakan: {label}",
                             "en": "Suspicious command: {label}"},
    "alert_suspicious_url": {"id": "URL mencurigakan {host} ({reason})",
                             "en": "Suspicious URL {host} ({reason})"},
    "alert_ioc_conn":       {"id": "Koneksi ke IP intelijen ancaman {ip} oleh {proc}",
                             "en": "Connection to threat-intel IP {ip} by {proc}"},
    "alert_cred":           {"id": "{n} akses baru ke berkas kredensial ({paths})",
                             "en": "{n} new access to credential files ({paths})"},
    "alert_persist":        {"id": "{n} titik autostart baru terdeteksi",
                             "en": "{n} new autostart entries detected"},
    "alert_suid":           {"id": "{n} biner SUID/SGID baru muncul",
                             "en": "{n} new SUID/SGID binaries appeared"},
    "alert_module":         {"id": "{n} modul kernel baru dimuat",
                             "en": "{n} new kernel module(s) loaded"},
    "alert_promisc":        {"id": "Antarmuka {ifaces} dalam mode promiscuous",
                             "en": "Interface {ifaces} in promiscuous mode"},
    "alert_parent":         {"id": "{n} hubungan induk-anak mencurigakan (server -> shell)",
                             "en": "{n} suspicious parent-child (server -> shell)"},
    "alert_ransomware":     {"id": "{n} file berubah sekaligus (indikasi ransomware)",
                             "en": "{n} files changed at once (possible ransomware)"},
    "detail_procs":         {"id": "proses: {procs}", "en": "processes: {procs}"},
    "detail_from_ip":       {"id": "dari IP: {ip}",   "en": "from IP: {ip}"},
    "detail_local_ports":   {"id": "port lokal: {ports}", "en": "local ports: {ports}"},
    "detail_exe":           {"id": "proses: {exes}",  "en": "exe: {exes}"},
    "detail_promisc":       {"id": "flag IFF_PROMISC aktif", "en": "IFF_PROMISC flag set"},
    # Label pola command mencurigakan (suspicious_command)
    "cmd_pipe_shell":       {"id": "pipe ke shell", "en": "pipe to shell"},
    "cmd_decode_exec":      {"id": "decode lalu eksekusi", "en": "decode then execute"},
    "cmd_netcat_e":         {"id": "netcat -e (shell balik)", "en": "netcat -e (reverse shell)"},
    "cmd_socat_exec":       {"id": "socat exec (shell balik)", "en": "socat exec (reverse shell)"},
    "cmd_download_exec":    {"id": "unduh lalu eksekusi", "en": "download then execute"},
    "cmd_awk_system":       {"id": "awk system()", "en": "awk system()"},
    "cmd_openssl_sclient":  {"id": "openssl s_client", "en": "openssl s_client"},
    "cmd_history":          {"id": "hapus jejak riwayat", "en": "clear history trail"},
    "cmd_download_tmp":     {"id": "unduh ke direktori temporer", "en": "download to temp dir"},
    "cmd_chmod_tmp":        {"id": "chmod +x di /tmp", "en": "chmod +x in /tmp"},
    "cmd_tls_insecure":     {"id": "abaikan verifikasi TLS", "en": "ignore TLS verification"},
    # Alasan URL mencurigakan (suspicious_url)
    "url_reason_ioc":       {"id": "cocok intelijen ancaman", "en": "matches threat-intel"},
    "url_reason_ip":        {"id": "URL memakai IP mentah", "en": "URL uses raw IP"},
    "url_reason_tld":       {"id": "TLD berisiko tinggi", "en": "high-risk TLD"},
    "url_reason_dga":       {"id": "domain tampak acak (DGA)", "en": "random-looking domain (DGA)"},
}


def get(key, lang=DEFAULT):
    """Ambil terjemahan key untuk lang; fallback ke ID lalu key itu sendiri."""
    entry = STRINGS.get(key)
    if not entry:
        return key
    return entry.get(lang) or entry.get(DEFAULT) or key


def fmt(key, lang=DEFAULT, **kw):
    """Terjemahan dengan placeholder: fmt('x', n=3) -> '... 3 ...'."""
    return get(key, lang).format(**kw)
