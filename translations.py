"""Terjemahan UI (EN/ID). Nav, judul, & heading; isi halaman menyusul di sini."""

# kode bahasa -> nama ditampilkan di selector
LANGUAGES = {
    "id": "Bahasa Indonesia",
    "en": "English",
}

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
    "rules":      {"id": "Aturan",           "en": "Rules"},
    "alerts":     {"id": "Peringatan",       "en": "Alerts"},

    # Heading halaman
    "auth_log":        {"id": "Log Autentikasi",        "en": "Authentication Log"},
    "syslog_heading":  {"id": "Syslog & Kernel",       "en": "Syslog & Kernel"},
    "network_heading": {"id": "Koneksi Jaringan",       "en": "Network Connections"},
    "audit_heading":   {"id": "Audit (auditd)",         "en": "Audit (auditd)"},
    "packages_heading":{"id": "Aktivitas Paket",        "en": "Package Activity"},
    "search_heading":  {"id": "Cari Kata Kunci",        "en": "Keyword Search"},
    "events_heading":  {"id": "Peristiwa Jaringan",     "en": "Network Events"},
    "rules_heading":   {"id": "Aturan & Respons",       "en": "Rules & Response"},
    "alerts_heading":  {"id": "Peringatan Keamanan",    "en": "Security Alerts"},

    # Elemen layout
    "tagline":   {"id": "Log & Monitor Keamanan", "en": "Log & Security Monitor"},
    "open_menu": {"id": "Buka menu",              "en": "Open menu"},
    "live":      {"id": "LIVE",                   "en": "LIVE"},
}


def get(key, lang=DEFAULT):
    """Ambil terjemahan key untuk lang; fallback ke ID lalu key itu sendiri."""
    entry = STRINGS.get(key)
    if not entry:
        return key
    return entry.get(lang) or entry.get(DEFAULT) or key
