import hmac
import os
from urllib.parse import urlparse
from flask import Flask, render_template, jsonify, request, Response
import logcollector as lc
import db
import monitor
import rules
import translations

AUTH_USER = os.environ.get("NW_AUTH_USER", "admin")
AUTH_PASS = os.environ.get("NW_AUTH_PASS", "")           # kosong = auth nonaktif
ALLOW_ACTIONS = os.environ.get("NW_ALLOW_ACTIONS", "0") == "1"

db.init()
app = Flask(__name__)
if os.environ.get("NW_ROLE", "all") != "web":   # peran `web` murni tanpa collector
    monitor.start()  # scheduler kontinyu (NW_SCHEDULER=0 untuk nonaktif)

@app.before_request
def _guard():
    """Basic auth (bila NW_AUTH_PASS diisi) + tolak POST lintas-situs (CSRF)."""
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        origin = request.headers.get("Origin") or request.headers.get("Referer")
        if origin and urlparse(origin).netloc and urlparse(origin).netloc != request.host:
            return jsonify({"ok": False, "error": "cross-site ditolak"}), 403
    if AUTH_PASS:
        a = request.authorization
        if not (a and hmac.compare_digest(a.username or "", AUTH_USER)
                and hmac.compare_digest(a.password or "", AUTH_PASS)):
            return Response("auth required", 401,
                            {"WWW-Authenticate": 'Basic realm="NightWatch"'})

@app.context_processor
def inject_i18n():
    """Sediakan `lang` (kode bahasa dari cookie) & `t(key)` di semua template."""
    lang = request.cookies.get("lang", translations.DEFAULT)
    if lang not in translations.LANGUAGES:
        lang = translations.DEFAULT
    return {"lang": lang, "t": lambda key: translations.get(key, lang)}

# ========== Pages ==========
@app.route("/")
def dashboard():
    return render_template("dashboard.html", s=lc.summary())

@app.route("/auth")
def page_auth():
    return render_template("auth.html", data=lc.auth())

@app.route("/syslog")
def page_syslog():
    return render_template("syslog.html", data=lc.syslog())

@app.route("/network")
def page_network():
    return render_template("network.html", data=lc.network())

@app.route("/processes")
def page_processes():
    return render_template("processes.html", data=lc.processes())

@app.route("/audit")
def page_audit():
    return render_template("audit.html", data=lc.audit(),
                           execs=db.list_exec_events(), fim=db.fim_status())

@app.route("/history")
def page_history():
    return render_template("history.html", data=lc.history())

@app.route("/packages")
def page_packages():
    return render_template("packages.html", data=lc.packages())

@app.route("/alerts")
def page_alerts():
    db.snapshot()
    return render_template("alerts.html", data=db.list_alerts(), actions=db.list_actions())

@app.route("/events")
def page_events():
    return render_template("events.html", data=db.recent_connections())

@app.route("/timeline")
def page_timeline():
    return render_template("timeline.html", data=db.timeline())

@app.route("/rules")
def page_rules():
    return render_template("rules.html", data={
        "rules": db.rule_stats(),
        "actions": db.list_actions(),
    })

@app.route("/search")
def page_search():
    return render_template("search.html")

# ========== API untuk auto-refresh / AJAX ==========
@app.route("/api/summary")
def api_summary():
    data = dict(lc.summary())        # salin: cache kolektor tidak boleh dimutasi
    data["unseen_alerts"] = db.unseen_count()
    return jsonify(data)

@app.route("/api/alerts")
def api_alerts():
    db.snapshot()
    unseen_only = request.args.get("unseen", "0") == "1"
    return jsonify({
        "alerts": db.list_alerts(unseen_only=(request.args.get("unseen", "0") == "1")),
        "unseen": db.unseen_count(),
        "unseen_only": unseen_only,
    })

@app.route("/api/alerts/seen", methods=["POST"])
def api_alerts_seen():
    payload = request.get_json(silent=True) or {}
    db.mark_seen(payload.get("id"))
    return jsonify({"ok": True, "unseen": db.unseen_count()})

@app.route("/api/events")
def api_events():
    """Riwayat koneksi & port dari SQLite; bisa difilter ?q= (proc/host) & ?kind=."""
    q = request.args.get("q", "").strip().lower()
    kind = request.args.get("kind", "conn")
    rows = db.recent_connections()
    if q:
        rows = [r for r in rows
                if q in (r["proc"] or "").lower() or q in (r["peer"] or "").lower()
                or q in (r["local"] or "").lower()]
    return jsonify({"connections": rows, "ports": db.recent_ports(),
                    "unseen": db.unseen_count(), "q": q, "kind": kind})

@app.route("/api/rules")
def api_rules():
    return jsonify({"rules": db.rule_stats(), "actions": db.list_actions()})

@app.route("/api/action", methods=["POST"])
def api_action():
    """Respons aktif: kill / block / unblock.

    Nonaktif kecuali NW_ALLOW_ACTIONS=1, dan wajib 'confirm':'yes' agar tidak
    terpicu tanpa sengaja.
    """
    if db.setting("allow_actions", "1" if ALLOW_ACTIONS else "0") != "1":
        return jsonify({"ok": False,
                        "error": "aksi aktif dinonaktifkan (set NW_ALLOW_ACTIONS=1 atau di /settings)"}), 403
    payload = request.get_json(silent=True) or {}
    if payload.get("confirm") != "yes":
        return jsonify({"ok": False, "error": "butuh konfirmasi (confirm=yes)"}), 400
    action = payload.get("action", "")
    result = monitor.dispatch(action, payload)
    return jsonify({"ok": True, "action": action, **result})

@app.route("/api/auth")
def api_auth():
    since = request.args.get("since", "24 hours ago")
    return jsonify(lc.auth(since))

@app.route("/api/network")
def api_network():
    return jsonify(lc.network())

@app.route("/api/processes")
def api_processes():
    return jsonify(lc.processes())

@app.route("/api/search")
def api_search():
    q = request.args.get("q", "").strip()
    since = request.args.get("since", "24 hours ago")
    return jsonify(lc.keyword_search(q, since))

@app.route("/api/syslog")
def api_syslog():
    return jsonify(lc.syslog())

@app.route("/api/history")
def api_history():
    return jsonify(lc.history())

@app.route("/api/packages")
def api_packages():
    return jsonify(lc.packages())

@app.route("/api/audit")
def api_audit():
    return jsonify(lc.audit())

@app.route("/api/exec")
def api_exec():
    """Exec events (process tree). ?pid= -> rantai induk; tanpa argumen -> daftar."""
    pid = request.args.get("pid", type=int)
    if pid:
        return jsonify({"lineage": db.exec_lineage(pid)})
    return jsonify({"exec": db.list_exec_events()})

@app.route("/api/fim")
def api_fim():
    return jsonify(db.fim_status())

@app.route("/api/timeline")
def api_timeline():
    kind = request.args.get("kind") or None
    return jsonify({"timeline": db.timeline(kind=kind)})


# ========== Settings (editor config) ==========
# key -> (nama env, nilai default/env)
_SETTING_KEYS = {
    "webhook_url":       ("NW_WEBHOOK_URL", db.WEBHOOK_URL),
    "sched_seconds":     ("NW_SCHED_SECONDS", str(db.SCHED_SECONDS)),
    "allow_actions":     ("NW_ALLOW_ACTIONS", "1" if ALLOW_ACTIONS else "0"),
    "stream":            ("NW_STREAM", os.environ.get("NW_STREAM", "1")),
    "auditd_watch_path": ("NW_AUDITD_WATCH_PATH", db.AUDITD_WATCH_PATH),
    "fim_paths":         ("NW_FIM_PATHS", db.FIM_PATHS),
    "fim_interval":      ("NW_FIM_INTERVAL", str(db.FIM_INTERVAL)),
    "auto_response":     ("NW_AUTO_RESPONSE", "0"),
    "mgmt_ips":          ("NW_MGMT_IPS", db.MGMT_IPS),
}


def _config_writable():
    """Tulis config via web hanya bila auth aktif DAN NW_ALLOW_CONFIG_EDIT=1.

    Fail-closed: tanpa ini, siapa pun yang menjangkau UI bisa melumpuhkan deteksi.
    """
    return bool(AUTH_PASS) and os.environ.get("NW_ALLOW_CONFIG_EDIT", "0") == "1"


def _as_lists(d):
    """Set -> list terurut; list regex -> list pola (agar JSON-serializable)."""
    return {k: (sorted(v) if isinstance(v, set)
                else [x.pattern if hasattr(x, "pattern") else x for x in v])
            for k, v in d.items()}


def _settings_payload():
    return {
        "rules": rules.load_rules(),
        "allowlist": _as_lists(rules.load_allowlist()),
        "iocs": _as_lists(rules.load_iocs()),
        "general": {k: db.setting(k, env) for k, (env, _d) in _SETTING_KEYS.items()},
        "defaults": {k: _d for k, (_e, _d) in _SETTING_KEYS.items()},
        "env": {k: e for k, (e, _d) in _SETTING_KEYS.items()},
        "paths": {"rules": rules.DEFAULT_RULES, "allowlist": rules.DEFAULT_ALLOW,
                  "iocs": rules.DEFAULT_IOC},
        "writable": _config_writable(),
    }


@app.route("/settings")
def page_settings():
    return render_template("settings.html", cfg=_settings_payload())


@app.route("/api/settings")
def api_settings():
    return jsonify(_settings_payload())


@app.route("/api/settings/<section>", methods=["POST"])
def api_settings_save(section):
    if not _config_writable():
        return jsonify({"ok": False, "error": "editor config dinonaktifkan; "
                        "set NW_AUTH_PASS dan NW_ALLOW_CONFIG_EDIT=1"}), 403
    payload = request.get_json(silent=True)
    try:
        if section == "rules":
            rules.save_rules(payload)
        elif section == "allowlist":
            rules.save_allowlist(payload)
        elif section == "iocs":
            rules.save_iocs(payload)
        elif section == "general":
            if not isinstance(payload, dict):
                raise ValueError("general harus berupa objek")
            for k, v in payload.items():
                if k in _SETTING_KEYS:
                    db.set_setting(k, v)
        else:
            return jsonify({"ok": False, "error": "section tidak dikenal"}), 404
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except OSError as e:
        return jsonify({"ok": False, "error": f"gagal tulis: {e}"}), 500
    return jsonify({"ok": True, "section": section})


def _serve():
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", 5000))
    try:                                    # WSGI ringan bila tersedia
        from waitress import serve
        serve(app, host=host, port=port, threads=8)
    except ImportError:
        app.run(host=host, port=port, debug=False)


if __name__ == "__main__":
    # NW_ROLE: all (default) | collector (daemon tanpa web) | web (UI tanpa collector)
    if os.environ.get("NW_ROLE", "all") == "collector":
        monitor.run_forever()
    else:
        _serve()