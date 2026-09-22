import os
from flask import Flask, render_template, jsonify, request
import logcollector as lc
import db

db.init()
app = Flask(__name__)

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
    return render_template("audit.html", data=lc.audit())

@app.route("/history")
def page_history():
    return render_template("history.html", data=lc.history())

@app.route("/packages")
def page_packages():
    return render_template("packages.html", data=lc.packages())

@app.route("/alerts")
def page_alerts():
    db.snapshot()
    return render_template("alerts.html", data=db.list_alerts())

@app.route("/search")
def page_search():
    return render_template("search.html")

# ========== API untuk auto-refresh / AJAX ==========
@app.route("/api/summary")
def api_summary():
    data = lc.summary()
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
    return jsonify({
        "connections": db.recent_connections(),
        "ports": db.recent_ports(),
        "unseen": db.unseen_count(),
    })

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

if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)), debug=False)