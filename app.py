import os
from flask import Flask, render_template, jsonify, request
import logcollector as lc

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

@app.route("/search")
def page_search():
    return render_template("search.html")

# ========== API untuk auto-refresh / AJAX ==========
@app.route("/api/summary")
def api_summary():
    return jsonify(lc.summary())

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