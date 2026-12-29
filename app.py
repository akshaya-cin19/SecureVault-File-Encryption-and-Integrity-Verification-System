import hashlib
import io
import os
import sqlite3
from contextlib import closing

from flask import Flask, jsonify, render_template, request, send_file

import crypto_utils

ALLOWED = {"pdf", "docx", "txt", "png", "jpg", "jpeg", "gif", "webp"}


def create_app(db_path="history.db"):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 17 * 1024 * 1024
    app.config["TRUSTED_HOSTS"] = ["localhost", "127.0.0.1"]

    def query(sql, args=()):
        with closing(sqlite3.connect(db_path)) as con, con:
            con.row_factory = sqlite3.Row
            return [dict(r) for r in con.execute(sql, args).fetchall()]

    query("""CREATE TABLE IF NOT EXISTS history(
        id INTEGER PRIMARY KEY, action TEXT, filename TEXT, sha256 TEXT,
        status TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")

    def log(action, name, data, status):
        query("INSERT INTO history(action,filename,sha256,status) VALUES(?,?,?,?)",
              (action, name, hashlib.sha256(data).hexdigest(), status))

    def fail(message, code=400):
        return jsonify(error=message), code

    def upload():
        f = request.files.get("file")
        if not f or not f.filename:
            return None, None
        name = f.filename.replace("\\", "/").split("/")[-1]
        name = "".join(c for c in name if c.isprintable())[-150:]
        return name, f.read()

    @app.before_request
    def csrf_guard():
        # Other sites cannot send this header without a CORS preflight.
        if request.method == "POST" and request.headers.get("X-Requested-With") != "SecureVault":
            return fail("Request blocked.", 403)

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.errorhandler(413)
    def too_large(_):
        return fail("File is too large. The limit is 16 MB.", 413)

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/history")
    def history():
        return jsonify(query("SELECT * FROM history ORDER BY id DESC LIMIT 25"))

    @app.post("/api/encrypt")
    def encrypt():
        name, data = upload()
        password = request.form.get("password", "")
        if data is None:
            return fail("Choose a file.")
        if "." not in name or name.rsplit(".", 1)[1].lower() not in ALLOWED:
            return fail("Only PDF, DOCX, TXT and image files are allowed.")
        if len(data) > 16 * 1024 * 1024:
            return fail("File is too large. The limit is 16 MB.", 413)
        if len(password) < 8:
            return fail("Use a password of at least 8 characters.")
        blob = crypto_utils.encrypt(data, name, password)
        log("encrypt", name + ".enc", blob, "success")
        return send_file(io.BytesIO(blob), as_attachment=True, download_name=name + ".enc",
                         mimetype="application/octet-stream")

    @app.post("/api/decrypt")
    def decrypt():
        name, blob = upload()
        if blob is None:
            return fail("Choose a .enc file.")
        try:
            data, original = crypto_utils.decrypt(blob, request.form.get("password", ""))
        except crypto_utils.DecryptError as e:
            log("decrypt", name, blob, "failed")
            return fail(str(e))
        log("decrypt", name, blob, "success")
        return send_file(io.BytesIO(data), as_attachment=True, download_name=original,
                         mimetype="application/octet-stream")

    @app.post("/api/verify")
    def verify():
        name, blob = upload()
        if blob is None:
            return fail("Choose a .enc file.")
        digest = hashlib.sha256(blob).hexdigest()
        known = bool(query("SELECT 1 FROM history WHERE action='encrypt' AND sha256=?", (digest,)))
        password = request.form.get("password", "")
        if password:
            try:
                crypto_utils.decrypt(blob, password)
                ok, message = True, "Verified. The file is authentic and unmodified."
            except crypto_utils.DecryptError as e:
                ok = False
                message = ("The file is unmodified, so the password is wrong."
                           if known else str(e))
        else:
            ok = known
            message = ("Unmodified. It matches a file encrypted here." if known else
                       "No match in history. It was changed or made elsewhere. Add the password to check.")
        log("verify", name, blob, "success" if ok else "failed")
        return jsonify(ok=ok, message=message, sha256=digest)

    return app


if __name__ == "__main__":
    create_app(os.environ.get("DB_PATH", "history.db")).run(host="127.0.0.1", port=5000)
