from flask import Flask, render_template, request, jsonify, send_file
from werkzeug.utils import secure_filename
from pathlib import Path
from datetime import datetime
import sqlite3, json, os, io, zipfile
from analyzer import analyze_project, generate_fixed_code, generate_test_suggestions, supported_file

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
UPLOADS = DATA / "uploads"
REPORTS = DATA / "reports"
DB = DATA / "codesentry.db"
for folder in (DATA, UPLOADS, REPORTS):
    folder.mkdir(exist_ok=True)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "codesentry-local-demo-key")
ALLOWED = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".c", ".cpp", ".cs", ".php", ".go", ".rb", ".sql"}

def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT NOT NULL,
            language TEXT, score INTEGER, risk TEXT, findings INTEGER,
            created_at TEXT, result_json TEXT NOT NULL)""")
init_db()

def save_scan(filename, result):
    with db() as con:
        cur = con.execute(
            "INSERT INTO scans(filename,language,score,risk,findings,created_at,result_json) VALUES(?,?,?,?,?,?,?)",
            (filename, result["language"], result["score"], result["risk"],
             len(result["findings"]), datetime.now().isoformat(timespec="seconds"), json.dumps(result)))
        return cur.lastrowid

@app.get("/")
def index():
    return render_template("index.html")

@app.get("/api/health")
def health():
    return jsonify({"status":"ok","service":"CodeSentry Pro","version":"2.0.0"})

@app.post("/api/analyze")
def analyze():
    if "file" not in request.files:
        return jsonify({"error":"Choose a source-code file first."}), 400
    f = request.files["file"]
    filename = secure_filename(f.filename or "")
    if not filename:
        return jsonify({"error":"The selected file has no valid filename."}), 400
    if Path(filename).suffix.lower() not in ALLOWED:
        return jsonify({"error":"Unsupported file type. Upload source code such as .py, .js, .java, .cpp or .sql."}), 400
    raw = f.read()
    if not raw:
        return jsonify({"error":"The uploaded file is empty."}), 400
    try:
        code = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return jsonify({"error":"File must be UTF-8 text."}), 400
    result = analyze_project(filename, code)
    result["filename"] = filename
    result["scan_id"] = save_scan(filename, result)
    (REPORTS / f"scan_{result['scan_id']}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return jsonify(result)

@app.post("/api/analyze-text")
def analyze_text():
    body = request.get_json(silent=True) or {}
    filename = secure_filename(body.get("filename", "pasted_code.py"))
    code = body.get("code", "")
    if not isinstance(code, str) or not code.strip():
        return jsonify({"error":"Paste source code before running the scan."}), 400
    if Path(filename).suffix.lower() not in ALLOWED:
        filename += ".py"
    result = analyze_project(filename, code)
    result["filename"] = filename
    result["scan_id"] = save_scan(filename, result)
    (REPORTS / f"scan_{result['scan_id']}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return jsonify(result)

@app.get("/api/history")
def history():
    with db() as con:
        rows = con.execute("SELECT id,filename,language,score,risk,findings,created_at FROM scans ORDER BY id DESC LIMIT 12").fetchall()
    return jsonify([dict(r) for r in rows])

@app.get("/api/report/<int:scan_id>")
def report(scan_id):
    path = REPORTS / f"scan_{scan_id}.json"
    if not path.exists():
        return jsonify({"error":"Report not found."}), 404
    return send_file(path, as_attachment=True, download_name=f"CodeSentry_Report_{scan_id}.json")

@app.post("/api/fix")
def fix():
    body = request.get_json(silent=True) or {}
    code, findings, filename = body.get("code",""), body.get("findings",[]), body.get("filename","code.py")
    if not isinstance(code, str):
        return jsonify({"error":"Invalid source code."}), 400
    fixed, changes = generate_fixed_code(filename, code, findings)
    return jsonify({"fixed_code":fixed,"changes":changes,
                    "note":"Review every suggested change before using it. Automated fixes are conservative and are not a substitute for code review."})

@app.post("/api/tests")
def tests():
    body = request.get_json(silent=True) or {}
    return jsonify({"tests":generate_test_suggestions(body.get("filename","code.py"), body.get("code",""), body.get("findings",[]))})

@app.errorhandler(413)
def too_large(_):
    return jsonify({"error":"File is larger than the 5 MB upload limit."}), 413

@app.errorhandler(500)
def server_error(_):
    return jsonify({"error":"The scan could not be completed. Check the terminal for details."}), 500

if __name__ == "__main__":
    print("\\n CodeSentry Pro is running at http://127.0.0.1:5000\\n")
    app.run(host="127.0.0.1", port=5000, debug=False)
