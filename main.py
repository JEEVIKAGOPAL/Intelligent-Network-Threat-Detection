from pathlib import Path
from datetime import datetime, timezone
import json, sqlite3, uuid

import pandas as pd
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.requests import Request

from detection import train_model, predict_dataframe, evaluate_model, model_status
from monitor import monitor_status, start_monitor, stop_monitor
from reports import create_csv_report

BASE = Path(__file__).resolve().parent
DATA_DIR = BASE / "data"
UPLOAD_DIR = DATA_DIR / "uploads"
REPORT_DIR = BASE / "reports"
MODEL_DIR = BASE / "models"
for folder in (DATA_DIR, UPLOAD_DIR, REPORT_DIR, MODEL_DIR):
    folder.mkdir(parents=True, exist_ok=True)

DB_PATH = DATA_DIR / "nids.db"

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS events (
            id TEXT PRIMARY KEY, created_at TEXT, source_ip TEXT, destination_ip TEXT,
            protocol TEXT, label TEXT, severity TEXT, risk_score INTEGER, details TEXT
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS uploads (
            id TEXT PRIMARY KEY, filename TEXT, uploaded_at TEXT, rows_count INTEGER, status TEXT
        )""")
init_db()

app = FastAPI(title="Intelligent Network Threat Detection System", version="1.0.0")
app.mount("/static", StaticFiles(directory=str(BASE / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE / "templates"))

def record_event(row):
    label = str(row.get("prediction", row.get("label", "Unknown")))
    malicious = label.lower() not in ("normal", "benign", "0", "false")
    severity = str(row.get("severity", "High" if malicious else "Info"))
    risk = int(row.get("risk_score", 85 if malicious else 5))
    with db() as conn:
        conn.execute(
            "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (str(uuid.uuid4())[:12], datetime.now(timezone.utc).isoformat(),
             str(row.get("src_ip", row.get("Source IP", "Unknown"))),
             str(row.get("dst_ip", row.get("Destination IP", "Unknown"))),
             str(row.get("protocol", row.get("Protocol", "Unknown"))),
             label, severity, risk, json.dumps({k: str(v) for k, v in row.items()}))
        )

@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    return templates.TemplateResponse(
        request=request, name="dashboard.html", context={"request": request}
    )

@app.get("/health")
async def health():
    return {"status": "online", "service": "NIDS", "time": datetime.now(timezone.utc).isoformat()}

@app.get("/api/overview")
async def overview():
    with db() as conn:
        total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        threats = conn.execute("SELECT COUNT(*) FROM events WHERE lower(label) NOT IN ('normal','benign','0','false')").fetchone()[0]
        high = conn.execute("SELECT COUNT(*) FROM events WHERE severity='High'").fetchone()[0]
        uploads = conn.execute("SELECT COUNT(*) FROM uploads").fetchone()[0]
        recent = conn.execute("SELECT * FROM events ORDER BY created_at DESC LIMIT 8").fetchall()
        by_severity = conn.execute("SELECT severity, COUNT(*) n FROM events GROUP BY severity").fetchall()
    return {
        "total_events": total, "threats": threats, "high_severity": high,
        "uploads": uploads, "normal": max(total-threats, 0),
        "model": model_status(), "monitor": monitor_status(),
        "severity": [{"name": r["severity"], "count": r["n"]} for r in by_severity],
        "recent": [dict(r) for r in recent]
    }

@app.get("/api/events")
async def events(limit: int = 100):
    limit = max(1, min(limit, 500))
    with db() as conn:
        rows = conn.execute("SELECT * FROM events ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]

@app.post("/api/upload")
async def upload_dataset(file: UploadFile = File(...)):
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(400, "Please upload a CSV dataset.")
    safe_name = Path(file.filename).name
    dest = UPLOAD_DIR / f"{uuid.uuid4().hex}_{safe_name}"
    content = await file.read()
    if len(content) > 50 * 1024 * 1024:
        raise HTTPException(413, "File is larger than 50 MB.")
    dest.write_bytes(content)
    try:
        df = pd.read_csv(dest)
        if df.empty:
            raise ValueError("The CSV file contains no rows.")
    except Exception as exc:
        dest.unlink(missing_ok=True)
        raise HTTPException(400, f"Could not read CSV: {exc}")
    with db() as conn:
        conn.execute("INSERT INTO uploads VALUES (?, ?, ?, ?, ?)",
            (uuid.uuid4().hex[:12], safe_name, datetime.now(timezone.utc).isoformat(), len(df), "Uploaded"))
    return {"filename": safe_name, "rows": len(df), "columns": list(df.columns), "message": "Dataset uploaded successfully."}

@app.get("/api/datasets")
async def datasets():
    with db() as conn:
        rows = conn.execute("SELECT * FROM uploads ORDER BY uploaded_at DESC LIMIT 20").fetchall()
    return [dict(r) for r in rows]

@app.post("/api/train")
async def train():
    csvs = sorted(UPLOAD_DIR.glob("*.csv"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not csvs:
        raise HTTPException(400, "Upload a labelled CSV dataset first. The target column should be named Label or class.")
    try:
        result = train_model(csvs[0], MODEL_DIR)
        return result
    except Exception as exc:
        raise HTTPException(400, str(exc))

@app.post("/api/predict")
async def predict(file: UploadFile = File(...)):
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(400, "Please upload a CSV file for prediction.")
    temp = UPLOAD_DIR / f"predict_{uuid.uuid4().hex}.csv"
    temp.write_bytes(await file.read())
    try:
        df = pd.read_csv(temp)
        results = predict_dataframe(df, MODEL_DIR)
        for item in results:
            record_event(item)
        return {"count": len(results), "results": results[:200], "message": "Traffic analysis completed."}
    except Exception as exc:
        raise HTTPException(400, str(exc))
    finally:
        temp.unlink(missing_ok=True)

@app.get("/api/evaluation")
async def evaluation():
    return evaluate_model(MODEL_DIR)

@app.post("/api/monitor/start")
async def monitor_start():
    return start_monitor()

@app.post("/api/monitor/stop")
async def monitor_stop():
    return stop_monitor()

@app.get("/api/report")
async def report():
    with db() as conn:
        rows = conn.execute("SELECT created_at,source_ip,destination_ip,protocol,label,severity,risk_score FROM events ORDER BY created_at DESC").fetchall()
    path = REPORT_DIR / "nids_events_report.csv"
    create_csv_report([dict(r) for r in rows], path)
    return FileResponse(path, filename="nids_events_report.csv", media_type="text/csv")

@app.delete("/api/events")
async def clear_events():
    with db() as conn:
        conn.execute("DELETE FROM events")
    return {"message": "Event history cleared."}
