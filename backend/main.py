"""SentinelSIEM API: ingestion, storage, alerts, blocklist, reports, simulation."""
import csv
import io
import ipaddress
import os
import secrets
import sqlite3
import sys
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(HERE), str(ROOT / "simulator")]
load_dotenv(ROOT / ".env")

from fastapi import FastAPI, File, Header, HTTPException, Query, UploadFile  # noqa: E402
from fastapi.responses import FileResponse, JSONResponse, Response  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402

from detection import now_iso, parse_line, run_detection  # noqa: E402
from simulate_attacks import generate  # noqa: E402

DB_PATH = os.getenv("SENTINEL_DB") or str(HERE / "sentinel.db")
API_KEY = os.getenv("SENTINEL_API_KEY", "")
FRONTEND = ROOT / "frontend" / "index.html"
MAX_UPLOAD = 10 * 1024 * 1024
ALLOWED_EXT = {".log", ".txt", ".csv"}
CATEGORIES = ["SSH Brute Force", "Password Spraying", "SQL Injection", "Cross-Site Scripting",
              "Path Traversal", "Vulnerability Scanning"]
SEV_RANK = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END"

SCHEMA = """
CREATE TABLE IF NOT EXISTS logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, source_ip TEXT NOT NULL, username TEXT,
  method TEXT, path TEXT, status INTEGER, user_agent TEXT, event_type TEXT NOT NULL,
  suspicious INTEGER DEFAULT 0, simulated INTEGER DEFAULT 0, raw TEXT);
CREATE INDEX IF NOT EXISTS idx_logs_ip_ts ON logs(source_ip, ts);
CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs(ts);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, dedup_key TEXT UNIQUE NOT NULL, rule TEXT NOT NULL,
  category TEXT NOT NULL, mitre_id TEXT, mitre_name TEXT, mitre_tactic TEXT, severity TEXT NOT NULL,
  confidence INTEGER, source_ip TEXT NOT NULL, first_seen TEXT, last_seen TEXT,
  event_count INTEGER DEFAULT 0, simulated INTEGER DEFAULT 0, status TEXT DEFAULT 'open',
  notes TEXT DEFAULT '', remediation TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS blocklist (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT UNIQUE NOT NULL, reason TEXT, category TEXT,
  severity TEXT, status TEXT DEFAULT 'active', added_at TEXT);
"""

app = FastAPI(title="SentinelSIEM", version="0.1.0")


@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


with db() as _c:
    _c.executescript(SCHEMA)


def check_key(key):
    if not API_KEY:
        raise HTTPException(503, "SENTINEL_API_KEY is not set on the server.")
    if not key or not secrets.compare_digest(key, API_KEY):
        raise HTTPException(401, "Missing or invalid X-API-Key header.")


def valid_ip(value):
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise HTTPException(422, "Enter a valid IPv4 or IPv6 address.")


def location(ip):
    return "Private / Local Network" if ipaddress.ip_address(ip).is_private else "Public IP (enrichment not configured)"


def firewall_commands(ip):
    ip = str(ipaddress.ip_address(ip))  # validated before it reaches a command string
    return {"ufw": f"sudo ufw deny from {ip}", "iptables": f"sudo iptables -A INPUT -s {ip} -j DROP"}


def ingest_lines(lines, simulated=False):
    events, skipped = [], 0
    for line in lines:
        ev = parse_line(line)
        if ev is None:
            skipped += 1
            continue
        ev["simulated"] = int(simulated)
        events.append(ev)
    if not events:
        return {"accepted": 0, "skipped": skipped, "alerts_created": 0}
    with db() as c:
        before = c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        c.executemany(
            """INSERT INTO logs (ts, source_ip, username, method, path, status, user_agent, event_type,
               suspicious, simulated, raw) VALUES (:ts, :source_ip, :username, :method, :path, :status,
               :user_agent, :event_type, :suspicious, :simulated, :raw)""", events)
        run_detection(c, {e["source_ip"] for e in events})
        after = c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    return {"accepted": len(events), "skipped": skipped, "alerts_created": after - before}


class IngestIn(BaseModel):
    lines: list[str] = Field(..., max_length=5000)
    simulated: bool = False


@app.get("/")
def index():
    return FileResponse(FRONTEND)


@app.post("/api/logs/ingest")
def ingest(body: IngestIn, x_api_key: str | None = Header(default=None)):
    check_key(x_api_key)
    return ingest_lines(body.lines, body.simulated)


@app.post("/api/logs/upload")
def upload(file: UploadFile = File(...)):
    if Path(file.filename or "").suffix.lower() not in ALLOWED_EXT:
        raise HTTPException(400, "Unsupported file type. Use .log, .txt, or .csv.")
    data = file.file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "File is larger than the 10 MB limit.")
    lines = data.decode("utf-8", errors="replace").splitlines()
    return {"file": file.filename, **ingest_lines(lines)}


@app.get("/api/logs")
def list_logs(page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200),
              ip: str | None = None, event_type: str | None = None, q: str | None = None):
    where, args = [], []
    if ip:
        where.append("source_ip = ?"); args.append(ip)
    if event_type:
        where.append("event_type = ?"); args.append(event_type)
    if q:
        where.append("raw LIKE ?"); args.append(f"%{q}%")
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    with db() as c:
        total = c.execute(f"SELECT COUNT(*) FROM logs {clause}", args).fetchone()[0]
        rows = c.execute(f"SELECT * FROM logs {clause} ORDER BY id DESC LIMIT ? OFFSET ?",
                         [*args, size, (page - 1) * size]).fetchall()
    return {"total": total, "page": page, "size": size, "items": [dict(r) for r in rows]}


@app.get("/api/alerts")
def list_alerts(severity: str | None = None, status: str | None = None, limit: int = Query(200, le=1000)):
    where, args = [], []
    if severity:
        where.append("severity = ?"); args.append(severity)
    if status:
        where.append("status = ?"); args.append(status)
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    with db() as c:
        rows = c.execute(f"SELECT * FROM alerts {clause} ORDER BY {SEV_RANK}, last_seen DESC LIMIT ?",
                         [*args, limit]).fetchall()
    return [dict(r) for r in rows]


def get_alert_payload(alert_id):
    with db() as c:
        a = c.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if a is None:
            raise HTTPException(404, "Alert not found.")
        ev = c.execute("SELECT * FROM logs WHERE source_ip = ? AND ts BETWEEN ? AND ? ORDER BY ts LIMIT 25",
                       (a["source_ip"], a["first_seen"], a["last_seen"])).fetchall()
    data = dict(a)
    data["evidence"] = [dict(r) for r in ev]
    data["location"] = location(a["source_ip"])
    data["firewall"] = firewall_commands(a["source_ip"]) if a["severity"] in ("high", "critical") else None
    return data


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: int):
    return get_alert_payload(alert_id)


class AlertPatch(BaseModel):
    status: Literal["open", "investigating", "mitigated", "false_positive"] | None = None
    notes: str | None = Field(None, max_length=5000)


@app.patch("/api/alerts/{alert_id}")
def patch_alert(alert_id: int, body: AlertPatch):
    fields = body.model_dump(exclude_none=True)
    if not fields:
        raise HTTPException(400, "Nothing to update.")
    sets = ", ".join(f"{k} = ?" for k in fields)  # keys come from the fixed model above
    with db() as c:
        cur = c.execute(f"UPDATE alerts SET {sets} WHERE id = ?", [*fields.values(), alert_id])
        if cur.rowcount == 0:
            raise HTTPException(404, "Alert not found.")
    return get_alert_payload(alert_id)


@app.get("/api/metrics")
def metrics():
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    since = (now - timedelta(hours=24)).isoformat(timespec="seconds")
    with db() as c:
        def one(sql, *args):
            return c.execute(sql, args).fetchone()[0]

        totals = {
            "logs": one("SELECT COUNT(*) FROM logs"),
            "active_alerts": one("SELECT COUNT(*) FROM alerts WHERE status IN ('open','investigating')"),
            "critical": one("SELECT COUNT(*) FROM alerts WHERE severity='critical' AND status IN ('open','investigating')"),
            "unique_ips": one("SELECT COUNT(DISTINCT source_ip) FROM alerts"),
            "blocked": one("SELECT COUNT(*) FROM blocklist WHERE status='active'"),
        }
        hmap = {r["h"]: (r["n"], r["s"] or 0) for r in c.execute(
            "SELECT substr(ts,1,13) AS h, COUNT(*) AS n, SUM(suspicious) AS s FROM logs WHERE ts >= ? GROUP BY h",
            (since,))}
        labels, normal, suspicious = [], [], []
        for h in range(23, -1, -1):
            t = now - timedelta(hours=h)
            n, s = hmap.get(t.strftime("%Y-%m-%dT%H"), (0, 0))
            labels.append(t.strftime("%H:00"))
            normal.append(n - s)
            suspicious.append(s)
        counts = {r["category"]: r["n"] for r in c.execute("SELECT category, COUNT(*) AS n FROM alerts GROUP BY category")}
        top = []
        for r in c.execute("SELECT source_ip, SUM(event_count) AS attacks FROM alerts "
                           "GROUP BY source_ip ORDER BY attacks DESC LIMIT 10").fetchall():
            best = c.execute(f"SELECT category, severity FROM alerts WHERE source_ip = ? "
                             f"ORDER BY {SEV_RANK}, event_count DESC LIMIT 1", (r["source_ip"],)).fetchone()
            top.append({"source_ip": r["source_ip"], "attack_count": r["attacks"], "attack_type": best["category"],
                        "severity": best["severity"], "location": location(r["source_ip"])})
    return {
        "health": "Operational",
        "updated": now.isoformat(timespec="seconds"),
        "totals": totals,
        "timeline": {"labels": labels, "normal": normal, "suspicious": suspicious},
        "distribution": {"labels": CATEGORIES, "counts": [counts.get(k, 0) for k in CATEGORIES]},
        "top_ips": top,
    }


class BlockIn(BaseModel):
    ip: str
    reason: str = Field(..., min_length=3, max_length=300)
    category: str = "Manual"
    severity: Literal["low", "medium", "high", "critical"] = "high"


@app.get("/api/blocklist")
def list_blocklist():
    with db() as c:
        return [dict(r) for r in c.execute("SELECT * FROM blocklist ORDER BY id DESC").fetchall()]


@app.post("/api/blocklist", status_code=201)
def add_block(body: BlockIn):
    ip = valid_ip(body.ip)
    with db() as c:
        try:
            cur = c.execute("INSERT INTO blocklist (ip, reason, category, severity, status, added_at) "
                            "VALUES (?, ?, ?, ?, 'active', ?)",
                            (ip, body.reason, body.category, body.severity, now_iso()))
        except sqlite3.IntegrityError:
            raise HTTPException(409, "This IP is already on the blocklist.")
        new_id = cur.lastrowid
    return {"id": new_id, "ip": ip}


@app.delete("/api/blocklist/{entry_id}")
def delete_block(entry_id: int):
    with db() as c:
        cur = c.execute("DELETE FROM blocklist WHERE id = ?", (entry_id,))
        if cur.rowcount == 0:
            raise HTTPException(404, "Blocklist entry not found.")
    return {"deleted": entry_id}


@app.get("/api/reports/export")
def export(dataset: Literal["alerts", "blocklist"] = "alerts",
           fmt: Literal["json", "csv"] = Query("json", alias="format"),
           severity: str | None = None, start: str | None = None, end: str | None = None):
    table, date_col = ("alerts", "first_seen") if dataset == "alerts" else ("blocklist", "added_at")
    where, args = [], []
    if severity:
        where.append("severity = ?"); args.append(severity)
    if start:
        where.append(f"substr({date_col},1,10) >= ?"); args.append(start)
    if end:
        where.append(f"substr({date_col},1,10) <= ?"); args.append(end)
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    with db() as c:
        rows = [dict(r) for r in c.execute(f"SELECT * FROM {table} {clause} ORDER BY id", args).fetchall()]
    name = f"sentinel-{dataset}.{fmt}"
    if fmt == "json":
        return JSONResponse(rows, headers={"Content-Disposition": f'attachment; filename="{name}"'})
    buf = io.StringIO()
    if rows:
        writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


class SimIn(BaseModel):
    mode: Literal["normal", "attack", "mixed"] = "mixed"


@app.post("/api/simulation/run")
def run_simulation(body: SimIn):
    lines = generate(body.mode)  # synthetic, documentation/private IP ranges only
    result = ingest_lines(lines, simulated=True)
    return {"mode": body.mode, "generated": len(lines), **result}
