"""Log parsing and behavioral detection rules for SentinelSIEM."""
import ipaddress
import re
from datetime import datetime, timezone
from urllib.parse import unquote_plus

SSH_RE = re.compile(
    r"(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?P<res>Failed|Accepted) password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"
)
HTTP_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) \S+(?: "[^"]*" "(?P<ua>[^"]*)")?'
)
PATTERNS = {
    "sqli": re.compile(r"union(\s|\+)+select|'\s*or\s+1\s*=\s*1|--(\s|$)|/\*", re.I),
    "xss": re.compile(r"<script|onerror\s*=|javascript:", re.I),
    "traversal": re.compile(r"\.\.[/\\]|/etc/passwd", re.I),
}
SCANNER_UA = re.compile(r"nikto|gobuster|sqlmap|nmap", re.I)

RULES = {
    "brute": {"category": "SSH Brute Force", "mitre": ("T1110", "Brute Force", "Credential Access"),
              "severity": "high", "confidence": 85,
              "remediation": "Block the source IP, disable SSH password logins, and require key-based authentication."},
    "spray": {"category": "Password Spraying", "mitre": ("T1110.003", "Password Spraying", "Credential Access"),
              "severity": "high", "confidence": 80,
              "remediation": "Block the source IP, enforce MFA, and reset passwords for the targeted accounts."},
    "sqli": {"category": "SQL Injection", "mitre": ("T1190", "Exploit Public-Facing Application", "Initial Access"),
             "severity": "critical", "confidence": 95,
             "remediation": "Block the source IP, use parameterized queries, and check logs for database errors."},
    "xss": {"category": "Cross-Site Scripting", "mitre": ("T1190", "Exploit Public-Facing Application", "Initial Access"),
            "severity": "high", "confidence": 90,
            "remediation": "Encode output, sanitize input, and add a strict Content-Security-Policy."},
    "traversal": {"category": "Path Traversal", "mitre": ("T1190", "Exploit Public-Facing Application", "Initial Access"),
                  "severity": "high", "confidence": 90,
                  "remediation": "Whitelist file paths and run the web service with least-privilege file access."},
    "scanner_ua": {"category": "Vulnerability Scanning", "mitre": ("T1595", "Active Scanning", "Reconnaissance"),
                   "severity": "high", "confidence": 90,
                   "remediation": "Block the scanner IP and review which exposed paths were probed."},
    "scanning": {"category": "Vulnerability Scanning", "mitre": ("T1595", "Active Scanning", "Reconnaissance"),
                 "severity": "medium", "confidence": 70,
                 "remediation": "Rate-limit the source IP and review the 404/403 paths it probed."},
}


def now_iso():
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds")


def _event(ts, ip, user, method, path, status, etype, ua, raw):
    suspicious = etype == "ssh_failed" or (status or 0) >= 400
    target = unquote_plus(path or "")
    suspicious = suspicious or any(p.search(target) for p in PATTERNS.values())
    suspicious = suspicious or bool(SCANNER_UA.search(ua or ""))
    return {"ts": ts.isoformat(timespec="seconds"), "source_ip": ip, "username": user, "method": method,
            "path": path, "status": status, "user_agent": ua, "event_type": etype,
            "suspicious": int(suspicious), "raw": raw[:2000]}


def _valid_ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def parse_line(line):
    """Return a normalized event dict, or None when the line is malformed."""
    line = (line or "").strip()
    if not line or len(line) > 4000:
        return None
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    if m := SSH_RE.search(line):
        ip = _valid_ip(m["ip"])
        try:
            ts = datetime.strptime(f"{now.year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S")
        except ValueError:
            return None
        if not ip:
            return None
        etype = "ssh_failed" if m["res"] == "Failed" else "ssh_success"
        return _event(ts, ip, m["user"], None, None, None, etype, None, line)
    if m := HTTP_RE.search(line):
        ip = _valid_ip(m["ip"])
        try:
            ts = datetime.strptime(m["ts"][:20], "%d/%b/%Y:%H:%M:%S")
        except ValueError:
            return None
        if not ip:
            return None
        return _event(ts, ip, None, m["method"], m["path"], int(m["status"]), "http", m["ua"], line)
    return None


def bursts(events, span, ok):
    """Return (bucket, window) pairs where a sliding window of `span` seconds passes `ok`.
    Events must be sorted by 'dt'. One hit per time bucket keeps alerts deduplicated."""
    hits, j = {}, 0
    for i, e in enumerate(events):
        j = max(j, i)
        while j < len(events) and (events[j]["dt"] - e["dt"]).total_seconds() <= span:
            j += 1
        window = events[i:j]
        if ok(window):
            hits.setdefault(int(e["dt"].timestamp() // span), window)
    return list(hits.items())


def _emit(conn, rule, ip, bucket, evs):
    m = RULES[rule]
    conn.execute(
        """INSERT INTO alerts (dedup_key, rule, category, mitre_id, mitre_name, mitre_tactic, severity,
           confidence, source_ip, first_seen, last_seen, event_count, simulated, status, remediation, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)
           ON CONFLICT(dedup_key) DO UPDATE SET last_seen = excluded.last_seen,
           event_count = excluded.event_count""",
        (f"{rule}:{ip}:{bucket}", rule, m["category"], *m["mitre"], m["severity"], m["confidence"], ip,
         evs[0]["ts"], evs[-1]["ts"], len(evs), int(any(e["simulated"] for e in evs)),
         m["remediation"], now_iso()),
    )


def run_detection(conn, ips):
    """Evaluate all six rules for the given source IPs using stored log events."""
    if not ips:
        return
    marks = ",".join("?" * len(ips))
    rows = conn.execute(f"SELECT * FROM logs WHERE source_ip IN ({marks}) ORDER BY ts, id", tuple(ips)).fetchall()
    per_ip = {}
    for r in rows:
        e = dict(r)
        e["dt"] = datetime.fromisoformat(e["ts"])
        per_ip.setdefault(e["source_ip"], []).append(e)

    for ip, evs in per_ip.items():
        fails = [e for e in evs if e["event_type"] == "ssh_failed"]
        http = [e for e in evs if e["event_type"] == "http"]

        for bucket, win in bursts(fails, 60, lambda w: len(w) >= 9):
            _emit(conn, "brute", ip, bucket, win)
        for bucket, win in bursts(fails, 300, lambda w: len({e["username"] for e in w}) >= 5):
            _emit(conn, "spray", ip, bucket, win)
        for bucket, win in bursts([e for e in http if e["status"] in (403, 404)], 30, lambda w: len(w) >= 20):
            _emit(conn, "scanning", ip, bucket, win)

        groups = {}
        for e in http:
            bucket = int(e["dt"].timestamp() // 300)
            target = unquote_plus(e["path"] or "")
            for name, rx in PATTERNS.items():
                if rx.search(target):
                    groups.setdefault((name, bucket), []).append(e)
            if SCANNER_UA.search(e["user_agent"] or ""):
                groups.setdefault(("scanner_ua", bucket), []).append(e)
        for (rule, bucket), group in groups.items():
            _emit(conn, rule, ip, bucket, group)
