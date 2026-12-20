"""SentinelSIEM attack simulator. Generates SYNTHETIC logs for testing detections.

All IPs come from documentation (RFC 5737) or private (RFC 1918) ranges. Nothing here
scans or sends traffic to external hosts; events are only posted to the local SentinelSIEM API.

Usage:
  python simulate_attacks.py --mode mixed --url http://127.0.0.1:8000 --key YOUR_API_KEY
"""
import argparse
import json
import os
import random
from datetime import datetime, timedelta, timezone
from urllib import request
from urllib.parse import quote

USERS = ["alice", "bob", "deploy", "svc_backup"]
SPRAY_USERS = ["admin", "root", "oracle", "postgres", "test", "guest", "ubuntu"]
ATTACKER_IPS = ["198.51.100.23", "203.0.113.77", "198.51.100.150"]
SCANNER_IP = "203.0.113.200"
SCANNER_UAS = ["Nikto/2.1.6", "gobuster/3.6", "sqlmap/1.7", "Nmap Scripting Engine"]
BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0"
SQLI = ["' OR 1=1 --", "1 UNION SELECT username,password FROM users--", "admin'/**/OR/**/'1'='1"]
XSS = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "javascript:alert(document.cookie)"]
TRAVERSAL = ["../../etc/passwd", "..%2F..%2F..%2Fetc%2Fshadow", "....//....//windows/win.ini"]
PATHS = ["/", "/login", "/api/items", "/static/app.js"]


def ssh_line(dt, ip, user, ok):
    verb = "Accepted" if ok else "Failed"
    return (f"{dt:%b %d %H:%M:%S} web01 sshd[{random.randint(1000, 9999)}]: {verb} password for {user} "
            f"from {ip} port {random.randint(30000, 60000)} ssh2")


def http_line(dt, ip, method, path, status, ua):
    return (f'{ip} - - [{dt:%d/%b/%Y:%H:%M:%S} +0000] "{method} {path} HTTP/1.1" {status} '
            f'{random.randint(120, 9000)} "-" "{ua}"')


def generate(mode="mixed"):
    if mode not in ("normal", "attack", "mixed"):
        raise ValueError("mode must be normal, attack, or mixed")
    base = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=4)

    def at(seconds):
        return base + timedelta(seconds=seconds)

    lines = []
    if mode in ("normal", "mixed"):
        for k in range(30):
            ip = f"10.0.0.{random.randint(10, 40)}"
            lines.append(ssh_line(at(k * 3), ip, random.choice(USERS), True))
            lines.append(http_line(at(k * 3 + 1), ip, "GET", random.choice(PATHS), 200, BROWSER_UA))
    if mode in ("attack", "mixed"):
        for k in range(12):  # brute force: 12 failures in ~24 s against one account
            lines.append(ssh_line(at(100 + k * 2), ATTACKER_IPS[0], "root", False))
        for k, user in enumerate(SPRAY_USERS):  # password spraying: 7 usernames from one IP
            lines.append(ssh_line(at(200 + k * 5), ATTACKER_IPS[1], user, False))
        for k, p in enumerate(SQLI):
            lines.append(http_line(at(300 + k), ATTACKER_IPS[2], "GET", f"/search?q={quote(p, safe='')}", 200, BROWSER_UA))
        for k, p in enumerate(XSS):
            lines.append(http_line(at(310 + k), ATTACKER_IPS[2], "GET", f"/comment?text={quote(p, safe='')}", 200, BROWSER_UA))
        for k, p in enumerate(TRAVERSAL):
            lines.append(http_line(at(320 + k), ATTACKER_IPS[0], "GET", f"/download?file={quote(p, safe='')}", 404, BROWSER_UA))
        for k in range(25):  # vulnerability scanning: 25 not-found responses in ~25 s
            lines.append(http_line(at(400 + k), SCANNER_IP, "GET", f"/probe-{k}", 404,
                                   random.choice(SCANNER_UAS)))
    return lines


def main():
    ap = argparse.ArgumentParser(description="Generate SYNTHETIC SentinelSIEM test logs.")
    ap.add_argument("--mode", choices=["normal", "attack", "mixed"], default="mixed")
    ap.add_argument("--url", default="http://127.0.0.1:8000", help="Local SentinelSIEM API base URL")
    ap.add_argument("--key", default=os.getenv("SENTINEL_API_KEY", ""), help="X-API-Key value")
    ap.add_argument("--out", help="Also write the synthetic lines to this file")
    args = ap.parse_args()

    lines = generate(args.mode)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    body = json.dumps({"lines": lines, "simulated": True}).encode()
    req = request.Request(f"{args.url}/api/logs/ingest", data=body, method="POST",
                          headers={"Content-Type": "application/json", "X-API-Key": args.key})
    with request.urlopen(req, timeout=30) as resp:
        print(f"[SIMULATED] {len(lines)} synthetic events sent:", resp.read().decode())


if __name__ == "__main__":
    main()
