# -*- coding: utf-8 -*-
"""
Keylogger Detection Scanner
---------------------------
Scans running processes, startup programs, and network connections
for suspicious activity commonly associated with keyloggers.

Author: [Your Name]
Project: Ethical Cybersecurity - Detection Tool
"""

import psutil
import os
import datetime

# ── SUSPICIOUS KEYWORDS ──────────────────────────────────────────────
SUSPICIOUS_NAMES = [
    "keylog", "spy", "hook", "logger", "stealer",
    "rat", "payload", "capture", "monitor", "hidden"
]

# ── SUSPICIOUS PATHS ─────────────────────────────────────────────────
SUSPICIOUS_PATHS = [
    os.environ.get("TEMP", ""),
    os.environ.get("APPDATA", ""),
    os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
]

# ── CHECK 1: RUNNING PROCESSES ───────────────────────────────────────
def check_processes():
    flagged = []
    for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline']):
        try:
            name    = proc.info['name'].lower()
            exe     = proc.info['exe'] or ""
            cmdline = " ".join(proc.info['cmdline'] or []).lower()

            name_suspicious    = any(kw in name    for kw in SUSPICIOUS_NAMES)
            path_suspicious    = any(sp.lower() in exe.lower() for sp in SUSPICIOUS_PATHS if sp)
            cmdline_suspicious = any(kw in cmdline for kw in SUSPICIOUS_NAMES)

            if name_suspicious or path_suspicious or cmdline_suspicious:
                flagged.append({
                    "pid":    proc.info['pid'],
                    "name":   proc.info['name'],
                    "exe":    exe,
                    "reason": (
                        "Suspicious name" if name_suspicious else
                        "Running from suspicious path" if path_suspicious else
                        f"Suspicious command: {cmdline[:80]}"
                    )
                })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return flagged

# ── CHECK 2: STARTUP FOLDER ──────────────────────────────────────────
def check_startup():
    flagged = []
    startup = os.path.join(
        os.environ.get("APPDATA", ""),
        "Microsoft", "Windows", "Start Menu", "Programs", "Startup"
    )
    if os.path.exists(startup):
        for f in os.listdir(startup):
            flagged.append({"file": f, "path": os.path.join(startup, f)})
    return flagged

# ── CHECK 3: NETWORK CONNECTIONS ─────────────────────────────────────
def check_network():
    flagged = []
    for conn in psutil.net_connections(kind='inet'):
        if conn.status == 'ESTABLISHED' and conn.raddr:
            try:
                proc = psutil.Process(conn.pid)
                name = proc.name().lower()
                if any(kw in name for kw in SUSPICIOUS_NAMES):
                    flagged.append({
                        "pid":     conn.pid,
                        "process": proc.name(),
                        "remote":  f"{conn.raddr.ip}:{conn.raddr.port}"
                    })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
    return flagged

# ── BUILD HTML REPORT ─────────────────────────────────────────────────
def build_report(processes, startup, network):
    now   = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total = len(processes) + len(network)

    def rows(items, keys):
        if not items:
            return "<tr><td colspan='10' style='color:#888'>Nothing flagged</td></tr>"
        return "".join(
            "<tr>" + "".join(f"<td>{item.get(k,'')}</td>" for k in keys) + "</tr>"
            for item in items
        )

    html = f"""<!DOCTYPE html>
<html>
<head>
  <title>Keylogger Detection Report</title>
  <style>
    body   {{ font-family: Arial, sans-serif; background: #0f0f0f; color: #e0e0e0; padding: 30px; }}
    h1     {{ color: #00ff88; }}
    h2     {{ color: #00cfff; margin-top: 40px; }}
    .summary {{ background: #1a1a2e; padding: 15px; border-radius: 8px; margin-bottom: 20px; }}
    .safe  {{ color: #00ff88; }}
    .danger{{ color: #ff4444; }}
    table  {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
    th     {{ background: #1a1a2e; padding: 10px; text-align: left; color: #00cfff; }}
    td     {{ padding: 8px; border-bottom: 1px solid #222; font-size: 13px; }}
    tr:hover {{ background: #1a1a2e; }}
  </style>
</head>
<body>
  <h1>Keylogger Detection Report</h1>
  <div class="summary">
    <p>Scan Time: {now}</p>
    <p>Suspicious Processes/Connections:
      <span class="{'danger' if total > 0 else 'safe'}">{total} found</span>
    </p>
  </div>

  <h2>Suspicious Processes</h2>
  <table>
    <tr><th>PID</th><th>Name</th><th>Path</th><th>Reason</th></tr>
    {rows(processes, ['pid','name','exe','reason'])}
  </table>

  <h2>Startup Programs</h2>
  <p style="color:#888;font-size:13px">These run automatically on startup. Review anything unfamiliar.</p>
  <table>
    <tr><th>File</th><th>Full Path</th></tr>
    {rows(startup, ['file','path'])}
  </table>

  <h2>Suspicious Network Connections</h2>
  <table>
    <tr><th>PID</th><th>Process</th><th>Remote Address</th></tr>
    {rows(network, ['pid','process','remote'])}
  </table>

  <p style="margin-top:40px;color:#555;font-size:12px">
    Keylogger Detection Scanner — Ethical Cybersecurity Project
  </p>
</body>
</html>"""

    with open("report.html", "w", encoding="utf-8") as f:
        f.write(html)
    print("Report saved as report.html — open it in your browser.")

# ── RUN ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("Scanning processes...")
    p = check_processes()
    print("Checking startup folder...")
    s = check_startup()
    print("Checking network connections...")
    n = check_network()
    build_report(p, s, n)
