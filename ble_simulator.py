#!/usr/bin/env python3
"""
mdm_singlefile.py

Single-file demo MDM-like system (server + agent modes).
SAFE: Only controls devices with an installed agent (explicit consent).
Agent executes ONLY whitelisted/demo actions. Audit-logged.

Usage:
  Server:
    python mdm_singlefile.py --server --host 0.0.0.0 --port 8000

  Agent (on device you OWN or are authorized to manage):
    python mdm_singlefile.py --agent --server-url http://SERVER:8000

Notes:
 - This is for demonstration, training, and lab use only.
 - Do NOT use to access devices you don't own or manage.
"""
import argparse
import sqlite3
import threading
import time
import uuid
import json
import os
import sys
from datetime import datetime, timedelta
from http import HTTPStatus
from urllib.parse import urljoin

# ---- Dependencies: we use FastAPI + Uvicorn for the server and requests for agent ----
try:
    from fastapi import FastAPI, Request, Response, HTTPException, Depends, Form
    from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
    from fastapi.security import HTTPBasic, HTTPBasicCredentials
    import uvicorn
    import requests
except Exception as e:
    print("Missing dependencies. Install with:\n  pip install fastapi uvicorn requests\n")
    raise

# -----------------------
# Config & Defaults
# -----------------------
DB_PATH = os.environ.get("MDM_DB", "mdm_demo.db")
ADMIN_USER = os.environ.get("MDM_ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("MDM_ADMIN_PASS", "admin")  # change before real demos
AGENT_POLL_INTERVAL = int(os.environ.get("AGENT_POLL", "6"))  # seconds
AUDIT_RETENTION_DAYS = 30

# Safe shell whitelist (agent will only execute these if enabled explicitly)
SHELL_WHITELIST = {
    "hostname": "hostname",
    "uptime": "uptime"  # useful on Linux/macOS demo devices
}

# -----------------------
# Utilities
# -----------------------
def now_iso():
    return datetime.utcnow().isoformat() + "Z"

def init_db(conn):
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS devices (
        device_id TEXT PRIMARY KEY,
        name TEXT,
        token TEXT,
        group_name TEXT,
        enrolled_at TEXT,
        last_seen TEXT,
        meta TEXT
    )""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS commands (
        id TEXT PRIMARY KEY,
        device_id TEXT,
        action TEXT,
        payload TEXT,
        status TEXT,
        created_at TEXT,
        scheduled_for TEXT,
        origin TEXT
    )""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS audit (
        id TEXT PRIMARY KEY,
        ts TEXT,
        actor TEXT,
        event_type TEXT,
        details TEXT
    )""")
    conn.commit()

def db_connect(path=DB_PATH):
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    init_db(conn)
    return conn

def log_audit(conn, actor, event_type, details):
    cur = conn.cursor()
    cur.execute("INSERT INTO audit (id, ts, actor, event_type, details) VALUES (?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), now_iso(), actor, event_type, json.dumps(details)))
    conn.commit()

# -----------------------
# Server (FastAPI)
# -----------------------
app = FastAPI(title="MDM Demo Server (single-file)")
security = HTTPBasic()

def get_db():
    db = db_connect()
    try:
        yield db
    finally:
        db.close()

def check_admin(creds: HTTPBasicCredentials = Depends(security)):
    # Very simple HTTP Basic auth for demo only
    correct_user = creds.username == ADMIN_USER
    correct_pass = creds.password == ADMIN_PASS
    if not (correct_user and correct_pass):
        raise HTTPException(status_code=HTTPStatus.UNAUTHORIZED, detail="Unauthorized")
    return creds.username

@app.get("/", response_class=HTMLResponse)
def index():
    return RedirectResponse(url="/admin")

# Admin UI (simple)
ADMIN_HTML = """
<!doctype html>
<html>
<head><meta charset="utf-8"><title>MDM Demo Admin</title></head>
<body style="font-family:system-ui;padding:20px">
<h2>MDM Demo — Admin Console</h2>
<p>Server time: {{now}}</p>
<h3>Devices</h3>
<table border="1" cellpadding="6">
<tr><th>Device ID</th><th>Name</th><th>Group</th><th>Last seen</th><th>Actions</th></tr>
{% for d in devices %}
<tr>
<td>{{d['device_id']}}</td>
<td>{{d['name']}}</td>
<td>{{d['group_name']}}</td>
<td>{{d['last_seen']}}</td>
<td>
<form method="post" action="/admin/send_command">
  <input type="hidden" name="device_id" value="{{d['device_id']}}" />
  <select name="action">
    <option value="show_message">Show Message</option>
    <option value="simulate_lock">Simulate Lock</option>
    <option value="collect_status">Collect Status</option>
  </select>
  <input name="payload" placeholder='{"message":"Hello"}' style="width:240px" />
  <button type="submit">Queue</button>
</form>
</td>
</tr>
{% endfor %}
</table>

<h3>Queue scheduled command to group</h3>
<form method="post" action="/admin/schedule_group">
  Group name: <input name="group" /> Action:
  <select name="action">
    <option value="show_message">Show Message</option>
    <option value="simulate_lock">Simulate Lock</option>
  </select>
  Payload: <input name="payload" style="width:260px" />
  Delay sec: <input name="delay" value="5" style="width:80px" />
  <button type="submit">Schedule</button>
</form>

<h3>Audit</h3>
<p><a href="/admin/audit">View recent audit</a></p>
</body>
</html>
"""

from jinja2 import Template

@app.get("/admin", response_class=HTMLResponse)
def admin_dashboard(user=Depends(check_admin), db=Depends(get_db)):
    cur = db.cursor()
    cur.execute("SELECT * FROM devices ORDER BY last_seen DESC")
    devices = [dict(row) for row in cur.fetchall()]
    return Template(ADMIN_HTML).render(now=now_iso(), devices=devices)

@app.post("/admin/send_command")
def admin_send_command(device_id: str = Form(...), action: str = Form(...), payload: str = Form(""), user=Depends(check_admin), db=Depends(get_db)):
    # queue command immediately for device
    cmd = {
        "id": str(uuid.uuid4()),
        "device_id": device_id,
        "action": action,
        "payload": payload or "{}",
        "status": "queued",
        "created_at": now_iso(),
        "scheduled_for": None,
        "origin": user
    }
    cur = db.cursor()
    cur.execute("INSERT INTO commands (id, device_id, action, payload, status, created_at, scheduled_for, origin) VALUES (?,?,?,?,?,?,?,?)",
                (cmd["id"], cmd["device_id"], cmd["action"], cmd["payload"], cmd["status"], cmd["created_at"], cmd["scheduled_for"], cmd["origin"]))
    db.commit()
    log_audit(db, user, "queue_command", {"cmd": cmd})
    return RedirectResponse(url="/admin", status_code=303)

@app.post("/admin/schedule_group")
def schedule_group(group: str = Form(...), action: str = Form(...), payload: str = Form(""), delay: int = Form(5), user=Depends(check_admin), db=Depends(get_db)):
    # schedule command to all devices in group after `delay` seconds
    cur = db.cursor()
    cur.execute("SELECT device_id FROM devices WHERE group_name = ?", (group,))
    rows = cur.fetchall()
    scheduled_time = (datetime.utcnow() + timedelta(seconds=int(delay))).isoformat() + "Z"
    for r in rows:
        cmdid = str(uuid.uuid4())
        cur.execute("INSERT INTO commands (id, device_id, action, payload, status, created_at, scheduled_for, origin) VALUES (?,?,?,?,?,?,?,?)",
                    (cmdid, r["device_id"], action, payload or "{}", "scheduled", now_iso(), scheduled_time, user))
    db.commit()
    log_audit(db, user, "schedule_group", {"group": group, "action": action, "payload": payload, "delay": delay})
    return RedirectResponse(url="/admin", status_code=303)

@app.get("/admin/audit", response_class=HTMLResponse)
def view_audit(user=Depends(check_admin), db=Depends(get_db)):
    cur = db.cursor()
    cutoff = (datetime.utcnow() - timedelta(days=AUDIT_RETENTION_DAYS)).isoformat() + "Z"
    cur.execute("SELECT * FROM audit WHERE ts > ? ORDER BY ts DESC LIMIT 500", (cutoff,))
    rows = cur.fetchall()
    html = "<html><body><h2>Audit (recent)</h2><table border=1 cellpadding=6><tr><th>ts</th><th>actor</th><th>event</th><th>details</th></tr>"
    for r in rows:
        html += f"<tr><td>{r['ts']}</td><td>{r['actor']}</td><td>{r['event_type']}</td><td><pre>{r['details']}</pre></td></tr>"
    html += "</table><p><a href='/admin'>Back</a></p></body></html>"
    return HTMLResponse(html)

# Public enrollment endpoint (called by agent)
@app.post("/enroll")
def enroll_device(payload: dict, db=Depends(get_db)):
    """
    Expected JSON: { device_id: str, device_name: str, meta: {...} }
    Returns: { token: str, device_id }
    """
    device_id = payload.get("device_id") or str(uuid.uuid4())
    name = payload.get("device_name") or "Unknown"
    meta = payload.get("meta") or {}
    token = str(uuid.uuid4())
    cur = db.cursor()
    cur.execute("INSERT OR REPLACE INTO devices (device_id, name, token, group_name, enrolled_at, last_seen, meta) VALUES (?,?,?,?,?,?,?)",
                (device_id, name, token, meta.get("group"), now_iso(), now_iso(), json.dumps(meta)))
    db.commit()
    log_audit(db, device_id, "enroll", {"device_id": device_id, "name": name, "meta": meta})
    return JSONResponse({"status": "ok", "token": token, "device_id": device_id})

# Device polling endpoint (agent calls to fetch commands)
@app.get("/poll/{device_id}")
def poll(device_id: str, token: str = None, db=Depends(get_db)):
    cur = db.cursor()
    cur.execute("SELECT token FROM devices WHERE device_id = ?", (device_id,))
    row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Unknown device")
    expected = row["token"]
    if token != expected:
        raise HTTPException(status_code=403, detail="Invalid token")
    # fetch commands that are queued or scheduled and due
    now = datetime.utcnow().isoformat() + "Z"
    cur.execute("""SELECT * FROM commands WHERE device_id = ? AND
                   (status = 'queued' OR (status = 'scheduled' AND scheduled_for <= ?))
                   ORDER BY created_at""", (device_id, now))
    rows = cur.fetchall()
    cmds = []
    for r in rows:
        cmds.append(dict(r))
        cur.execute("UPDATE commands SET status = 'delivered' WHERE id = ?", (r["id"],))
    # update last_seen
    cur.execute("UPDATE devices SET last_seen = ? WHERE device_id = ?", (now, device_id))
    db.commit()
    if cmds:
        log_audit(db, device_id, "poll_commands", {"count": len(cmds), "cmd_ids": [c["id"] for c in cmds]})
    return JSONResponse({"commands": cmds})

# Admin endpoint to list devices (JSON)
@app.get("/api/devices")
def api_devices(user=Depends(check_admin), db=Depends(get_db)):
    cur = db.cursor()
    cur.execute("SELECT device_id, name, group_name, enrolled_at, last_seen, meta FROM devices")
    return JSONResponse([dict(r) for r in cur.fetchall()])

# Admin endpoint to directly queue a command (JSON)
@app.post("/api/send_command")
def api_send_command(payload: dict, user=Depends(check_admin), db=Depends(get_db)):
    dev = payload.get("device_id")
    action = payload.get("action")
    data = payload.get("payload", {})
    if not dev or not action:
        raise HTTPException(status_code=400, detail="device_id and action required")
    cmdid = str(uuid.uuid4())
    cur = db.cursor()
    cur.execute("INSERT INTO commands (id, device_id, action, payload, status, created_at, scheduled_for, origin) VALUES (?,?,?,?,?,?,?,?)",
                (cmdid, dev, action, json.dumps(data), "queued", now_iso(), None, user))
    db.commit()
    log_audit(db, user, "queue_command", {"cmd_id": cmdid, "device_id": dev, "action": action, "payload": data})
    return JSONResponse({"status": "queued", "id": cmdid})

# -----------------------
# Agent (polling client)
# -----------------------
def agent_mode(server_url, device_name=None, poll_interval=AGENT_POLL_INTERVAL, allow_shell=False):
    """
    Agent flow:
     - generate or reuse device_id & token file in local dir
     - enroll if necessary
     - poll server every poll_interval seconds for commands
     - execute allowed actions (whitelisted)
     - report audit by calling server? (we rely on server audit)
    """
    # local storage
    local_state_file = os.path.join(os.getcwd(), ".mdm_agent_state.json")
    state = {}
    if os.path.exists(local_state_file):
        try:
            state = json.load(open(local_state_file, "r"))
        except:
            state = {}
    device_id = state.get("device_id") or str(uuid.uuid4())
    token = state.get("token")
    if not device_name:
        device_name = state.get("device_name") or f"agent-{os.uname().nodename}"
    print(f"[AGENT] Device ID: {device_id} Name: {device_name}")
    # enroll if no token
    if not token:
        print("[AGENT] Enrolling with server...")
        try:
            r = requests.post(urljoin(server_url, "/enroll"), json={"device_id": device_id, "device_name": device_name, "meta": {"os": sys.platform}})
            r.raise_for_status()
            info = r.json()
            token = info.get("token")
            device_id = info.get("device_id")
            state.update({"device_id": device_id, "token": token, "device_name": device_name})
            open(local_state_file, "w").write(json.dumps(state))
            print("[AGENT] Enrolled. Token saved locally.")
        except Exception as e:
            print("[AGENT] Enrollment failed:", e)
            return
    else:
        print("[AGENT] Using existing token.")

    print("[AGENT] Starting poll loop. Poll interval:", poll_interval, "s")
    try:
        while True:
            try:
                poll_url = urljoin(server_url, f"/poll/{device_id}")
                resp = requests.get(poll_url, params={"token": token}, timeout=15)
                if resp.status_code == 200:
                    data = resp.json()
                    cmds = data.get("commands", [])
                    if cmds:
                        print(f"[AGENT] Received {len(cmds)} command(s).")
                    for cmd in cmds:
                        handle_agent_command(cmd, allow_shell)
                else:
                    print("[AGENT] Poll HTTP", resp.status_code, resp.text)
            except Exception as e:
                print("[AGENT] Poll error:", e)
            time.sleep(poll_interval)
    except KeyboardInterrupt:
        print("\n[AGENT] Exiting on user interrupt.")

def handle_agent_command(cmd, allow_shell):
    """
    Allowed/whitelisted actions:
     - show_message: payload {"message": "..."} -> print to console
     - simulate_lock: payload {} -> print big WARNING but do NOT lock
     - collect_status: payload {} -> print some details (demo)
     - run_shell: payload {"cmd": "hostname"} -> only allowed if allow_shell True and cmd in whitelist
    All actions are logged to local console. The server audit also records delivery.
    """
    print("----")
    print(f"[AGENT] Executing command {cmd.get('id')} action={cmd.get('action')}")
    action = cmd.get("action")
    payload = cmd.get("payload")
    try:
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except:
                payload = {"raw": payload}
    except:
        payload = {"raw": str(payload)}
    if action == "show_message":
        msg = payload.get("message", "<no message>")
        print("\n====== USER MESSAGE ======")
        print(msg)
        print("==========================\n")
    elif action == "simulate_lock":
        print("\n!!!!! SIMULATED LOCK (demo) !!!!!")
        print("This is a simulation only — device NOT locked. Admin:", cmd.get("origin"))
        print("If this were a real MDM with Device Owner privileges, a lock could be issued.")
        print("=================================\n")
    elif action == "collect_status":
        # produce a simple status summary
        status = {
            "time": now_iso(),
            "platform": sys.platform,
            "node": os.uname().nodename,
            "uptime_est": get_uptime()
        }
        print("[AGENT] STATUS:", json.dumps(status, indent=2))
    elif action == "run_shell":
        if not allow_shell:
            print("[AGENT] run_shell refused (allow_shell not set).")
        else:
            cmdstr = payload.get("cmd")
            if cmdstr not in SHELL_WHITELIST and cmdstr not in SHELL_WHITELIST.values():
                print("[AGENT] Shell command not in whitelist:", cmdstr)
            else:
                # run the whitelisted command
                import subprocess
                try:
                    print("[AGENT] Running shell:", cmdstr)
                    out = subprocess.check_output(cmdstr, shell=True, stderr=subprocess.STDOUT, timeout=15)
                    print("[AGENT] Shell output:\n", out.decode())
                except Exception as e:
                    print("[AGENT] Shell error:", e)
    else:
        print("[AGENT] Unknown action:", action)
    # local side-effect: write a local audit file
    try:
        local_audit = os.path.join(os.getcwd(), ".mdm_agent_local_audit.log")
        with open(local_audit, "a") as f:
            f.write(now_iso() + " " + json.dumps({"cmd_id": cmd.get("id"), "action": action, "payload": payload}) + "\n")
    except:
        pass

def get_uptime():
    try:
        if sys.platform.startswith("linux"):
            with open("/proc/uptime","r") as f:
                secs = float(f.readline().split()[0])
                return f"{int(secs // 3600)}h{int((secs%3600)//60)}m"
        else:
            return "n/a"
    except:
        return "n/a"

# -----------------------
# CLI & Entrypoint
# -----------------------
def main():
    parser = argparse.ArgumentParser(description="MDM single-file demo (server + agent).")
    parser.add_argument("--server", action="store_true", help="Run server mode (HTTP Admin + API).")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--agent", action="store_true", help="Run agent mode (enroll + poll).")
    parser.add_argument("--server-url", default="http://127.0.0.1:8000", help="URL of server (for agent).")
    parser.add_argument("--device-name", default=None, help="Device friendly name for agent enrollment.")
    parser.add_argument("--poll", type=int, default=AGENT_POLL_INTERVAL, help="Agent poll interval seconds.")
    parser.add_argument("--allow-shell", action="store_true", help="Allow agent to run whitelisted shell commands (dangerous - demo only).")
    args = parser.parse_args()

    if args.server:
        print(f"[SERVER] Starting server on {args.host}:{args.port}")
        # ensure DB exists
        db = db_connect()
        db.close()
        uvicorn.run("mdm_singlefile:app", host=args.host, port=args.port, log_level="info")
    elif args.agent:
        # run agent loop in current process
        print("[AGENT] Starting agent mode.")
        agent_mode(args.server_url, device_name=args.device_name, poll_interval=args.poll, allow_shell=args.allow_shell)
    else:
        print("Please run with --server (server) or --agent (device). Example:")
        print("  python mdm_singlefile.py --server --host 0.0.0.0 --port 8000")
        print("  python mdm_singlefile.py --agent --server-url http://192.168.1.10:8000")
        sys.exit(1)

if __name__ == "__main__":
    main()
