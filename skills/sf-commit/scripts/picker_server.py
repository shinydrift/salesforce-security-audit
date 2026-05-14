#!/usr/bin/env python3
"""
Browser-based component picker for sf-commit.
Usage: python3 picker_server.py <uuid> <components_json_file>

- Picks a free port automatically (multi-session safe)
- Session data isolated under .sf-commit-tmp/<uuid>/
- Prints PICKER_READY:<port> once server is up (agent opens browser)
- Prints SELECTIONS_READY:<uuid> once user submits (Monitor hook fires)
- Self-terminates after writing selections.json
- Times out after IDLE_TIMEOUT_SECONDS if browser is never submitted
"""
import sys
import json
import html as html_lib
import threading
import subprocess
import platform
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs

IDLE_TIMEOUT_SECONDS = 600  # 10 minutes — shut down if user never submits

if len(sys.argv) < 3:
    print("Usage: picker_server.py <uuid> <components_json_file>", file=sys.stderr)
    sys.exit(1)

SESSION_ID = sys.argv[1]
COMPONENTS_FILE = sys.argv[2]

SESSION_DIR = Path(f".sf-commit-tmp/{SESSION_ID}")
SELECTIONS_FILE = SESSION_DIR / "selections.json"

SESSION_DIR.mkdir(parents=True, exist_ok=True)

with open(COMPONENTS_FILE) as f:
    components = json.load(f)

by_type: dict = {}
for comp in components:
    by_type.setdefault(comp.get("type", "Unknown"), []).append(comp)


def generate_html(port: int) -> str:
    groups = ""
    for type_name, comps in sorted(by_type.items()):
        safe_type = html_lib.escape(type_name)
        items = ""
        for c in comps:
            safe_name = html_lib.escape(c["fullName"])
            # JSON is safe inside a single-quoted attribute after escaping quotes
            val = json.dumps(c).replace("&", "&amp;").replace("'", "&#39;").replace('"', "&quot;")
            items += (
                f'<label class="item">'
                f"<input type=\"checkbox\" name=\"component\" value='{val}' checked>"
                f"<span>{safe_name}</span></label>\n"
            )
        groups += f"""
        <div class="group">
          <div class="group-header">
            <input type="checkbox" class="type-toggle" checked onchange="toggleGroup(this)">
            <strong>{safe_type}</strong>
            <span class="count">{len(comps)}</span>
          </div>
          <div class="group-items">{items}</div>
        </div>"""

    safe_session = html_lib.escape(SESSION_ID)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>sf-commit — Select Components</title>
  <style>
    *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #f0f2f5; min-height: 100vh; padding: 32px 20px; }}
    .card {{ max-width: 760px; margin: 0 auto; background: white; border-radius: 12px; box-shadow: 0 2px 12px rgba(0,0,0,.08); overflow: hidden; }}
    .header {{ background: #0070d2; color: white; padding: 24px 28px; }}
    .header h1 {{ font-size: 20px; font-weight: 600; }}
    .header p {{ font-size: 13px; opacity: .85; margin-top: 4px; }}
    .session {{ font-size: 11px; opacity: .6; margin-top: 6px; font-family: monospace; }}
    .body {{ padding: 24px 28px; }}
    .toolbar {{ display: flex; gap: 8px; margin-bottom: 20px; }}
    .btn {{ padding: 7px 14px; border: 1px solid #d8dde6; border-radius: 6px; background: white; cursor: pointer; font-size: 13px; color: #444; }}
    .btn:hover {{ background: #f4f6f9; }}
    .btn-primary {{ background: #0070d2; color: white; border-color: #0070d2; font-size: 14px; padding: 10px 24px; }}
    .btn-primary:hover {{ background: #005fb2; }}
    .btn-primary:disabled {{ opacity: .5; cursor: not-allowed; }}
    .group {{ border: 1px solid #e8ecf0; border-radius: 8px; margin-bottom: 12px; overflow: hidden; }}
    .group-header {{ display: flex; align-items: center; gap: 10px; padding: 10px 14px; background: #f8f9fb; border-bottom: 1px solid #e8ecf0; cursor: pointer; user-select: none; }}
    .group-header strong {{ flex: 1; font-size: 13px; text-transform: uppercase; letter-spacing: .5px; color: #3e4a5a; }}
    .count {{ background: #e0e7f0; color: #0070d2; border-radius: 10px; padding: 1px 8px; font-size: 11px; font-weight: 600; }}
    .group-items {{ padding: 8px 14px; display: flex; flex-direction: column; gap: 6px; }}
    .item {{ display: flex; align-items: center; gap: 8px; padding: 4px 0; }}
    .item input {{ width: 15px; height: 15px; cursor: pointer; accent-color: #0070d2; }}
    .item span {{ font-size: 14px; color: #222; }}
    .actions {{ margin-top: 24px; display: flex; justify-content: flex-end; }}
    .done {{ display: none; text-align: center; padding: 48px 28px; }}
    .done h2 {{ color: #28a745; font-size: 22px; margin-bottom: 10px; }}
    .done p {{ color: #666; }}
    .footer {{ text-align: center; font-size: 12px; color: #bbb; padding: 12px; }}
  </style>
</head>
<body>
<div class="card">
  <div class="header">
    <h1>Salesforce Component Picker</h1>
    <p>Select which components to retrieve and commit to git.</p>
    <div class="session">session: {safe_session}</div>
  </div>
  <div class="body" id="main">
    <div class="toolbar">
      <button type="button" class="btn" onclick="setAll(true)">Select All</button>
      <button type="button" class="btn" onclick="setAll(false)">Deselect All</button>
    </div>
    <form id="form">
      {groups}
      <div class="actions">
        <button type="submit" id="submit-btn" class="btn btn-primary">Commit Selected &rarr;</button>
      </div>
    </form>
  </div>
  <div class="done" id="done">
    <h2>&#10003; Selections saved</h2>
    <p>You can close this tab — the commit process is continuing in your terminal.</p>
  </div>
  <div class="footer">sf-commit &bull; port {port} &bull; session {html_lib.escape(SESSION_ID[:8])}&hellip;</div>
</div>
<script>
  function setAll(v) {{
    document.querySelectorAll('input[type=checkbox]').forEach(i => i.checked = v);
  }}
  function toggleGroup(cb) {{
    cb.closest('.group').querySelectorAll('.item input').forEach(i => i.checked = cb.checked);
  }}
  document.getElementById('form').addEventListener('submit', async e => {{
    e.preventDefault();
    const btn = document.getElementById('submit-btn');
    btn.disabled = true;
    btn.textContent = 'Saving...';
    const data = new FormData(e.target);
    await fetch('/submit', {{ method: 'POST', body: new URLSearchParams(data) }});
    document.getElementById('main').style.display = 'none';
    document.getElementById('done').style.display = 'block';
  }});
</script>
</body>
</html>"""


# Bind to port 0 — OS assigns a free port atomically, no TOCTOU race
server = HTTPServer(("127.0.0.1", 0), None)  # placeholder handler
port = server.server_address[1]
html = generate_html(port)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(html.encode())

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode()
        params = parse_qs(body, keep_blank_values=True)
        selected = []
        for v in params.get("component", []):
            try:
                selected.append(json.loads(v))
            except Exception:
                pass

        with open(SELECTIONS_FILE, "w") as f:
            json.dump(selected, f, indent=2)

        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

        # Signal Monitor hook before shutting down
        print(f"SELECTIONS_READY:{SESSION_ID}", flush=True)
        threading.Thread(target=server.shutdown, daemon=True).start()

    def log_message(self, *args):
        pass


# Install the handler now that the class is defined
server.RequestHandlerClass = Handler

# Idle timeout — shut down cleanly if user never submits
def _timeout():
    print(f"PICKER_TIMEOUT:{SESSION_ID}", flush=True)
    server.shutdown()

timer = threading.Timer(IDLE_TIMEOUT_SECONDS, _timeout)
timer.daemon = True
timer.start()

# Signal agent that server is up — browser can now be opened
print(f"PICKER_READY:{port}", flush=True)

url = f"http://127.0.0.1:{port}"
sys_name = platform.system()
if sys_name == "Darwin":
    subprocess.Popen(["open", url])
else:
    subprocess.Popen(["xdg-open", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

server.serve_forever()
timer.cancel()
