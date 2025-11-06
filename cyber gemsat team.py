# tiny_lightsat_web_ui_responsive.py
from flask import Flask, request, jsonify, render_template_string
import time, hmac, hashlib

app = Flask(__name__)

# --- Shared secret (for demo only!) ---
SHARED_KEY = b"replace_with_a_strong_shared_key_32"

# --- HMAC computation helper ---
def compute_mac(seq, ts, cmd):
    msg = f"{seq}|{ts}|{cmd}".encode()
    return hmac.new(SHARED_KEY, msg, hashlib.sha256).hexdigest()

# --- CubeSat API endpoint ---
last_seq = 0

@app.route('/command', methods=['POST'])
def cubesat_command():
    global last_seq
    try:
        pkt = request.get_json(force=True)
        seq = int(pkt.get("seq", 0))
        ts = int(pkt.get("ts", 0))
        cmd = str(pkt.get("cmd", ""))
        recv_mac = pkt.get("mac", "")
    except Exception as e:
        return jsonify({"error": f"bad packet: {e}"}), 400

    # 1) Verify HMAC
    expected_mac = compute_mac(seq, ts, cmd)
    if not hmac.compare_digest(recv_mac, expected_mac):
        return jsonify({"error": "auth failed"}), 403

    # 2) Timestamp freshness (±30s)
    now = int(time.time())
    if abs(now - ts) > 30:
        return jsonify({"error": "timestamp skew", "ts": ts, "now": now}), 400

    # 3) Replay protection
    if seq <= last_seq:
        return jsonify({"error": "replay or old seq", "last_seq": last_seq}), 400

    # ✅ Passed all checks
    last_seq = seq
    print(f"[CubeSat] Executed {cmd} seq={seq}")
    return jsonify({"status": "ACK", "cmd": cmd, "seq": seq})

# --- Responsive Web UI (HTML + CSS + JS) ---
HTML_PAGE = """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Tiny LightSat — Responsive Control Panel</title>
<style>
  :root{
    --bg-1: #071028;
    --bg-2: #081524;
    --card: rgba(11,18,32,0.85);
    --accent: #22c1c3;
    --muted: #9aa6b2;
    --glass: rgba(255,255,255,0.03);
    --radius: 12px;
  }

  /* page + centering */
  html,body{ height:100%; margin:0; font-family:Inter, system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue"; background: linear-gradient(180deg,var(--bg-1), var(--bg-2)); color: #e6eef6; -webkit-font-smoothing:antialiased; -moz-osx-font-smoothing:grayscale; }

  .container{
    max-width:1200px;
    margin:clamp(18px, 3vw, 36px) auto;
    padding:clamp(12px, 2vw, 28px);
    box-sizing:border-box;
  }

  /* Responsive grid: 2 columns on wide screens, 1 column on small screens */
  .wrap{
    display:grid;
    grid-template-columns: 1fr 440px;
    gap: clamp(14px, 2.2vw, 28px);
    align-items:start;
  }

  /* Cards */
  .card{
    background: linear-gradient(180deg, rgba(255,255,255,0.02), transparent);
    border: 1px solid rgba(255,255,255,0.04);
    padding: clamp(12px, 2vw, 20px);
    border-radius: var(--radius);
    box-shadow: 0 6px 28px rgba(2,6,23,0.6);
    min-height: 120px;
  }

  h1{ margin:0 0 8px 0; font-size: clamp(16px, 1.6vw, 20px); color:var(--accent); }
  p.lead{ margin:0 0 12px 0; color:var(--muted); font-size: clamp(12px, 1.1vw, 14px); }

  label{ display:block; margin-top:8px; font-size: clamp(12px, 1vw, 13px); color:var(--muted); }
  input[type="text"], input[type="number"]{
    width:100%; padding:10px 12px; margin-top:6px; border-radius:10px;
    border:1px solid rgba(255,255,255,0.06); background:var(--glass); color:inherit; box-sizing:border-box; font-size:14px;
  }

  .controls{ display:flex; gap:10px; margin-top:12px; flex-wrap:wrap; }
  button{
    padding:10px 14px; background:linear-gradient(90deg,var(--accent), #7fe7e9); color:#012; border:none; border-radius:10px; cursor:pointer; font-weight:600;
  }
  button.secondary{ background:transparent; color:var(--accent); border:1px solid rgba(255,255,255,0.04); }

  .log{
    height: min(40vh, 420px);
    overflow:auto; margin-top:8px; background: rgba(0,0,0,0.22);
    padding:10px; border-radius:8px; font-family: monospace; font-size: 13px; color:#dff7f6;
  }

  .small{ font-size:12px; color:var(--muted); }

  pre{
    white-space: pre-wrap;
    word-wrap: break-word;
    background: rgba(0,0,0,0.12);
    padding:10px; border-radius:8px; margin-top:8px; font-family:monospace; font-size:13px; color: #eaf7f6;
  }

  /* make right-hand column sticky on tall screens */
  .right-col{
    position: sticky;
    top: clamp(12px, 3vh, 20px);
    align-self:start;
  }

  /* Responsive adjustments */
  @media (max-width: 1000px){
    .wrap{ grid-template-columns: 1fr 360px; }
  }

  @media (max-width: 820px){
    .wrap{ grid-template-columns: 1fr; }
    .right-col{ position: static; }
    .card{ padding: 12px; }
  }

  @media (max-width:420px){
    input[type="text"], input[type="number"]{ font-size: 14px; padding:9px; }
    button{ padding:9px 12px; font-size:14px; }
  }

  /* small helpers */
  .row{ display:flex; gap:8px; align-items:center; }
  .col{ display:flex; flex-direction:column; gap:6px; }
</style>
</head>
<body>
  <div class="container">
    <div class="wrap">
      <div class="card">
        <h1>Tiny LightSat — Control Console</h1>
        <p class="lead">Send commands to the CubeSat (simulated). Each command is signed with HMAC-SHA256 + timestamp + sequence number.</p>

        <div class="col">
          <label for="cmd">Command (cmd)</label>
          <input id="cmd" type="text" value="status"/>

          <label for="seq">Sequence (seq)</label>
          <input id="seq" type="number" value="1"/>

          <div class="controls">
            <button id="sendBtn">Send Command</button>
            <button id="incBtn" class="secondary">+ Seq</button>
            <button id="tamperBtn" class="secondary">Send Tampered MAC</button>
            <button id="delayBtn" class="secondary">Send with Delayed Time</button>
            <div style="flex:1"></div>
          </div>

          <label class="small">Server URL</label>
          <input id="url" type="text" value="/command"/>

          <label class="small">Shared Key (demo only!)</label>
          <input id="sharedKey" type="text" value="replace_with_a_strong_shared_key_32"/>

          <div style="margin-top:12px;">
            <div class="small">Logs</div>
            <div id="log" class="log"></div>
          </div>
        </div>
      </div>

      <div class="card right-col">
        <h1>Details & Helpers</h1>
        <p class="lead">Live JSON packet preview and server response.</p>

        <div>
          <div class="small">Constructed packet (live preview)</div>
          <pre id="packet">{ "seq": 1, "cmd": "status", "ts": 0, "mac": "..." }</pre>
        </div>

        <div style="margin-top:12px;">
          <div class="small">Server response</div>
          <pre id="response">No response yet.</pre>
        </div>

        <p class="small" style="margin-top:12px; color:var(--muted)">
          The server validates HMAC, timestamp freshness (±30s), and monotonic sequence numbers.<br>
          Use <b>Send Tampered MAC</b> to test authentication failure, and <b>Send with Delayed Time</b> to test timestamp rejection.
        </p>
      </div>
    </div>
  </div>

<script>
/* Client-side JS:
   - Computes HMAC-SHA256 via Web Crypto API
   - Builds JSON packet and sends it via fetch()
   - Displays server responses in the UI
*/

const logEl = document.getElementById('log');
const packetEl = document.getElementById('packet');
const respEl = document.getElementById('response');
const cmdInput = document.getElementById('cmd');
const seqInput = document.getElementById('seq');
const urlInput = document.getElementById('url');
const sharedKeyInput = document.getElementById('sharedKey');

function appendLog(msg){
  const t = new Date().toLocaleTimeString();
  logEl.innerText = `[${t}] ${msg}\n` + logEl.innerText;
}

function toHex(buffer){
  const bytes = new Uint8Array(buffer);
  return Array.from(bytes).map(b => b.toString(16).padStart(2,'0')).join('');
}

async function computeMacJS(seq, ts, cmd){
  const msgStr = `${seq}|${ts}|${cmd}`;
  const enc = new TextEncoder();
  const msg = enc.encode(msgStr);
  const keyStr = sharedKeyInput.value || "";
  const keyBytes = enc.encode(keyStr);
  const cryptoKey = await crypto.subtle.importKey(
    "raw", keyBytes, { name: "HMAC", hash: { name: "SHA-256" } }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, msg);
  return toHex(sig);
}

/* buildPacket(seq, cmd, options)
   options = { tamper: bool, tsOffsetSec: integer (can be negative) }
   returns packet object and updates preview
*/
async function buildPacket(seq, cmd, options = {}){
  const tamper = options.tamper || false;
  const tsOffset = options.tsOffsetSec || 0;
  const ts = Math.floor(Date.now()/1000) + tsOffset;
  const mac = await computeMacJS(seq, ts, cmd);
  const macFinal = tamper ? (mac.slice(0, -1) + (mac.slice(-1) === '0' ? '1' : '0')) : mac;
  const pkt = { seq: seq, cmd: cmd, ts: ts, mac: macFinal };
  packetEl.innerText = JSON.stringify(pkt, null, 2);
  return pkt;
}

async function sendCommand(tamper=false, delayed=false){
  const cmd = cmdInput.value.trim();
  const seq = parseInt(seqInput.value || "0", 10);
  const url = urlInput.value || "/command";

  if (!cmd) { appendLog("Enter a command first."); return; }
  if (!seq && seq !== 0) { appendLog("Invalid sequence number."); return; }

  appendLog(`Building packet for cmd='${cmd}', seq=${seq}${delayed ? ", with delayed ts" : ""}${tamper ? ", tampered mac" : ""}`);
  // delayed -> subtract 60 seconds (you can change amount)
  const tsOffset = delayed ? -60 : 0;
  const pkt = await buildPacket(seq, cmd, { tamper: tamper, tsOffsetSec: tsOffset });

  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(pkt)
    });
    const text = await res.text();
    try {
      const j = JSON.parse(text);
      respEl.innerText = JSON.stringify(j, null, 2);
    } catch(e){
      respEl.innerText = text;
    }
    appendLog(`Sent -> HTTP ${res.status}`);
  } catch (err) {
    appendLog("Network error: " + err);
    respEl.innerText = String(err);
  }
}

document.getElementById('sendBtn').addEventListener('click', async ()=> { await sendCommand(false, false); });
document.getElementById('tamperBtn').addEventListener('click', async ()=> { await sendCommand(true, false); });
document.getElementById('delayBtn').addEventListener('click', async ()=> { await sendCommand(false, true); });
document.getElementById('incBtn').addEventListener('click', ()=> {
  seqInput.value = String((parseInt(seqInput.value || "0",10) || 0) + 1);
});

async function updatePreview(){
  const s = parseInt(seqInput.value || "0",10) || 0;
  const cmd = cmdInput.value || "";
  try{
    // preview uses current time (no delay)
    await buildPacket(s, cmd, { tamper: false, tsOffsetSec: 0 });
  }catch(e){
    packetEl.innerText = "Waiting... (enter shared key)";
  }
}
cmdInput.addEventListener('input', updatePreview);
seqInput.addEventListener('input', updatePreview);
sharedKeyInput.addEventListener('input', updatePreview);
updatePreview();
</script>
</body>
</html>
"""

@app.route('/')
def index():
    return render_template_string(HTML_PAGE)

if __name__ == "__main__":
    print("[CubeSat] Responsive Web UI + API running at http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=True)
