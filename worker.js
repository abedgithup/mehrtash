// Cloudflare Worker - VLESS WebSocket Proxy with Control Panel
const USER_ID = "3d75d07e-a861-43be-8007-3f8b180995e5";

// Helper: generate VLESS share link
function vlessLink(uuid, hostname) {
  return `vless://${uuid}@${hostname}:443?encryption=none&security=tls&sni=${hostname}&fp=chrome&type=ws&host=${hostname}&path=ws&ed=4096#${hostname}`;
}

// ---------- VLESS WebSocket Proxy Core ----------
const PROTO = {
  RELEASE_VERSION: 1,
  COMMAND_TCP: 1,
  COMMAND_UDP: 2,
  ADDR_IPV4: 1,
  ADDR_DOMAIN: 2,
  ADDR_IPV6: 3,
  RESPONSE_DATA: (v) => new Uint8Array([v, 0]).buffer
};

function uuidFromBytes(bytes) {
  const hex = Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, '0'));
  return `${hex.slice(0,4).join('')}-${hex.slice(4,6).join('')}-${hex.slice(6,8).join('')}-${hex.slice(8,10).join('')}-${hex.slice(10,16).join('')}`;
}

function parseVlessHeader(data, validUuids) {
  if (data.byteLength < 24) throw new Error("Header too short");
  const view = new DataView(data);
  const ver = view.getUint8(0);
  if (ver !== PROTO.RELEASE_VERSION) throw new Error("Unsupported version");
  const uuid = uuidFromBytes(data.slice(1, 17));
  if (!validUuids.includes(uuid)) throw new Error("Invalid UUID");
  const addrLen = view.getUint8(17);
  const cmd = view.getUint8(18 + addrLen);
  if (cmd !== PROTO.COMMAND_TCP && cmd !== PROTO.COMMAND_UDP) throw new Error("Unsupported command");
  let pos = 18 + addrLen + 1;
  const port = view.getUint16(pos);
  const atyp = view.getUint8(pos + 2);
  let addr = "";
  let dataStart;
  if (atyp === PROTO.ADDR_IPV4) {
    dataStart = pos + 3;
    addr = new Uint8Array(data.slice(dataStart, dataStart + 4)).join('.');
    dataStart += 4;
  } else if (atyp === PROTO.ADDR_DOMAIN) {
    const len = view.getUint8(pos + 3);
    dataStart = pos + 4;
    addr = new TextDecoder().decode(data.slice(dataStart, dataStart + len));
    dataStart += len;
  } else if (atyp === PROTO.ADDR_IPV6) {
    dataStart = pos + 3;
    const parts = [];
    for (let i = 0; i < 8; i++) parts.push(view.getUint16(dataStart + i*2).toString(16));
    addr = parts.join(':');
    dataStart += 16;
  } else throw new Error("Unknown address type");
  return { version: ver, isUDP: cmd === PROTO.COMMAND_UDP, address: addr, port, rawData: data.slice(dataStart) };
}

async function handleWebSocket(ws, env, uuid) {
  const validUuids = [uuid, ...(env.UUID ? env.UUID.split(',') : [])];
  try {
    const firstMsg = await new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject("timeout"), 10000);
      ws.addEventListener("message", e => { clearTimeout(timeout); resolve(e.data); }, { once: true });
      ws.addEventListener("error", e => reject(e.error));
    });
    const info = parseVlessHeader(firstMsg, validUuids);
    if (info.isUDP && info.port !== 53) throw new Error("UDP only for DNS");
    let targetHost = info.address;
    if (isNaN(Number(targetHost.split('.')[0]))) {
      try {
        const dnsResp = await fetch(`https://cloudflare-dns.com/dns-query?name=${targetHost}&type=A`, {
          headers: { Accept: "application/dns-json" }
        });
        const dnsJson = await dnsResp.json();
        const aRecord = dnsJson.Answer?.find(a => a.type === 1);
        if (aRecord) targetHost = aRecord.data;
      } catch (e) { console.warn("DNS fallback failed", e); }
    }
    const remote = connect({ hostname: targetHost, port: info.port });
    const writer = remote.writable.getWriter();
    await writer.write(info.rawData);
    ws.addEventListener("message", async e => { await writer.write(e.data); });
    const reader = remote.readable.getReader();
    const { done, value } = await reader.read();
    if (done) throw new Error("Remote closed");
    reader.releaseLock();
    ws.send(await new Blob([PROTO.RESPONSE_DATA(info.version), value]).arrayBuffer());
    await remote.readable.pipeTo(new WritableStream({
      write(chunk) { ws.send(chunk); },
      close() { ws.close(); },
      abort() { ws.close(); }
    }));
  } catch (err) {
    console.error("WebSocket error:", err);
    ws.close();
  }
}

// ---------- HTTP Handlers ----------
async function handleRequest(request, env) {
  const url = new URL(request.url);
  const upgrade = request.headers.get("Upgrade");

  // WebSocket upgrade at /UUID
  if (upgrade === "websocket" && url.pathname === `/${USER_ID}`) {
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();
    handleWebSocket(server, env, USER_ID).catch(console.error);
    return new Response(null, { status: 101, webSocket: client });
  }

  // Base64 subscription endpoint (for v2rayN)
  if (url.pathname === "/sub/v2ray" || url.searchParams.get("type") === "base64") {
    const link = vlessLink(USER_ID, url.hostname);
    const base64 = btoa(link + "\n");
    return new Response(base64, { headers: { "Content-Type": "text/plain" } });
  }

  // JSON config endpoint
  if (url.pathname === "/config") {
    const config = {
      protocol: "vless",
      uuid: USER_ID,
      server: url.hostname,
      port: 443,
      encryption: "none",
      security: "tls",
      sni: url.hostname,
      fingerprint: "chrome",
      transport: "ws",
      host: url.hostname,
      path: "/ws",
      ed: 4096
    };
    return new Response(JSON.stringify(config, null, 2), { headers: { "Content-Type": "application/json" } });
  }

  // Plain VLESS link at /UUID (raw)
  if (url.pathname === `/${USER_ID}`) {
    return new Response(vlessLink(USER_ID, url.hostname), { headers: { "Content-Type": "text/plain" } });
  }

  // HTML Control Panel (landing page)
  if (url.pathname === "/sub" || url.pathname === "/") {
    const html = `<!DOCTYPE html>
<html>
<head>
  <title>FoxCloud Proxy Panel</title>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <style>
    body { font-family: system-ui, monospace; max-width: 800px; margin: 2rem auto; padding: 1rem; background: #f5f7fb; color: #1e293b; }
    .card { background: white; border-radius: 1rem; padding: 1.5rem; margin: 1rem 0; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
    button { background: #2563eb; color: white; border: none; padding: 0.5rem 1rem; border-radius: 0.5rem; cursor: pointer; margin: 0.25rem; font-weight: 500; }
    button:hover { background: #1d4ed8; }
    textarea { width: 100%; font-family: monospace; padding: 0.75rem; border-radius: 0.5rem; border: 1px solid #cbd5e1; background: #f8fafc; margin: 0.5rem 0; }
    pre { background: #f1f5f9; padding: 0.75rem; border-radius: 0.5rem; overflow-x: auto; font-size: 0.9rem; }
    h1, h3 { margin: 0 0 0.5rem 0; }
    .flex { display: flex; gap: 0.5rem; flex-wrap: wrap; align-items: center; }
  </style>
</head>
<body>
  <h1>🦊 FoxCloud Worker</h1>
  <div class="card">
    <h3>⚙️ Generate Configuration</h3>
    <div class="flex">
      <button id="btnVless">📄 VLESS Link</button>
      <button id="btnBase64">🔢 Base64 Subscription</button>
      <button id="btnJson">📦 JSON Config</button>
    </div>
    <textarea id="output" rows="5" readonly placeholder="Click a button..."></textarea>
    <button id="copyBtn">📋 Copy to clipboard</button>
  </div>
  <div class="card">
    <h3>🔗 Subscription URL (for v2rayN / v2rayNG)</h3>
    <pre id="subUrl"></pre>
    <button id="copySubBtn">Copy URL</button>
  </div>
  <div class="card">
    <h3>📖 How to use</h3>
    <p>1. Copy the <strong>Subscription URL</strong> above.<br>
    2. Open v2rayN → <strong>Subscription</strong> → <strong>Subscription Settings</strong> → <strong>Add</strong> → paste URL.<br>
    3. <strong>Update Subscription</strong> (not through proxy).<br>
    4. Select the server and enable system proxy.</p>
    <p>Alternatively, click <strong>Base64 Subscription</strong> and copy the whole string into v2rayN via <strong>Servers → Import Share Links from Clipboard</strong>.</p>
  </div>
  <script>
    const output = document.getElementById('output');
    const subUrlPre = document.getElementById('subUrl');
    const origin = window.location.origin;
    subUrlPre.textContent = origin + '/sub/v2ray';

    async function fetchEndpoint(endpoint) {
      try {
        const res = await fetch(endpoint);
        if (!res.ok) throw new Error(await res.text());
        const text = await res.text();
        output.value = text;
      } catch (err) {
        output.value = 'Error: ' + err.message;
      }
    }

    document.getElementById('btnVless').onclick = () => fetchEndpoint('/${USER_ID}');
    document.getElementById('btnBase64').onclick = () => fetchEndpoint('/sub/v2ray');
    document.getElementById('btnJson').onclick = () => fetchEndpoint('/config');

    document.getElementById('copyBtn').onclick = () => {
      output.select();
      document.execCommand('copy');
      alert('Copied to clipboard!');
    };
    document.getElementById('copySubBtn').onclick = () => {
      navigator.clipboard.writeText(origin + '/sub/v2ray');
      alert('Subscription URL copied!');
    };
  </script>
</body>
</html>`;
    return new Response(html, { headers: { "Content-Type": "text/html" } });
  }

  // Default: 404
  return new Response("Not found", { status: 404 });
}

export default { fetch: handleRequest };