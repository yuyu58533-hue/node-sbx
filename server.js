// VLESS-WS + VLESS-XHTTP(stream-one/packet-up) + /sub, zero deps
const http = require('http');
const net = require('net');
const crypto = require('crypto');
const UUID = (process.env.UUID || '').trim();
const NAME = process.env.NAME || 'Node';
const PORT = process.env.PORT || 8080;
const uuidBuf = Buffer.from(UUID.replace(/-/g, ''), 'hex');

function vlessSession(send, onClose) {
  let buf = Buffer.alloc(0), tcp = null, closed = false;
  const fail = () => { if (!closed) { closed = true; try { tcp && tcp.destroy(); } catch (e) {} onClose(); } };
  function tryStart() {
    if (tcp) return true;
    if (buf.length < 18) return false;
    if (buf[0] !== 0) { fail(); return true; }
    for (let i = 0; i < 16; i++) if (buf[1 + i] !== uuidBuf[i]) { fail(); return true; }
    let off = 18 + buf[17];
    if (buf.length < off + 4) return false;
    if (buf[off++] !== 1) { fail(); return true; }
    const port = buf.readUInt16BE(off); off += 2;
    const atyp = buf[off++];
    let host;
    if (atyp === 1) { if (buf.length < off + 4) return false; host = [...buf.slice(off, off + 4)].join('.'); off += 4; }
    else if (atyp === 2) { if (buf.length < off + 1) return false; const l = buf[off++]; if (buf.length < off + l) return false; host = buf.slice(off, off + l).toString(); off += l; }
    else if (atyp === 3) { if (buf.length < off + 16) return false; const p = []; for (let i = 0; i < 16; i += 2) p.push(buf.readUInt16BE(off + i).toString(16)); host = p.join(':'); off += 16; }
    else { fail(); return true; }
    const payload = buf.slice(off); buf = Buffer.alloc(0);
    tcp = net.connect({ host, port }, () => { if (payload.length) tcp.write(payload); });
    tcp.on('data', (d) => send(d));
    tcp.on('error', fail); tcp.on('close', fail);
    send(Buffer.from([0, 0]));
    return true;
  }
  return {
    push(d) { if (closed) return; if (tcp) { tcp.write(d); return; } buf = Buffer.concat([buf, d]); tryStart(); },
    destroy: fail,
  };
}

// packet-up sessions
const sessions = new Map();
function getSession(id) {
  let s = sessions.get(id);
  if (!s) {
    s = { nextUp: 0, pending: new Map(), down: [], waiter: null, closed: false, last: Date.now() };
    s.core = vlessSession((d) => { s.down.push(d); if (s.waiter) { const w = s.waiter; s.waiter = null; w(); } },
      () => { s.closed = true; if (s.waiter) { const w = s.waiter; s.waiter = null; w(); } });
    sessions.set(id, s);
  }
  s.last = Date.now();
  return s;
}
setInterval(() => { const now = Date.now(); for (const [k, s] of sessions) if (now - s.last > 120000) { s.core.destroy(); sessions.delete(k); } }, 30000).unref();

function sub(req) {
  const domains = (process.env.DOMAINS || '').split(',').map((s) => s.trim()).filter(Boolean);
  const entries = domains.length
    ? domains.map((d) => { const i = d.indexOf('='); return [d.slice(0, i), d.slice(i + 1)]; })
    : [[NAME, req.headers.host]];
  const nodes = [];
  for (const [tag, host] of entries) {
    nodes.push(`vless://${UUID}@${host}:443?encryption=none&security=tls&sni=${host}&fp=chrome&type=ws&host=${host}&path=%2Fws#${NAME}-${tag}-WS`);
    nodes.push(`vless://${UUID}@${host}:443?encryption=none&security=tls&sni=${host}&fp=chrome&type=xhttp&host=${host}&path=%2Fxh&mode=packet-up&alpn=h2#${NAME}-${tag}-XHTTP`);
  }
  return Buffer.from(nodes.join('\n')).toString('base64');
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/sub') { res.writeHead(200, { 'Content-Type': 'text/plain' }); res.end(sub(req)); return; }
  if (url.pathname.startsWith('/xh/')) {
    const parts = url.pathname.split('/').filter(Boolean);
    const s = getSession(parts[1]);
    if (req.method === 'POST') {
      const seq = parseInt(parts[2] || '0', 10);
      const chunks = [];
      req.on('data', (d) => chunks.push(d));
      req.on('end', () => {
        s.pending.set(seq, Buffer.concat(chunks));
        while (s.pending.has(s.nextUp)) { s.core.push(s.pending.get(s.nextUp)); s.pending.delete(s.nextUp); s.nextUp++; }
        res.writeHead(200); res.end();
      });
      return;
    }
    if (req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store' });
      const pump = async () => {
        while (!res.writableEnded) {
          if (s.down.length) { res.write(Buffer.concat(s.down.splice(0))); continue; }
          if (s.closed) { res.end(); return; }
          await new Promise((r) => { s.waiter = r; setTimeout(r, 25000); });
        }
      };
      pump();
      res.on('close', () => { s.core.destroy(); sessions.delete(parts[1]); });
      return;
    }
  }
  if (url.pathname === '/xh' && req.method === 'POST') { // stream-one
    res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store' });
    const core = vlessSession((d) => { try { res.write(d); } catch (e) {} }, () => { try { res.end(); } catch (e) {} });
    req.on('data', (d) => core.push(d));
    req.on('end', () => {});
    res.on('close', () => core.destroy());
    return;
  }
  res.writeHead(200, { 'Content-Type': 'text/plain' }); res.end('hello');
});

server.on('upgrade', (req, socket) => {
  const key = req.headers['sec-websocket-key'];
  if (!key) { socket.destroy(); return; }
  const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n');
  const core = vlessSession((d) => {
    const len = d.length;
    let head;
    if (len < 126) head = Buffer.from([0x82, len]);
    else if (len < 65536) { head = Buffer.alloc(4); head[0] = 0x82; head[1] = 126; head.writeUInt16BE(len, 2); }
    else { head = Buffer.alloc(10); head[0] = 0x82; head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2); }
    try { socket.write(Buffer.concat([head, d])); } catch (e) {}
  }, () => { try { socket.end(); } catch (e) {} });
  let buf = Buffer.alloc(0);
  socket.on('data', (d) => {
    buf = Buffer.concat([buf, d]);
    while (buf.length >= 2) {
      const op = buf[0] & 0x0f;
      const masked = buf[1] & 0x80;
      let len = buf[1] & 0x7f, off = 2;
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
      let mask = null;
      if (masked) { if (buf.length < off + 4) return; mask = buf.slice(off, off + 4); off += 4; }
      if (buf.length < off + len) return;
      let payload = buf.slice(off, off + len);
      if (mask) { payload = Buffer.from(payload); for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4]; }
      buf = buf.slice(off + len);
      if (op === 8) { core.destroy(); socket.end(); return; }
      if (op === 9) { try { socket.write(Buffer.from([0x8a, 0])); } catch (e) {} continue; }
      if (op === 2 || op === 1 || op === 0) core.push(payload);
    }
  });
  socket.on('error', () => core.destroy());
  socket.on('close', () => core.destroy());
});

if (require.main === module) server.listen(PORT, () => console.log('listening', PORT));
module.exports = server;
