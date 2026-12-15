/*
 * shiwa-edge — Cloudflare Worker
 * VLESS-over-WS  : /ws      (TLS terminates at Cloudflare, client uses port 443)
 * Trojan-over-WS : /trojan
 * Anything else  : a plain page, so the hostname looks like a normal site.
 *
 * Setup: paste this file into a Worker (or `wrangler deploy`), then set
 *   VLESS_UUID       (uuid, e.g. from `crypto.randomUUID()`)
 *   TROJAN_PASSWORD  (any long random string)
 * either as Worker variables (Settings -> Variables) or by editing PL_* below.
 */
import { connect } from 'cloudflare:sockets';

const PL_UUID = 'REPLACE-WITH-A-UUID';
const PL_PASS = 'REPLACE-WITH-A-LONG-RANDOM-PASSWORD';
const VLESS_PATH = '/ws';
const TROJAN_PATH = '/trojan';

const enc = new TextEncoder();
const dec = new TextDecoder();
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/* ---------- SHA-224 (Trojan password hash) ---------- */
const K = new Uint32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
]);

function sha224(bytes) {
  const H = new Uint32Array([
    0xc1059ed8,0x367cd507,0x3070dd17,0xf70e5939,0xffc00b31,0x68581511,0x64f98fa7,0xbefa4fa4,
  ]);
  const ml = bytes.length * 8;
  const withPad = new Uint8Array((((bytes.length + 9 + 63) >> 6) << 6));
  withPad.set(bytes);
  withPad[bytes.length] = 0x80;
  const dv = new DataView(withPad.buffer);
  dv.setUint32(withPad.length - 4, ml >>> 0, false);
  dv.setUint32(withPad.length - 8, Math.floor(ml / 4294967296), false);
  const w = new Uint32Array(64);
  const rr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < withPad.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rr(w[i - 15], 7) ^ rr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rr(w[i - 2], 17) ^ rr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rr(e, 6) ^ rr(e, 11) ^ rr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = rr(a, 2) ^ rr(a, 13) ^ rr(a, 22);
      const mj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + mj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  const out = new Uint8Array(28);
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 7; i++) odv.setUint32(i * 4, H[i], false);
  return hex(out);
}

/* ---------- request head parsers ---------- */
function parseVless(buf, wantUuid) {
  if (buf.length < 18 || buf[0] !== 0) return null;
  const id = hex(buf.slice(1, 17));
  if (wantUuid && id !== wantUuid) return null;
  let i = 17;
  i += buf[i] + 1;                        // optLen + opt
  if (i >= buf.length) return null;
  const cmd = buf[i++];
  if (cmd !== 1) return null;             // only TCP
  const port = (buf[i] << 8) | buf[i + 1]; i += 2;
  const atyp = buf[i++];
  let host = '';
  if (atyp === 1) { host = Array.from(buf.slice(i, i + 4)).join('.'); i += 4; }
  else if (atyp === 2) { const n = buf[i++]; host = dec.decode(buf.slice(i, i + n)); i += n; }
  else if (atyp === 3) {
    const p = [];
    for (let k = 0; k < 8; k++) { p.push(((buf[i] << 8) | buf[i + 1]).toString(16)); i += 2; }
    host = p.join(':');
  } else return null;
  if (!host || !port) return null;
  return { host, port, rest: buf.slice(i) };
}

function parseTrojan(buf, passHash) {
  if (buf.length < 59) return null;
  if (dec.decode(buf.slice(0, 56)).toLowerCase() !== passHash.toLowerCase()) return null;
  if (buf[56] !== 13 || buf[57] !== 10) return null;
  let i = 58;
  const cmd = buf[i++];
  if (cmd !== 1) return null;
  const atyp = buf[i++];
  let host = '';
  if (atyp === 1) { host = Array.from(buf.slice(i, i + 4)).join('.'); i += 4; }
  else if (atyp === 3) { const n = buf[i++]; host = dec.decode(buf.slice(i, i + n)); i += n; }
  else if (atyp === 4) {
    const p = [];
    for (let k = 0; k < 8; k++) { p.push(((buf[i] << 8) | buf[i + 1]).toString(16)); i += 2; }
    host = p.join(':');
  } else return null;
  const port = (buf[i] << 8) | buf[i + 1]; i += 2;
  if (buf[i] === 13 && buf[i + 1] === 10) i += 2;
  if (!host || !port) return null;
  return { host, port, rest: buf.slice(i) };
}

/* ---------- websocket <-> tcp bridge ---------- */
function serveWs(request, mode, secret) {
  const pair = new WebSocketPair();
  const [client, ws] = Object.values(pair);
  ws.accept();
  let push = null;
  let writer = null;

  ws.addEventListener('message', (ev) => {
    if (push) { push(typeof ev.data === 'string' ? enc.encode(ev.data) : new Uint8Array(ev.data)); return; }
    const data = typeof ev.data === 'string' ? enc.encode(ev.data) : new Uint8Array(ev.data);
    const head = mode === 'vless' ? parseVless(data, secret) : parseTrojan(data, secret);
    if (!head) { try { ws.close(1008, 'bad request'); } catch (e) {} return; }
    let socket;
    try { socket = connect({ hostname: head.host, port: head.port }); }
    catch (e) { try { ws.close(1011, 'connect failed'); } catch (_) {} return; }

    if (mode === 'vless') { try { ws.send(new Uint8Array([0, 0])); } catch (e) {} }

    socket.readable.pipeTo(new WritableStream({
      write: (c) => { try { ws.send(c); } catch (e) {} },
      close: () => { try { ws.close(); } catch (e) {} },
    })).catch(() => { try { ws.close(); } catch (e) {} });

    writer = socket.writable.getWriter();
    let chain = Promise.resolve();
    push = (chunk) => {
      if (!chunk || !chunk.byteLength) return;
      chain = chain.then(() => writer.write(chunk)).catch(() => {});
    };
    ws.addEventListener('close', () => { try { writer.close(); } catch (e) {} });
    if (head.rest && head.rest.byteLength) push(head.rest);
  });

  return new Response(null, { status: 101, webSocket: client });
}

/* ---------- entry ---------- */
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const upgrade = (request.headers.get('Upgrade') || '').toLowerCase();
    if (upgrade !== 'websocket') {
      return new Response(site(), { headers: { 'content-type': 'text/html; charset=utf-8' } });
    }
    const uuid = ((env && env.VLESS_UUID) || PL_UUID).replace(/-/g, '').toLowerCase();
    const pass = (env && env.TROJAN_PASSWORD) || PL_PASS;
    if (url.pathname === VLESS_PATH) return serveWs(request, 'vless', uuid);
    if (url.pathname === TROJAN_PATH) return serveWs(request, 'trojan', sha224(enc.encode(pass)));
    return new Response('not found', { status: 404 });
  },
};

function site() {
  return '<!doctype html><meta charset="utf-8"><title>shiwa edge</title>' +
    '<body style="margin:0;min-height:100vh;display:grid;place-items:center;background:#0a0a14;color:#9aa6bd;' +
    'font:600 14px/1.6 ui-monospace,monospace"><div>shiwa-edge &middot; ok</div></body>';
}

export { sha224, parseVless, parseTrojan };
