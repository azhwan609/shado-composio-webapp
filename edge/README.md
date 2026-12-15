# shiwa-edge

One Cloudflare Worker that speaks **VLESS-over-WS** (`/ws`) and **Trojan-over-WS** (`/trojan`),
plus a plain page on every other path so the hostname looks ordinary.

## Deploy
1. Cloudflare → Workers & Pages → Create → Worker (name it e.g. `shiwa-edge`).
2. Paste `shiwa-edge.worker.js`, then Settings → Variables:
   - `VLESS_UUID` — a UUID (the panel's MAKE A CONFIG card can generate it)
   - `TROJAN_PASSWORD` — a long random password (same card generates it)
3. Workers → your worker → Settings → Domains & Routes → **Add custom domain**
   (e.g. `edge.yourdomain.com`; the DNS record is created for you).
4. Open the panel → MAKE A CONFIG → type that hostname → VLESS or TROJAN → COPY CONFIG.

## Client settings produced by the panel
- port 443, TLS on, SNI = host, WS path `/ws` (VLESS) or `/trojan` (Trojan), `fp=chrome`
- the same host is sent as the WS `Host` header, so the request looks like a normal site visit

## Notes
- Workers must run on a **custom domain or workers.dev route** (WS upgrade needs the Worker route).
- Outbound TCP uses the Workers `cloudflare:sockets` API; the free plan allows it.
- Change the UUID/password if you ever paste the config somewhere public.
