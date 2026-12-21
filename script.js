/* 000rWeb — FingerprintCheckup 2
 * Copyright (C) 2026 000rosiu / VIMLworks Research (000r.ovh / vimlw.eu)
 */
(() => {
'use strict';

/* ====================== Config & helpers ====================== */

const CFG = {
  external: (() => { try { return localStorage.getItem('000r_ext') !== '0'; } catch { return true; } })(),
  fetchTimeout: 7000,
  rtcTimeout: 4500,
  dnsProbes: 8,
  moduleTimeout: 25000,
};

const $  = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const sleep = ms => new Promise(r => setTimeout(r, ms));
const safe = async (fn, fallback = null) => { try { return await fn(); } catch { return fallback; } };
const yesno = b => (b ? 'Yes' : 'No');
const withTimeout = (p, ms, label = 'timed out') => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(label)), ms))]);
const mq = q => { try { return matchMedia(q).matches; } catch { return false; } };

async function xfetch(url, opts = {}, ms = CFG.fetchTimeout) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), ms);
  try {
    return await fetch(url, { cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', ...opts, signal: ctl.signal });
  } finally { clearTimeout(t); }
}
async function getJSON(url, ms) { const r = await xfetch(url, {}, ms); if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); }
async function getText(url, ms) { const r = await xfetch(url, {}, ms); if (!r.ok) throw new Error('HTTP ' + r.status); return r.text(); }

function cyrb53(str, seed = 0) {
  let h1 = 0xdeadbeef ^ seed, h2 = 0x41c6ce57 ^ seed;
  for (let i = 0, ch; i < str.length; i++) {
    ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761); h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16).padStart(14, '0');
}
async function sha256(str) {
  try {
    if (window.crypto?.subtle) {
      const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
      return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
    }
  } catch { /* fall through */ }
  return [0, 1, 2, 3].map(s => cyrb53(str, s)).join('').slice(0, 64);
}
const short = h => (h ? h.slice(0, 16) : '—');

/* ====================== Shared run context ====================== */

let ctx;
function resetCtx() {
  ctx = { findings: [], entropy: {}, randomized: {}, parts: {}, modules: {}, once: {}, fpHash: null, score: null };
}
resetCtx();
const once = (k, fn) => (ctx.once[k] ??= fn());

/* ====================== Module builder ====================== */

function makeBuilder(id) {
  const o = { id, rows: [], html: [], nodes: [], notes: [] };
  return {
    o,
    row(k, v, s = '', raw = false) { o.rows.push({ k, v: Array.isArray(v) ? v.join(', ') : v, s, raw }); },
    note(t) { o.notes.push(t); },
    html(h) { o.html.push(h); },
    node(n) { o.nodes.push(n); },
    list(title, items, offIdx) {
      const tags = items.map((x, i) => `<span${offIdx && offIdx.has(i) ? ' class="off"' : ''}>${esc(x)}</span>`).join('');
      o.html.push(`<details class="more"><summary>${esc(title)} (${items.length})</summary><div class="tags">${tags}</div></details>`);
    },
    find(sev, title, detail = '', tip = '') { ctx.findings.push({ mod: id, sev, title, detail, tip }); },
    bits(name, n, randomized = false) { ctx.entropy[name] = n; if (randomized) ctx.randomized[name] = true; },
    part(k, v) { ctx.parts[k] = v; },
    progress(txt) { const el = $(`#m-${id} .loading span`); if (el) el.textContent = txt; },
  };
}

/* ====================== Network helpers ====================== */

const HOSTING_RE = /hosting|vps|cloud ?(host|serv|comput|flare)|data ?cent|server|colo(cation)?\b|amazon|aws\b|google|microsoft|azure|digitalocean|linode|akamai|vultr|ovh|hetzner|oracle|alibaba|choopa|leaseweb|m247|contabo|scaleway|cdn77|datacamp|quadranet|nordvpn|mullvad|proton|expressvpn|surfshark|private internet|cyberghost|windscribe|ipvanish|tefincom|packethub|zenlayer|fastly|psychz|frantech|ionos|upcloud|rackspace|hostinger|hostwinds|interserver|sharktech|g-core|worldstream|serverius|clouvider|zscaler|vpn|proxy/i;

function classifyIP(ip) {
  if (/\.local$/i.test(ip)) return 'mdns';
  if (ip.includes(':')) {
    const l = ip.toLowerCase();
    if (l === '::1') return 'loopback';
    if (l.startsWith('fe80')) return 'linklocal';
    if (/^f[cd]/.test(l)) return 'private';
    return 'public';
  }
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some(n => !(n >= 0 && n <= 255))) return 'unknown';
  if (p[0] === 10 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168)) return 'private';
  if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return 'cgnat';
  if (p[0] === 169 && p[1] === 254) return 'linklocal';
  if (p[0] === 127) return 'loopback';
  return 'public';
}
const normIP = ip => String(ip || '').toLowerCase().replace(/^\[|\]$/g, '');

async function fetchTrace() {
  // Few Cloudflare hosts in parallel; First answer wins.
  // Same-origin /cdn-cgi/trace
  // needs no CORS and works whenever the page itself is served through Cloudflare.
  const urls = [];
  if (/^https?:$/.test(location.protocol)) urls.push(['same-origin', '/cdn-cgi/trace']);
  urls.push(
    ['www.cloudflare.com', 'https://www.cloudflare.com/cdn-cgi/trace'],
    ['1.1.1.1', 'https://1.1.1.1/cdn-cgi/trace'],
    ['one.one.one.one', 'https://one.one.one.one/cdn-cgi/trace'],
    ['cloudflare-dns.com', 'https://cloudflare-dns.com/cdn-cgi/trace'],
    ['speed.cloudflare.com', 'https://speed.cloudflare.com/cdn-cgi/trace'],
    ['cloudflare.com', 'https://cloudflare.com/cdn-cgi/trace'],
  );
  const errs = [];
  const attempt = ([name, u]) => getText(u, 6000).then(txt => {
    const o = {};
    txt.split('\n').forEach(l => { const i = l.indexOf('='); if (i > 0) o[l.slice(0, i)] = l.slice(i + 1).trim(); });
    if (!o.ip) throw new Error('not a trace response');
    o._src = name;
    return o;
  }).catch(e => { errs.push(`${name}: ${e.name === 'AbortError' ? 'timeout' : e.message}`); throw e; });
  try { return await Promise.any(urls.map(attempt)); } catch { ctx.traceErrs = errs; return null; }
}

async function fetchIPData() {
  if (!CFG.external) return null;
  const d = { v4: null, v6: null, primary: null, geo: null, tor: null };
  const [a, b, c] = await Promise.allSettled([
    getJSON('https://api.ipify.org?format=json'),
    getJSON('https://api6.ipify.org?format=json'),
    getJSON('https://api64.ipify.org?format=json'),
  ]);
  const assign = ip => { if (!ip) return; if (ip.includes(':')) d.v6 ||= ip; else d.v4 ||= ip; };
  assign(a.value?.ip); assign(b.value?.ip); assign(c.value?.ip);
  d.primary = c.value?.ip || d.v4 || d.v6;
  if (!d.primary) {
    const t = await safe(() => once('trace', fetchTrace));
    if (t?.ip) { d.primary = t.ip; assign(t.ip); }
  }
  if (!d.primary) return d;

  const ip = encodeURIComponent(d.primary);
  const g1 = await safe(() => getJSON(`https://ipwho.is/${ip}`));
  if (g1?.success) {
    d.geo = {
      src: 'ipwho.is', country: g1.country, cc: g1.country_code, region: g1.region, city: g1.city,
      lat: g1.latitude, lon: g1.longitude, postal: g1.postal, tz: g1.timezone?.id,
      offsetMin: typeof g1.timezone?.offset === 'number' ? g1.timezone.offset / 60 : null,
      asn: g1.connection?.asn ? 'AS' + g1.connection.asn : null, org: g1.connection?.org, isp: g1.connection?.isp,
      domain: g1.connection?.domain, currency: g1.currency?.code, calling: g1.calling_code, eu: g1.is_eu,
    };
  } else {
    const g2 = await safe(() => getJSON(`https://ipapi.co/${ip}/json/`));
    if (g2 && !g2.error) {
      const m = /^([+-])(\d{2})(\d{2})$/.exec(g2.utc_offset || '');
      d.geo = {
        src: 'ipapi.co', country: g2.country_name, cc: g2.country_code, region: g2.region, city: g2.city,
        lat: g2.latitude, lon: g2.longitude, postal: g2.postal, tz: g2.timezone,
        offsetMin: m ? (m[1] === '-' ? -1 : 1) * (+m[2] * 60 + +m[3]) : null,
        asn: g2.asn, org: g2.org, isp: g2.org, currency: g2.currency, calling: g2.country_calling_code, eu: g2.in_eu,
      };
    } else {
      const g3 = await safe(() => getJSON(`https://ipinfo.io/${ip}/json`));
      if (g3 && !g3.error && g3.ip) {
        const [lat, lon] = (g3.loc || ',').split(',');
        const am = /^(AS\d+)\s+(.*)$/.exec(g3.org || '');
        d.geo = {
          src: 'ipinfo.io', country: g3.country, cc: g3.country, region: g3.region, city: g3.city,
          lat, lon, postal: g3.postal, tz: g3.timezone, offsetMin: null,
          asn: am?.[1], org: am?.[2] || g3.org, isp: am?.[2] || g3.org,
        };
      }
    }
  }
  const tor = await safe(() => getJSON('https://check.torproject.org/api/ip', 5000));
  d.tor = typeof tor?.IsTor === 'boolean' ? tor.IsTor : null;
  d.hosting = d.geo ? HOSTING_RE.test([d.geo.org, d.geo.isp, d.geo.domain].filter(Boolean).join(' ')) : null;
  return d;
}
const getIP = () => once('ipdata', fetchIPData);

/* ====================== UA parsing ====================== */

function parseUA(ua = navigator.userAgent) {
  const m = re => ua.match(re)?.[1] || '';
  let name = 'Unknown', ver = '', engine = 'Unknown', os = 'Unknown', osVer = '';
  if (/Edg(e|A|iOS)?\//.test(ua)) { name = 'Edge'; ver = m(/Edg(?:e|A|iOS)?\/([\d.]+)/); }
  else if (/OPR\/|Opera/.test(ua)) { name = 'Opera'; ver = m(/(?:OPR|Opera)\/([\d.]+)/); }
  else if (/SamsungBrowser/.test(ua)) { name = 'Samsung Internet'; ver = m(/SamsungBrowser\/([\d.]+)/); }
  else if (/Firefox|FxiOS/.test(ua)) { name = 'Firefox'; ver = m(/(?:Firefox|FxiOS)\/([\d.]+)/); }
  else if (/CriOS|Chrome|Chromium/.test(ua)) { name = /Chromium/.test(ua) ? 'Chromium' : 'Chrome'; ver = m(/(?:Chrome|CriOS|Chromium)\/([\d.]+)/); }
  else if (/Safari/.test(ua)) { name = 'Safari'; ver = m(/Version\/([\d.]+)/); }
  if (/Firefox\/|FxiOS/.test(ua) && !/like Gecko\)? ?Chrome/.test(ua)) engine = 'Gecko';
  else if (/CriOS|FxiOS|iPhone|iPad/.test(ua)) engine = 'WebKit';
  else if (/Chrome|Chromium|Edg|OPR/.test(ua)) engine = 'Blink';
  else if (/AppleWebKit/.test(ua)) engine = 'WebKit';
  if (/Windows/.test(ua)) { os = 'Windows'; osVer = m(/Windows NT ([\d.]+)/); }
  else if (/Android/.test(ua)) { os = 'Android'; osVer = m(/Android ([\d.]+)/); }
  else if (/iPhone|iPad|iPod/.test(ua)) { os = 'iOS'; osVer = m(/OS ([\d_]+)/).replace(/_/g, '.'); }
  else if (/CrOS/.test(ua)) { os = 'ChromeOS'; }
  else if (/Mac OS X|Macintosh/.test(ua)) { os = 'macOS'; osVer = m(/Mac OS X ([\d_.]+)/).replace(/_/g, '.'); }
  else if (/Linux|X11/.test(ua)) { os = 'Linux'; }
  return { name, ver, engine, os, osVer, mobile: /Mobi|Android|iPhone|iPad/.test(ua) };
}

/* ====================== Modules: Network ====================== */

async function modIP(r) {
  const d = await getIP();
  if (!d?.primary) {
    r.row('Public IP', 'Could not be determined', 'warn');
    r.note('The lookup was blocked (extension, firewall or offline).');
    return;
  }
  r.row('IPv4', d.v4 || 'not detected', d.v4 ? 'warn' : 'good');
  r.row('IPv6', d.v6 || 'not detected', d.v6 ? 'warn' : 'good');
  const g = d.geo;
  if (g) {
    r.row('Location', [g.city, g.region, g.country].filter(Boolean).join(', ') || '—', 'warn');
    r.row('Coordinates', g.lat != null ? `${g.lat}, ${g.lon}` : '—');
    r.row('Postal code', g.postal || '—');
    r.row('IP timezone', g.tz || '—');
    r.row('ISP / org', g.org || g.isp || '—');
    r.row('ASN', g.asn || '—');
    if (g.domain) r.row('Domain', g.domain);
    if (g.currency) r.row('Currency / dial', `${g.currency}${g.calling ? ' · +' + g.calling : ''}`);
    r.row('Hosting / VPN signs', d.hosting ? 'Yes — datacenter or VPN-like network' : 'No — residential/mobile-like', d.hosting ? 'info' : 'warn');
  }
  r.row('Tor exit node', d.tor == null ? 'unknown' : yesno(d.tor), d.tor ? 'good' : '');
  r.note(g ? `Geolocation by ${g.src}. City-level accuracy is typical for residential IPs.` : 'Geolocation providers did not respond.');

  if (d.tor) r.find('good', 'Traffic exits through Tor', 'Websites see a shared Tor exit address instead of yours.');
  else if (d.hosting) r.find('good', 'IP belongs to a hosting / VPN-like network', `${g.org || g.isp}: sites cannot directly map this address to your home connection.`);
  else if (g) r.find('warn', 'Your ISP address and approximate location are visible', `${[g.city, g.country].filter(Boolean).join(', ')} · ${g.org || g.isp || 'unknown ISP'}. Every site you visit sees this.`, 'Use a trustworthy VPN or Tor if you want to hide it.');
  if (d.v4 && d.v6) r.find('info', 'Dual-stack connection (IPv4 + IPv6)', 'An IPv4-only VPN can leave your IPv6 address exposed.', 'Make sure your VPN tunnels or blocks IPv6.');
}

async function modHeaders(r) {
  const j = await getJSON('https://httpbin.org/headers');
  const h = j.headers || {};
  const skip = new Set(['X-Amzn-Trace-Id', 'Host']);
  const keys = Object.keys(h).filter(k => !skip.has(k)).sort();
  keys.forEach(k => r.row(k, h[k]));
  r.note('These are the request headers a server receives from this page. Servers additionally see your TLS (JA3/JA4) and HTTP/2 fingerprints, which JavaScript cannot display.');
  const ch = keys.filter(k => /^Sec-Ch-/i.test(k)).length;
  if (ch) r.find('info', `${ch} Client-Hint headers sent automatically`, 'Chromium attaches browser/platform hints to every request.');
  if (h['Sec-Gpc'] === '1') r.find('good', 'Global Privacy Control header is sent', 'Servers receive your do-not-sell/share signal.');
}

async function modWebRTC(r) {
  const res = await new Promise(resolve => {
    if (!window.RTCPeerConnection) return resolve({ supported: false });
    let pc; const cands = []; let finished = false;
    try {
      pc = new RTCPeerConnection({ iceServers: [{ urls: ['stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302', 'stun:stun.cloudflare.com:3478'] }] });
    } catch (e) { return resolve({ supported: true, error: e.message, cands }); }
    const done = () => { if (finished) return; finished = true; clearTimeout(t); try { pc.close(); } catch { /* */ } resolve({ supported: true, cands }); };
    const t = setTimeout(done, CFG.rtcTimeout);
    pc.onicecandidate = e => {
      if (!e.candidate) return done();
      const raw = e.candidate.candidate || '';
      const p = raw.split(' ');
      const address = e.candidate.address || p[4];
      const type = e.candidate.type || p[7];
      const proto = e.candidate.protocol || p[2];
      if (address) cands.push({ address, type, proto });
    };
    pc.createDataChannel('x');
    pc.createOffer().then(o => pc.setLocalDescription(o)).catch(done);
  });

  if (!res.supported) {
    r.row('WebRTC', 'Not available', 'good');
    r.find('good', 'WebRTC is disabled', 'No address can leak through WebRTC.');
    return;
  }
  const seen = new Set(); const list = [];
  res.cands.forEach(c => { const k = c.type + c.address; if (!seen.has(k)) { seen.add(k); list.push({ ...c, cls: classifyIP(c.address) }); } });
  if (!list.length) {
    r.row('ICE candidates', res.error ? 'Error: ' + res.error : 'None gathered', 'good');
    r.find('good', 'WebRTC gathered no candidates', 'Blocked or restricted — nothing leaks.');
    return;
  }
  const ipd = await getIP();
  const known = new Set([ipd?.v4, ipd?.v6, ipd?.primary].filter(Boolean).map(normIP));
  const publics = list.filter(c => c.cls === 'public');
  const lan = list.filter(c => c.cls === 'private' || c.cls === 'cgnat');
  const mdns = list.filter(c => c.cls === 'mdns');
  const leaked = ipd ? publics.filter(c => !known.has(normIP(c.address))) : [];

  list.forEach(c => {
    let s = '';
    if (c.cls === 'public') s = ipd ? (known.has(normIP(c.address)) ? 'warn' : 'bad') : 'warn';
    else if (c.cls === 'private' || c.cls === 'cgnat') s = 'warn';
    else if (c.cls === 'mdns') s = 'good';
    r.row(`${c.type || 'cand'} / ${c.proto || '?'}`, `${c.address}${c.cls === 'mdns' ? ' (mDNS-obfuscated)' : c.cls !== 'public' ? ' (' + c.cls + ')' : ''}`, s);
  });
  r.note('STUN servers: stun.l.google.com, stun1.l.google.com, stun.cloudflare.com.');

  if (leaked.length) r.find('bad', 'WebRTC leaks a public IP different from your HTTP IP', `${leaked.map(c => c.address).join(', ')} — this is probably your real address bypassing the VPN/proxy.`, 'Disable WebRTC IP handling (Firefox: media.peerconnection.enabled, Chrome: WebRTC Network Limiter extension) or use a VPN with leak protection.');
  else if (publics.length) r.find('warn', 'WebRTC exposes your public IP to scripts', ipd ? 'It matches the address websites already see, so no extra leak — but a VPN with WebRTC leaks would show up here.' : 'Could not compare with your HTTP address (external lookups off).');
  if (lan.length) r.find('warn', 'Local network address exposed', `${lan.map(c => c.address).join(', ')} reveals your LAN addressing scheme.`);
  if (mdns.length && !lan.length) r.find('good', 'Local IPs are hidden behind mDNS names', 'The browser obfuscates LAN addresses.');
  r.part('rtc', `${list.length}:${mdns.length}`);
}

const LOCAL_PORTS = [
  [22, 'SSH'], [80, 'HTTP'], [443, 'HTTPS'], [3000, 'Node / React dev'], [3001, 'Dev server alt'],
  [5000, 'Flask / UPnP'], [5173, 'Vite'], [6463, 'Discord RPC'], [8000, 'HTTP alt'],
  [8080, 'HTTP proxy'], [8081, 'HTTP alt'], [8443, 'HTTPS alt'], [8888, 'Jupyter'],
  [9000, 'Portainer / PHP-FPM'], [9090, 'Prometheus'], [11434, 'Ollama'],
  [3306, 'MySQL'], [5432, 'PostgreSQL'], [6379, 'Redis'], [27017, 'MongoDB'],
];

function probeFetch(port, ms) {
  return new Promise(resolve => {
    const t0 = performance.now(); const ctl = new AbortController(); let done = false;
    const finish = (status, detail = '') => {
      if (done) return; done = true; clearTimeout(t);
      try { ctl.abort(); } catch { /* */ }
      resolve({ status, ms: Math.round(performance.now() - t0), detail });
    };
    const t = setTimeout(() => finish('timeout'), ms);
    try {
      fetch(`http://127.0.0.1:${port}/`, { mode: 'no-cors', cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', signal: ctl.signal })
        .then(() => finish('http'))
        .catch(e => finish(e?.name === 'AbortError' ? 'timeout' : 'error', e?.message || e?.name || 'error'));
    } catch (e) { finish('error', e?.message || String(e)); }
  });
}

function probeWS(port, ms) {
  return new Promise(resolve => {
    const t0 = performance.now(); let done = false; let ws;
    const finish = status => {
      if (done) return; done = true; clearTimeout(t);
      try { ws?.close(); } catch { /* */ }
      resolve({ status, ms: Math.round(performance.now() - t0) });
    };
    const t = setTimeout(() => finish('timeout'), ms);
    try { ws = new WebSocket(`ws://127.0.0.1:${port}/`); }
    catch (e) { return finish(/security|insecure|mixed/i.test(e?.message || '') || e?.name === 'SecurityError' ? 'policy' : 'error'); }
    ws.onopen = () => finish('open');
    ws.onerror = () => finish('error');
    ws.onclose = () => finish('error');
  });
}

async function probeLocalPort(port, ms = 800) {
  const [f, w] = await Promise.all([probeFetch(port, ms), probeWS(port, ms)]);
  if (f.status === 'http') return { reachable: true, via: 'HTTP', ms: f.ms, code: 'http' };
  if (w.status === 'open') return { reachable: true, via: 'WebSocket', ms: w.ms, code: 'ws' };
  if (w.status === 'policy' && f.status !== 'http') {
    return { reachable: false, via: '', ms: Math.min(f.ms, w.ms), code: 'policy', detail: 'blocked by browser mixed-content policy' };
  }
  if (f.status === 'timeout' || w.status === 'timeout') return { reachable: false, via: '', ms: Math.max(f.ms, w.ms), code: 'timeout', detail: 'no answer (timeout / filtered)' };
  return { reachable: false, via: '', ms: Math.max(f.ms, w.ms), code: 'closed', detail: 'refused or blocked' };
}

async function modPortScan(r) {
  r.row('Scope', '127.0.0.1 only — fixed list of 20 common local ports');
  r.row('Methods', 'HTTP fetch (no-cors) + WebSocket handshake, error and timing');
  r.row('Status', 'Idle — nothing is probed until you click', 'info');
  r.html('<div class="actions-row"><button class="btn secondary" id="portscan-btn" data-act="portscan" type="button">Run local port probe</button></div><div id="portscan-out"></div>');
  r.note('Active test, run only on demand. A malicious page can use the same fetch/WebSocket probes to detect services on your machine unless the browser or an extension like Port Authority blocks local requests. Results are heuristic: closed ports and policy blocks can look identical, and only HTTP/WebSocket services are detected. Nothing on the LAN or internet is scanned.');
}

let portScanToken = 0;
async function runPortProbe() {
  const out = $('#portscan-out'); if (!out) return;
  const btn = $('#portscan-btn'); if (btn) btn.disabled = true;
  const token = ++portScanToken;
  const results = []; let idx = 0;
  out.innerHTML = `<div class="loading"><i class="spin"></i><span>Probing 127.0.0.1… 0/${LOCAL_PORTS.length}</span></div>`;

  const worker = async () => {
    while (token === portScanToken) {
      const i = idx++; if (i >= LOCAL_PORTS.length) return;
      const [port, name] = LOCAL_PORTS[i];
      const res = await probeLocalPort(port);
      if (token !== portScanToken) return;
      results.push({ port, name, ...res });
      const lbl = $('#portscan-out .loading span');
      if (lbl) lbl.textContent = `Probing 127.0.0.1… ${results.length}/${LOCAL_PORTS.length}`;
    }
  };
  await Promise.all(Array.from({ length: 6 }, worker));
  if (token !== portScanToken || !$('#portscan-out')) return;

  results.sort((a, b) => a.port - b.port);
  const reach = results.filter(x => x.reachable);
  const timeouts = results.filter(x => x.code === 'timeout');
  const policy = results.filter(x => x.code === 'policy');
  const closed = results.filter(x => x.code === 'closed');
  const reachText = reach.length ? reach.map(x => `${x.port} (${x.name}, ${x.via})`).join(', ') : 'none detected';

  const rows = [
    { k: 'Reachable services', v: reachText, s: reach.length ? 'warn' : 'good' },
    { k: 'Summary', v: `${reach.length} reachable · ${closed.length} refused/blocked · ${timeouts.length} timed out · ${policy.length} policy-blocked` },
  ];
  const detailRows = results.map(x => ({
    k: `127.0.0.1:${x.port} · ${x.name}`,
    v: x.reachable ? `${x.via} response (${x.ms} ms)` : `${x.detail} (${x.ms} ms)`,
    s: x.reachable ? 'warn' : x.code === 'policy' ? 'info' : '',
  }));
  if (policy.length) rows.push({ k: 'Browser policy', v: `Mixed-content or local-network policy blocked ${policy.length} probe(s)`, s: 'info' });

  out.innerHTML = rows.map(rowHTML).join('') +
    `<details class="more"><summary>All probed ports (${results.length})</summary>${detailRows.map(rowHTML).join('')}</details>` +
    (reach.length
      ? '<p class="note">Any website you visit can make these same probes without asking — unless local network requests are blocked in the browser or by an extension.</p>'
      : '<p class="note">No local HTTP or WebSocket service answered. Closed ports, firewalls and browser policy blocks all look the same from JavaScript.</p>');

  const mod = ctx.modules.portscan;
  if (mod) {
    mod.rows = mod.rows.filter(x => !x._ps);
    mod.rows.push({ k: 'Reachable services', v: reachText, s: reach.length ? 'warn' : 'good', _ps: true });
    mod.rows.push({ k: 'Probe summary', v: `${results.length} ports checked · ${reach.length} reachable · ${closed.length} refused/blocked · ${timeouts.length} timed out · ${policy.length} policy-blocked`, _ps: true });
    const st = mod.rows.find(x => x.k === 'Status');
    if (st) { st.v = reach.length ? `${reach.length} local service(s) detected` : 'No local HTTP/WebSocket service detected'; st.s = reach.length ? 'warn' : 'good'; }
  }

  ctx.findings = ctx.findings.filter(f => f.mod !== 'portscan');
  if (reach.length) {
    ctx.findings.push({
      mod: 'portscan', sev: 'warn',
      title: 'Local services are reachable by website scripts',
      detail: `Responded on 127.0.0.1: ${reach.map(x => x.port + ' (' + x.name + ')').join(', ')}. Any page you visit can probe these silently — the same technique used by port-scanning fingerprint scripts.`,
      tip: 'Install a blocker such as Port Authority, keep local services authenticated/updated, and prefer browsers with local-network request protection.',
    });
  } else {
    ctx.findings.push({
      mod: 'portscan', sev: 'good',
      title: 'No local HTTP/WebSocket service detected',
      detail: 'Common localhost ports did not answer the probe (closed, filtered, or blocked by browser/extension policy).',
      tip: '',
    });
  }
  if (ctx.score != null) renderFindings();
  const card = $('#m-portscan');
  if (card) {
    const b = $('.badge', card);
    const worst = ctx.findings.filter(f => f.mod === 'portscan').sort((a, b2) => SEV_ORDER[a.sev] - SEV_ORDER[b2.sev])[0]?.sev;
    b.className = 'badge ' + (worst || 'info'); b.textContent = worst ? BADGE[worst] : 'Info';
  }
  const btn2 = $('#portscan-btn'); if (btn2) btn2.disabled = false;
}

async function modDNS(r) {
  const id = (await safe(() => getText('https://bash.ws/id', 5000)))?.trim();
  if (!id || !/^[\w-]{3,64}$/.test(id)) {
    r.row('Result', 'Inconclusive — test service unreachable', 'info');
    r.note('A real DNS leak test needs a server that sees which resolver asks for a random hostname. The helper service did not respond.');
    return;
  }
  await Promise.allSettled(Array.from({ length: CFG.dnsProbes }, (_, i) => xfetch(`https://${i + 1}.${id}.bash.ws`, { mode: 'no-cors' }, 3500)));
  await sleep(700);
  const data = await safe(() => getJSON(`https://bash.ws/dnsleak/test/${id}?json`, 6000));
  const resolvers = (Array.isArray(data) ? data : []).filter(x => x.type === 'dns');
  if (!resolvers.length) {
    r.row('Result', 'Inconclusive — no resolver seen', 'info');
    r.note('The probe hostnames were not resolved (DNS-over-HTTPS with filtering, or blocked requests).');
    return;
  }
  const ipd = await getIP();
  const ipCC = (ipd?.geo?.cc || '').toUpperCase(); const ipCountry = (ipd?.geo?.country || '').toLowerCase();
  let foreign = 0;
  resolvers.forEach((x, i) => {
    const cc = String(x.country || '').toUpperCase(); const cn = String(x.country_name || '').toLowerCase();
    const sameCountry = (ipCC && cc === ipCC) || (ipCountry && cn === ipCountry);
    const known = /google|cloudflare|quad9|opendns|cisco/i.test(x.asn || '');
    if (ipd?.geo && !sameCountry && !known) foreign++;
    r.row(`Resolver ${i + 1}`, `${x.ip} — ${x.country_name || x.country || '?'}${x.asn ? ' · ' + x.asn : ''}`, ipd?.geo ? (sameCountry || known ? 'info' : 'warn') : 'info');
  });
  const pub = resolvers.filter(x => /google|cloudflare|quad9|opendns/i.test(x.asn || ''));
  if (foreign) r.find('warn', 'DNS resolvers are in a different country than your IP', 'If you use a VPN, these queries may bypass its tunnel and reveal every domain you visit to your ISP.', 'Enable DNS leak protection in your VPN or use DNS-over-HTTPS inside the tunnel.');
  else r.find('good', 'No sign of a DNS leak', `${resolvers.length} resolver(s) seen${pub.length ? ' (public DNS provider)' : ''}, consistent with your IP location.`);
}

async function modTLS(r) {
  r.row('Page protocol', location.protocol, location.protocol === 'https:' ? 'good' : location.protocol === 'file:' ? 'info' : 'bad');
  r.row('Secure context', yesno(window.isSecureContext), window.isSecureContext ? 'good' : 'warn');
  const nav = performance.getEntriesByType?.('navigation')?.[0];
  const hop = nav?.nextHopProtocol;
  if (hop) r.row('Page HTTP version', { h3: 'HTTP/3 (QUIC)', h2: 'HTTP/2', 'http/1.1': 'HTTP/1.1' }[hop] || hop, hop === 'http/1.1' ? 'warn' : 'good');
  if (location.protocol === 'file:') r.find('info', 'Page opened from a local file', 'Deploy it over HTTPS for realistic results (secure-context APIs, TLS and HTTP version checks).');
  else if (location.protocol !== 'https:') r.find('bad', 'This page is not served over HTTPS', 'Anything sent can be read or altered on the network. Some fingerprint tests also need a secure context.');

  const t = CFG.external ? await safe(() => once('trace', fetchTrace)) : null;
  if (t) {
    const tlsOK = t.tls === 'TLSv1.3';
    r.row('TLS version', t.tls || '?', tlsOK ? 'good' : /1\.2/.test(t.tls) ? 'warn' : 'bad');
    if (t.kex) r.row('Key exchange', t.kex, /MLKEM|Kyber/i.test(t.kex) ? 'good' : 'info');
    r.row('HTTP (to Cloudflare)', t.http || '?');
    r.row('SNI', t.sni === 'encrypted' ? 'Encrypted (ECH)' : 'Plaintext', t.sni === 'encrypted' ? 'good' : 'info');
    r.row('Cloudflare WARP', t.warp || 'off', t.warp && t.warp !== 'off' ? 'info' : '');
    r.row('Cloudflare Gateway DNS', t.gateway || 'off', t.gateway === 'on' ? 'info' : '');
    r.row('Edge location', [t.colo, t.loc].filter(Boolean).join(' · '));
    if (!tlsOK) r.find('warn', `Your browser negotiated ${t.tls || 'an older TLS'} with Cloudflare`, 'TLS 1.3 is the current baseline.');
    if (/MLKEM|Kyber/i.test(t.kex || '')) r.find('good', 'Post-quantum key exchange in use', `Negotiated ${t.kex}.`);
    if (t.sni !== 'encrypted') r.find('info', 'Server name (SNI) travels in plaintext', 'Anyone on the path can see which sites you connect to, even over HTTPS (Encrypted Client Hello is not in use).');
    if (t.warp && t.warp !== 'off') r.find('info', 'Cloudflare WARP is active', 'Your traffic leaves via Cloudflare\'s network.');
  } else if (CFG.external) {
    r.note('Cloudflare trace endpoint did not respond.');
  }
  const conn = navigator.connection;
  if (conn?.type) r.row('Connection type', conn.type);
}

async function modTrace(r) {
  const t = await once('trace', fetchTrace);
  if (!t) {
    r.row('Result', 'No Cloudflare trace endpoint reachable', 'warn');
    (ctx.traceErrs || []).forEach(e => { const i = e.indexOf(': '); r.row(e.slice(0, i), e.slice(i + 2), 'info'); });
    r.note('If this site is served through Cloudflare, same-origin /cdn-cgi/trace works without CORS. Otherwise an extension, firewall or DNS filter is blocking the Cloudflare hosts above.');
    return;
  }
  const L = { ip: 'IP', ts: 'Timestamp', visit_scheme: 'Scheme', uag: 'User-Agent (as seen)', colo: 'Data center', sliver: 'Sliver', http: 'HTTP version', loc: 'Country', tls: 'TLS version', sni: 'SNI', warp: 'WARP', gateway: 'Gateway', rbi: 'Browser isolation', kex: 'Key exchange', h: 'Host', fl: 'FL' };
  r.row('Source', t._src, 'good');
  Object.keys(t).filter(k => !k.startsWith('_')).forEach(k => r.row(L[k] || k, t[k]));
  const ts = parseFloat(t.ts);
  if (ts) {
    const off = Math.round(Date.now() - ts * 1000);
    r.row('Clock offset vs Cloudflare', `${off > 0 ? '+' : ''}${off} ms`, Math.abs(off) > 5000 ? 'warn' : '');
    if (Math.abs(off) > 60000) r.find('info', `System clock is ${Math.round(Math.abs(off) / 1000)} s ${off > 0 ? 'ahead of' : 'behind'} real time`, 'Clock skew is a small extra fingerprint signal and can break TLS and 2FA.');
  }
}

async function modTLSFP(r) {
  const srcs = [['tls.peet.ws', 'https://tls.peet.ws/api/all'], ['tls.browserleaks.com', 'https://tls.browserleaks.com/json']];
  let j = null, src = null; const errs = [];
  for (const [n, u] of srcs) { try { j = await getJSON(u, 8000); src = n; break; } catch (e) { errs.push([n, e.name === 'AbortError' ? 'timeout' : e.message]); } }
  if (!j) {
    r.row('Result', 'Fingerprint services unreachable', 'info');
    errs.forEach(([n, m]) => r.row(n, m, 'info'));
    r.note('A browser cannot read its own TLS ClientHello or HTTP/2 frames; only a server can. Both services echo what they saw.');
    return;
  }
  const tls = j.tls || {}, h2 = j.http2 || {};
  const ja3 = j.ja3_text || tls.ja3; const ja3h = j.ja3_hash || tls.ja3_hash; const ja3n = j.ja3n_hash || tls.ja3n_hash || tls.ja3n;
  const ja4 = j.ja4 || tls.ja4; const ja4r = j.ja4_r || tls.ja4_r;
  const ak = j.akamai_text || h2.akamai_fingerprint; const akh = j.akamai_hash || h2.akamai_fingerprint_hash;
  r.row('Seen by', src);
  if (j.http_version || h2.akamai_fingerprint) r.row('HTTP version', j.http_version || (h2.akamai_fingerprint ? 'h2' : '—'));
  if (ja4) r.row('JA4', `<code>${esc(ja4)}</code>`, 'warn', true);
  if (ja3h) r.row('JA3 hash', `<code>${esc(ja3h)}</code>`, 'warn', true);
  if (ja3n) r.row('JA3n hash (sorted extensions)', `<code>${esc(ja3n)}</code>`, '', true);
  if (akh) r.row('HTTP/2 Akamai hash', `<code>${esc(akh)}</code>`, 'warn', true);
  if (ak) r.row('HTTP/2 Akamai string', ak);
  if (tls.tls_version_negotiated || tls.version) r.row('TLS version', tls.tls_version_negotiated || tls.version);
  if (ja3) r.list('JA3 string', [ja3]);
  if (ja4r) r.list('JA4_r (raw)', [ja4r]);
  const ciphers = tls.ciphers || (typeof j.ja3_text === 'string' ? [] : []);
  if (Array.isArray(ciphers) && ciphers.length) r.list('Offered cipher suites', ciphers);
  const exts = Array.isArray(tls.extensions) ? tls.extensions.map(e => e.name || String(e)) : [];
  if (exts.length) r.list('TLS extensions', exts);
  r.note('Chromium shuffles TLS extension order, so JA3 changes per connection; JA4 and JA3n stay stable. Servers and bot-protection systems use these values next to your User-Agent.');
  r.find('warn', 'Your TLS and HTTP/2 handshakes are fingerprintable by any server', `JA4 ${ja4 || 'n/a'}${akh ? ' · H2 ' + String(akh).slice(0, 12) : ''}. They identify the browser family and version regardless of the UA string you send.`, 'A spoofed User-Agent that disagrees with these values is how bot filters spot anti-detect tools.');
}

/* ====================== Modules: Browser ====================== */

async function modBrowser(r) {
  const ua = navigator.userAgent; const p = parseUA(ua);
  const brave = await safe(async () => (navigator.brave && await navigator.brave.isBrave()) || false, false);
  if (brave) p.name = 'Brave';
  ctx.ua = p; ctx.brave = brave;
  r.row('User-Agent', ua);
  r.row('Browser', `${p.name} ${p.ver}`.trim());
  r.row('Engine', p.engine);
  r.row('OS (from UA)', `${p.os} ${p.osVer}`.trim());
  r.row('Platform', navigator.platform || '—');
  r.row('Vendor', navigator.vendor || '—');
  r.row('Product sub', navigator.productSub || '—');
  if (navigator.oscpu) r.row('oscpu', navigator.oscpu);
  if (navigator.buildID) r.row('buildID', navigator.buildID);
  r.row('Brave', brave ? 'Detected' : 'No', brave ? 'good' : '');
  r.row('Java enabled', navigator.javaEnabled?.() ? 'Yes' : 'No');
  r.row('PDF viewer', navigator.pdfViewerEnabled == null ? 'unknown' : yesno(navigator.pdfViewerEnabled));
  const plugs = [...(navigator.plugins || [])].map(x => x.name);
  r.row('Plugins', plugs.length ? `${plugs.length} listed` : 'none', plugs.length > 5 ? 'warn' : '');
  r.row('MIME types', navigator.mimeTypes?.length ?? 0);
  if (plugs.length) r.list('Plugin names', plugs);
  r.part('ua', ua); r.part('platform', navigator.platform); r.part('vendor', navigator.vendor); r.part('plugins', plugs.join('|'));
  r.bits('User-Agent', 8); r.bits('Plugins / MIME', plugs.length ? 3 : 1);
  r.find('info', `Browser identifies as ${p.name} ${p.ver.split('.')[0] || ''} on ${p.os}`, 'The full UA string is sent with every request and read by every script.');
}

async function modHints(r) {
  const u = navigator.userAgentData;
  if (!u) {
    r.row('User-Agent Client Hints', 'Not supported', 'good');
    r.note('Firefox and Safari do not implement UA-CH — one fewer fingerprint surface.');
    return;
  }
  r.row('Brands', (u.brands || []).map(b => `${b.brand} ${b.version}`));
  r.row('Mobile', yesno(u.mobile));
  r.row('Platform', u.platform || '—');
  const h = await safe(() => u.getHighEntropyValues(['architecture', 'bitness', 'model', 'platformVersion', 'uaFullVersion', 'fullVersionList', 'wow64', 'formFactors']), null);
  if (h) {
    r.row('Architecture', h.architecture || '—', 'warn');
    r.row('Bitness', h.bitness || '—', 'warn');
    r.row('Platform version', h.platformVersion || '—', 'warn');
    r.row('Device model', h.model || '—', h.model ? 'warn' : '');
    r.row('wow64', h.wow64 == null ? '—' : yesno(h.wow64));
    r.row('Full version', h.uaFullVersion || '—', 'warn');
    if (h.formFactors) r.row('Form factors', h.formFactors);
    if (h.fullVersionList?.length) r.list('Full version list', h.fullVersionList.map(b => `${b.brand} ${b.version}`));
    r.part('hints', [h.architecture, h.bitness, h.platformVersion, h.model, h.uaFullVersion].join('|'));
    r.bits('Client Hints', 4);
    r.find('warn', 'High-entropy Client Hints readable without permission', `Architecture, bitness, exact OS and browser versions${h.model ? ', device model' : ''} are available to any script.`, 'Brave / Firefox / Safari do not expose these.');
  }
}

async function modPrivacy(r) {
  const dnt = navigator.doNotTrack ?? window.doNotTrack ?? navigator.msDoNotTrack;
  const gpc = navigator.globalPrivacyControl;
  r.row('Global Privacy Control', gpc ? 'Enabled' : gpc === false ? 'Disabled' : 'Not supported', gpc ? 'good' : 'info');
  r.row('Do Not Track', dnt === '1' || dnt === 'yes' ? 'Enabled' : dnt == null || dnt === 'unspecified' ? 'Not set' : 'Disabled');
  r.row('Cookies', navigator.cookieEnabled ? 'Enabled' : 'Disabled', navigator.cookieEnabled ? '' : 'good');
  r.part('dnt', String(dnt)); r.part('gpc', String(gpc));

  const bait = document.createElement('div');
  bait.className = 'adsbox ad-banner ads advert pub_300x250 text-ad textads banner-ads';
  bait.style.cssText = 'position:absolute;left:-9999px;top:0;width:1px;height:1px';
  bait.innerHTML = '&nbsp;';
  document.body.appendChild(bait);
  await sleep(120);
  const cs = getComputedStyle(bait);
  const baitBlocked = !bait.offsetHeight || cs.display === 'none' || cs.visibility === 'hidden';
  bait.remove();
  r.row('Cosmetic filter (bait element)', baitBlocked ? 'Hidden → blocker active' : 'Not hidden', baitBlocked ? 'good' : 'warn');

  let netBlocked = null;
  const control = CFG.external && !!(await safe(() => getIP()))?.primary; // a blocked request only counts if the network itself works
  if (control) {
    const probes = ['https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js', 'https://www.google-analytics.com/analytics.js', 'https://connect.facebook.net/en_US/fbevents.js'];
    const res = await Promise.all(probes.map(u => xfetch(u, { mode: 'no-cors' }, 4000).then(() => false, () => true)));
    netBlocked = res;
    r.row('Ad network request', res[0] ? 'Blocked' : 'Reachable', res[0] ? 'good' : 'warn');
    r.row('Analytics request', res[1] ? 'Blocked' : 'Reachable', res[1] ? 'good' : 'warn');
    r.row('Social tracker request', res[2] ? 'Blocked' : 'Reachable', res[2] ? 'good' : 'warn');
  } else if (CFG.external) r.note('Network probes skipped: baseline connectivity could not be confirmed.');
  const blocking = baitBlocked || (netBlocked && netBlocked.some(Boolean));
  ctx.blocker = blocking;
  if (blocking) r.find('good', 'A content / tracker blocker is active', 'Known ad and analytics endpoints are being filtered.');
  else r.find('warn', 'No content or tracker blocker detected', 'Ad, analytics and social trackers load freely.', 'Install uBlock Origin (or use Brave / Firefox with strict protection).');
  if (!gpc) r.find('info', 'Global Privacy Control is not sent', 'GPC is a legally recognised opt-out signal in several US states and the EU.', 'Enable it in Firefox/Brave or via DuckDuckGo/Privacy Badger.');
  r.part('blocker', String(!!blocking));
}

const FEATURES = {
  WebAssembly: () => typeof WebAssembly === 'object',
  SharedArrayBuffer: () => typeof SharedArrayBuffer === 'function',
  WebGL: () => !!document.createElement('canvas').getContext('webgl'),
  WebGL2: () => !!document.createElement('canvas').getContext('webgl2'),
  WebGPU: () => 'gpu' in navigator,
  OffscreenCanvas: () => typeof OffscreenCanvas === 'function',
  WebRTC: () => 'RTCPeerConnection' in window,
  WebSocket: () => 'WebSocket' in window,
  WebTransport: () => 'WebTransport' in window,
  ServiceWorker: () => 'serviceWorker' in navigator,
  SharedWorker: () => 'SharedWorker' in window,
  IndexedDB: () => 'indexedDB' in window,
  CacheStorage: () => 'caches' in window,
  Notifications: () => 'Notification' in window,
  Push: () => 'PushManager' in window,
  Geolocation: () => 'geolocation' in navigator,
  Bluetooth: () => 'bluetooth' in navigator,
  USB: () => 'usb' in navigator,
  Serial: () => 'serial' in navigator,
  HID: () => 'hid' in navigator,
  MIDI: () => 'requestMIDIAccess' in navigator,
  Gamepad: () => 'getGamepads' in navigator,
  'Speech synthesis': () => 'speechSynthesis' in window,
  'Speech recognition': () => 'SpeechRecognition' in window || 'webkitSpeechRecognition' in window,
  Clipboard: () => 'clipboard' in navigator,
  'Payment Request': () => 'PaymentRequest' in window,
  WebAuthn: () => 'PublicKeyCredential' in window,
  Vibration: () => 'vibrate' in navigator,
  'Wake Lock': () => 'wakeLock' in navigator,
  'Web Share': () => 'share' in navigator,
  'File System Access': () => 'showOpenFilePicker' in window,
  'Battery API': () => 'getBattery' in navigator,
  'Network Information': () => 'connection' in navigator,
  'Device Orientation': () => 'DeviceOrientationEvent' in window,
  'Ambient Light': () => 'AmbientLightSensor' in window,
  'Touch events': () => 'ontouchstart' in window,
  'Pointer events': () => 'PointerEvent' in window,
  'Media Session': () => 'mediaSession' in navigator,
  'Picture-in-Picture': () => 'pictureInPictureEnabled' in document,
  'Screen Capture': () => !!navigator.mediaDevices?.getDisplayMedia,
  'Eye Dropper': () => 'EyeDropper' in window,
  'Compute Pressure': () => 'PressureObserver' in window,
  'Storage Access': () => 'requestStorageAccess' in document,
};
async function modCaps(r) {
  const names = Object.keys(FEATURES);
  const res = names.map(n => !!safeSync(FEATURES[n]));
  const on = names.filter((_, i) => res[i]);
  const bitstr = res.map(b => (b ? 1 : 0)).join('');
  r.row('Features present', `${on.length} / ${names.length}`);
  r.row('Feature bitmask', `<code>${esc(short(await sha256(bitstr)))}</code>`, '', true);
  r.list('All tested APIs (struck-through = absent)', names, new Set(res.map((b, i) => (b ? -1 : i)).filter(i => i >= 0)));
  const CSSF = ['display:grid', 'display:subgrid', 'container-type:inline-size', 'selector(:has(a))', 'color:oklch(0.5 0.2 200)', 'color:color-mix(in srgb,red,blue)', 'aspect-ratio:1/1', 'backdrop-filter:blur(1px)', 'text-wrap:balance', 'view-transition-name:a', 'animation-timeline:scroll()', 'anchor-name:--a', 'field-sizing:content', 'scrollbar-gutter:stable', 'overscroll-behavior:contain', 'accent-color:red', 'font-variant-emoji:emoji', 'initial-letter:2', 'zoom:1', '-webkit-app-region:drag'];
  const cres = CSSF.map(x => !!safeSync(() => /^selector\(/.test(x) ? CSS.supports(x) : CSS.supports(x.split(':')[0], x.slice(x.indexOf(':') + 1))));
  r.row('CSS features present', `${cres.filter(Boolean).length} / ${CSSF.length}`);
  r.list('CSS features tested (struck-through = absent)', CSSF, new Set(cres.map((b, i) => (b ? -1 : i)).filter(i => i >= 0)));
  r.part('features', bitstr + '|' + cres.map(b => (b ? 1 : 0)).join(''));
  r.bits('Web API set', 3.5);
  r.note('The exact combination of supported APIs narrows down browser family, version and platform.');
}
function safeSync(fn) { try { return fn(); } catch { return false; } }

async function modPerms(r) {
  if (!navigator.permissions?.query) { r.row('Permissions API', 'Not supported', 'good'); return; }
  const names = ['geolocation', 'notifications', 'camera', 'microphone', 'midi', 'clipboard-read', 'clipboard-write', 'persistent-storage', 'push', 'background-sync', 'accelerometer', 'gyroscope', 'magnetometer', 'screen-wake-lock', 'local-fonts', 'idle-detection', 'storage-access', 'window-management'];
  const out = {};
  await Promise.all(names.map(async n => { try { out[n] = (await navigator.permissions.query({ name: n })).state; } catch { /* unsupported */ } }));
  Object.keys(out).forEach(n => r.row(n, out[n], out[n] === 'granted' ? 'warn' : out[n] === 'denied' ? 'good' : ''));
  ctx.perms = out;
  r.part('perms', Object.keys(out).sort().map(k => k + ':' + out[k]).join(','));
  r.bits('Permission set', 2);
  const granted = Object.keys(out).filter(k => out[k] === 'granted');
  if (granted.length) r.find('warn', `Permissions already granted to this site: ${granted.join(', ')}`, 'A script on this origin can use them without asking again.');
  r.note('Querying permission state needs no prompt; the set of supported names and their states is itself a signal.');
}

/* ====================== Modules: Device ====================== */

async function modDevice(r) {
  const hc = navigator.hardwareConcurrency; const dm = navigator.deviceMemory;
  r.row('CPU threads', hc ?? 'hidden', hc ? 'warn' : 'good');
  r.row('Device memory', dm ? `${dm} GB (capped at 8)` : 'hidden', dm ? 'warn' : 'good');
  r.row('Max touch points', navigator.maxTouchPoints ?? 0);
  r.row('Pointer (any)', ['fine', 'coarse'].filter(x => mq(`(any-pointer:${x})`)).join(' + ') || 'none');
  r.row('Hover (any)', yesno(mq('(any-hover:hover)')));
  const gp = safeSync(() => [...navigator.getGamepads()].filter(Boolean).length);
  r.row('Gamepads connected', gp ?? 'n/a', gp ? 'warn' : '');
  r.row('Vibration', yesno('vibrate' in navigator));
  r.row('Motion sensors API', yesno('DeviceMotionEvent' in window));

  const b = await safe(() => navigator.getBattery?.());
  if (b) {
    r.row('Battery', `${Math.round(b.level * 100)}% · ${b.charging ? 'charging' : 'discharging'}`, 'warn');
    r.find('info', 'Battery status readable', 'Level and charging state can serve as short-term tracking signals (Chromium only).');
  } else r.row('Battery API', 'Unavailable', 'good');

  const c = navigator.connection;
  if (c) {
    r.row('Network (effective)', c.effectiveType || '—');
    r.row('Downlink / RTT', `${c.downlink ?? '?'} Mbps / ${c.rtt ?? '?'} ms`);
    r.row('Save-Data', yesno(c.saveData));
  }
  const lay = await safe(async () => { const m = await navigator.keyboard?.getLayoutMap?.(); return m ? ['KeyQ', 'KeyW', 'KeyY', 'KeyZ', 'KeyA', 'Semicolon'].map(k => m.get(k) || '?').join(' ') : null; });
  if (lay) { r.row('Keyboard layout keys', lay, 'warn'); r.part('kbd', lay); r.bits('Keyboard layout', 2); }
  const est = await safe(() => navigator.storage?.estimate());
  if (est?.quota) r.row('Storage quota', `${(est.quota / 2 ** 30).toFixed(1)} GiB`);

  r.part('hw', `${hc}|${dm}|${navigator.maxTouchPoints}`);
  r.bits('CPU / memory', hc || dm ? 3.5 : 1);
  r.bits('Touch / pointers', 1.5);
  if (hc || dm) r.find('info', `Hardware profile exposed: ${hc ?? '?'} threads${dm ? ', ' + dm + ' GB RAM' : ''}`, 'Combined with the GPU this narrows down the machine.');
}

async function modScreen(r) {
  const s = screen; const dpr = window.devicePixelRatio;
  r.row('Resolution', `${s.width} × ${s.height}`, 'warn');
  r.row('Available area', `${s.availWidth} × ${s.availHeight}`);
  r.row('Taskbar / dock offset', `${s.width - s.availWidth} × ${s.height - s.availHeight}`);
  r.row('Color depth', `${s.colorDepth} bit`);
  r.row('Pixel ratio', dpr, 'warn');
  r.row('Orientation', s.orientation?.type || '—');
  r.row('Viewport (inner)', `${innerWidth} × ${innerHeight}`);
  r.row('Window (outer)', `${outerWidth} × ${outerHeight}`);
  r.row('Window position', `${screenX ?? screenLeft}, ${screenY ?? screenTop}`);
  r.row('Visual viewport scale', window.visualViewport?.scale ?? '—');
  if (typeof s.isExtended === 'boolean') r.row('Multiple screens', yesno(s.isExtended), s.isExtended ? 'warn' : '');
  const gamut = mq('(color-gamut:rec2020)') ? 'rec2020' : mq('(color-gamut:p3)') ? 'p3' : mq('(color-gamut:srgb)') ? 'srgb' : '—';
  r.row('Color gamut', gamut);
  r.row('HDR', yesno(mq('(dynamic-range:high)')));
  const prefs = [
    ['prefers-color-scheme', mq('(prefers-color-scheme:dark)') ? 'dark' : mq('(prefers-color-scheme:light)') ? 'light' : '—'],
    ['prefers-reduced-motion', mq('(prefers-reduced-motion:reduce)') ? 'reduce' : 'no-preference'],
    ['prefers-contrast', mq('(prefers-contrast:more)') ? 'more' : mq('(prefers-contrast:less)') ? 'less' : 'no-preference'],
    ['forced-colors', mq('(forced-colors:active)') ? 'active' : 'none'],
    ['inverted-colors', mq('(inverted-colors:inverted)') ? 'inverted' : 'none'],
    ['prefers-reduced-data', mq('(prefers-reduced-data:reduce)') ? 'reduce' : 'no-preference'],
  ];
  prefs.forEach(([k, v]) => r.row(k, v));
  const common = ['1920x1080', '1366x768', '1536x864', '1440x900', '2560x1440', '1280x720', '390x844', '412x915', '1680x1050'];
  const key = `${s.width}x${s.height}`;
  r.part('screen', `${key}|${s.colorDepth}|${dpr}|${gamut}`);
  r.part('prefs', prefs.map(p => p[1]).join('|'));
  r.bits('Screen & pixel ratio', common.includes(key) ? 4 : 6.5);
  r.bits('Display preferences', 2);
  const dark = mq('(prefers-color-scheme:dark)');
  r.find('info', `Display: ${s.width}×${s.height} @${dpr}x, ${dark ? 'dark' : 'light'} theme`, 'Resolution, pixel ratio, gamut and accessibility preferences need no permission to read.');
}

async function modMedia(r) {
  const V = { 'H.264': 'video/mp4; codecs="avc1.42E01E"', 'H.265 / HEVC': 'video/mp4; codecs="hvc1.1.6.L93.B0"', AV1: 'video/mp4; codecs="av01.0.05M.08"', VP8: 'video/webm; codecs="vp8"', VP9: 'video/webm; codecs="vp9"', Theora: 'video/ogg; codecs="theora"' };
  const A = { MP3: 'audio/mpeg', AAC: 'audio/mp4; codecs="mp4a.40.2"', Opus: 'audio/ogg; codecs="opus"', Vorbis: 'audio/ogg; codecs="vorbis"', FLAC: 'audio/flac', WAV: 'audio/wav; codecs="1"', HLS: 'application/vnd.apple.mpegurl' };
  const vEl = document.createElement('video'); const aEl = document.createElement('audio');
  const sig = [];
  for (const [n, t] of Object.entries(V)) { const v = vEl.canPlayType(t) || '—'; sig.push(n + v); r.row(n, v, v === 'probably' ? '' : ''); }
  for (const [n, t] of Object.entries(A)) { const v = aEl.canPlayType(t) || '—'; sig.push(n + v); r.row(n, v); }
  const ms = safeSync(() => ['video/mp4; codecs="avc1.64001F"', 'video/webm; codecs="vp9"', 'video/mp4; codecs="av01.0.05M.08"'].map(t => MediaSource.isTypeSupported(t) ? 1 : 0).join(''));
  if (ms) { r.row('MediaSource support', ms); sig.push('ms' + ms); }

  const devs = await safe(() => navigator.mediaDevices?.enumerateDevices(), null);
  if (devs) {
    const cnt = k => devs.filter(d => d.kind === k).length;
    const labelled = devs.some(d => d.label);
    r.row('Microphones / cameras / speakers', `${cnt('audioinput')} / ${cnt('videoinput')} / ${cnt('audiooutput')}`, 'warn');
    r.row('Device labels visible', yesno(labelled), labelled ? 'bad' : 'good');
    sig.push(`dev${cnt('audioinput')}${cnt('videoinput')}${cnt('audiooutput')}`);
    r.bits('Media devices', 2);
  }
  const voices = await new Promise(res => {
    if (!('speechSynthesis' in window)) return res(null);
    const v = speechSynthesis.getVoices(); if (v.length) return res(v);
    const t = setTimeout(() => res(speechSynthesis.getVoices()), 900);
    speechSynthesis.addEventListener('voiceschanged', () => { clearTimeout(t); res(speechSynthesis.getVoices()); }, { once: true });
  });
  if (voices) {
    r.row('Speech voices', voices.length, voices.length ? 'warn' : '');
    if (voices.length) { r.row('Default voice', (voices.find(v => v.default) || voices[0]).name); r.list('Installed voices', voices.slice(0, 80).map(v => `${v.name} (${v.lang})`)); }
    sig.push('voices' + voices.map(v => v.name).sort().join(','));
    r.bits('Speech voices', voices.length ? 3.5 : 1);
  }
  if (navigator.userAgentData && navigator.requestMediaKeySystemAccess) {
    const wv = await withTimeout(navigator.requestMediaKeySystemAccess('com.widevine.alpha', [{ initDataTypes: ['cenc'], videoCapabilities: [{ contentType: 'video/mp4; codecs="avc1.42E01E"', robustness: 'SW_SECURE_CRYPTO' }] }]).then(a => a.getConfiguration().videoCapabilities?.[0]?.robustness || 'yes', () => 'no'), 2500).catch(() => 'timeout');
    r.row('Widevine DRM', wv, wv === 'no' ? '' : 'warn'); sig.push('wv' + wv);
  }
  r.part('media', await sha256(sig.join('|')));
  r.bits('Codec support', 2.5);
  if (devs?.some(d => d.label)) r.find('bad', 'Media device names are readable', 'Camera / microphone permission was previously granted; names are highly identifying.');
}

async function modLocale(r) {
  const o = Intl.DateTimeFormat().resolvedOptions(); const now = new Date(); const y = now.getFullYear();
  const jan = new Date(y, 0, 1).getTimezoneOffset(); const jul = new Date(y, 6, 1).getTimezoneOffset();
  const off = -now.getTimezoneOffset();
  r.row('Timezone', o.timeZone, 'warn');
  r.row('UTC offset now', `UTC${off >= 0 ? '+' : '−'}${Math.floor(Math.abs(off) / 60)}${off % 60 ? ':' + String(Math.abs(off) % 60).padStart(2, '0') : ''}`);
  r.row('DST observed', jan !== jul ? `Yes (${-jan} / ${-jul} min)` : 'No');
  r.row('Intl locale', o.locale);
  r.row('navigator.language', navigator.language, 'warn');
  r.row('navigator.languages', navigator.languages?.join(', ') || '—', (navigator.languages?.length || 0) > 2 ? 'warn' : '');
  r.row('Calendar', o.calendar);
  r.row('Numbering system', o.numberingSystem);
  r.row('Hour cycle', o.hourCycle || (o.hour12 ? 'h12' : 'h23'));
  r.row('Date sample', new Date(Date.UTC(2020, 11, 31, 23, 59, 58)).toLocaleString());
  r.row('Number sample', (1234567.891).toLocaleString());
  r.row('Date().toString()', now.toString());
  const langs = navigator.languages?.join(',') || navigator.language;
  r.part('tz', o.timeZone); r.part('locale', `${o.locale}|${langs}|${o.calendar}|${o.numberingSystem}|${o.hourCycle}`);
  r.bits('Timezone', o.timeZone === 'UTC' ? 1 : 3.5);
  r.bits('Languages / locale', (navigator.languages?.length || 1) > 1 ? 4.5 : 2.5);
  if (o.timeZone === 'UTC' || o.timeZone === 'Etc/UTC') r.find('good', 'Timezone reports UTC', 'Tor Browser and Firefox resistFingerprinting set this; it removes a location signal.');
  else r.find('info', `Timezone ${o.timeZone} and languages ${langs} are exposed`, 'Sites compare these with your IP location to spot VPN use.');
}

async function modGeo(r) {
  const st = await safe(async () => (await navigator.permissions.query({ name: 'geolocation' })).state, 'unknown');
  r.row('Geolocation API', 'geolocation' in navigator ? 'Available' : 'Not available', 'geolocation' in navigator ? '' : 'good');
  r.row('Permission', st, st === 'granted' ? 'warn' : st === 'denied' ? 'good' : '');
  r.html('<div class="actions-row"><button class="btn secondary" data-act="geo" type="button">Request precise location</button></div><div id="geo-out"></div>');
  r.note('Nothing is requested until you click. The result is compared with the location derived from your IP.');
  if (st === 'granted') r.find('warn', 'Location permission is already granted to this site', 'A script here can read your GPS or Wi-Fi position without prompting.');
}
const hav = (a, b, c, d) => { const R = 6371, t = x => x * Math.PI / 180, dl = t(c - a), dn = t(d - b); const h = Math.sin(dl / 2) ** 2 + Math.cos(t(a)) * Math.cos(t(c)) * Math.sin(dn / 2) ** 2; return 2 * R * Math.asin(Math.sqrt(h)); };
function runGeo() {
  const out = $('#geo-out'); if (!out) return;
  if (!navigator.geolocation) { out.innerHTML = '<p class="note">Geolocation API is not available.</p>'; return; }
  out.innerHTML = '<div class="loading"><i class="spin"></i><span>Waiting for your permission…</span></div>';
  navigator.geolocation.getCurrentPosition(async pos => {
    const c = pos.coords; const g = (await safe(() => getIP()))?.geo;
    const rows = [
      { k: 'Latitude / longitude', v: `${c.latitude.toFixed(5)}, ${c.longitude.toFixed(5)}`, s: 'bad' },
      { k: 'Accuracy', v: `±${Math.round(c.accuracy)} m`, s: c.accuracy < 100 ? 'bad' : 'warn' },
      { k: 'Altitude', v: c.altitude == null ? '—' : `${Math.round(c.altitude)} m` },
      { k: 'Speed / heading', v: `${c.speed == null ? '—' : c.speed.toFixed(1) + ' m/s'} / ${c.heading == null ? '—' : Math.round(c.heading) + '°'}` },
      { k: 'Fix time', v: new Date(pos.timestamp).toLocaleString() },
    ];
    if (g?.lat != null && g.lon != null && !isNaN(+g.lat)) { const km = hav(c.latitude, c.longitude, +g.lat, +g.lon); rows.push({ k: 'Distance to IP location', v: `${km < 1 ? '<1' : Math.round(km)} km`, s: km > 100 ? 'info' : 'warn' }); }
    out.innerHTML = rows.map(rowHTML).join('');
  }, err => { out.innerHTML = `<div class="row s-good"><span class="k">Result</span><span class="v">${esc(['', 'Permission denied', 'Position unavailable', 'Timed out'][err.code] || err.message)}</span></div>`; }, { enableHighAccuracy: true, timeout: 15000, maximumAge: 0 });
}

async function modEnv(r) {
  const navKeys = []; for (const k in navigator) navKeys.push(k);
  const own = Object.getOwnPropertyNames(navigator);
  const winProps = Object.getOwnPropertyNames(window);
  let extra = [];
  try {
    const f = document.createElement('iframe'); f.style.display = 'none'; document.body.appendChild(f);
    const base = new Set(Object.getOwnPropertyNames(f.contentWindow)); f.remove();
    extra = winProps.filter(n => !base.has(n));
  } catch { /* sandboxed */ }
  const auto = winProps.concat(Object.getOwnPropertyNames(document)).filter(n => /^\$?cdc_|^\$chrome_asyncScriptInfo|_selenium|callPhantom|_phantom|__nightmare|domAutomation|__webdriver|__playwright|__pw_|webdriver_evaluate/i.test(n));
  r.row('navigator properties', navKeys.length);
  r.row('navigator own properties', own.length ? own.join(', ') : 'none', own.length ? 'warn' : 'good');
  r.row('window properties', winProps.length);
  r.row('Globals added to window', extra.length ? `${extra.length} (not in a clean frame)` : 'none', extra.length ? 'warn' : 'good');
  r.row('Automation globals', auto.length ? auto.join(', ') : 'none', auto.length ? 'bad' : 'good');
  r.row('document.characterSet / compatMode', `${document.characterSet} / ${document.compatMode}`);
  r.row('Referrer policy / referrer', `${document.referrer ? 'present' : 'empty'}`);
  r.list('navigator property names', navKeys.sort());
  if (extra.length) r.list('Extra window globals', extra.slice(0, 80));
  r.part('env', `${navKeys.length}|${winProps.length - extra.length}|${own.length}`);
  r.bits('JS environment', 2);
  if (auto.length) r.find('bad', 'Automation framework globals found', `${auto.slice(0, 4).join(', ')} are injected by Selenium, Playwright or PhantomJS.`);
  if (extra.length) r.find('info', `${extra.length} extra globals on window`, `Injected by extensions or scripts, for example ${extra.slice(0, 4).join(', ')}. Pages can enumerate them to infer installed extensions.`);
  if (own.length) r.find('warn', 'navigator has own properties', `${own.join(', ')}. Browsers define these on the prototype; instance-level overrides usually come from spoofing code.`);
}

/* ====================== Modules: Fingerprints ====================== */

function drawCanvasScene() {
  const c = document.createElement('canvas'); c.width = 360; c.height = 150;
  const g = c.getContext('2d');
  g.fillStyle = '#0d1311'; g.fillRect(0, 0, 360, 150);
  const grd = g.createLinearGradient(0, 0, 360, 150); grd.addColorStop(0, '#26AF8A'); grd.addColorStop(1, '#2E6D5C');
  g.fillStyle = grd; g.fillRect(10, 10, 170, 64);
  g.textBaseline = 'alphabetic';
  g.font = '700 18px Arial, sans-serif'; g.fillStyle = '#fff'; g.fillText('000rWeb \u2713 Cwm fjord', 16, 38);
  g.font = 'italic 13px "Times New Roman", serif'; g.fillStyle = 'rgba(255,255,255,.85)'; g.fillText('vext quiz, jackdaws love my sphinx', 16, 60);
  g.font = '28px sans-serif'; g.fillText('\u{1F6E1}\uFE0F\u2696\uFE0F\u{1F510}', 196, 46);
  g.font = '18px serif'; g.fillStyle = '#fff'; g.fillText('\u03A9 \u2211', 300, 32);
  g.globalCompositeOperation = 'multiply';
  [['#ff2d55', 60, 112], ['#26AF8A', 100, 112], ['#ffd60a', 80, 88]].forEach(([col, x, y]) => { g.fillStyle = col; g.beginPath(); g.arc(x, y, 28, 0, Math.PI * 2); g.fill(); });
  g.globalCompositeOperation = 'source-over';
  g.shadowColor = 'rgba(38,175,138,.8)'; g.shadowBlur = 8; g.strokeStyle = '#26AF8A'; g.lineWidth = 2;
  g.beginPath(); g.moveTo(180, 122); g.bezierCurveTo(210, 62, 260, 160, 340, 92); g.stroke();
  g.shadowBlur = 0; g.save(); g.translate(200, 140); g.rotate(-0.1); g.font = '12px monospace'; g.fillStyle = '#c8f2e4';
  g.fillText('fingerprint \u00e5\u017c\u0142 \u4e2d\u6587 \u05e2\u05d1', 0, 0); g.restore();
  return c;
}

async function modCanvas(r) {
  const c1 = drawCanvasScene(); const c2 = drawCanvasScene();
  const d1 = c1.toDataURL(); const d2 = c2.toDataURL();
  const [h1, h2] = await Promise.all([sha256(d1), sha256(d2)]);
  const t = document.createElement('canvas'); t.width = t.height = 4; const tg = t.getContext('2d');
  tg.fillStyle = 'rgb(12,34,56)'; tg.fillRect(0, 0, 4, 4);
  const px = tg.getImageData(0, 0, 4, 4).data;
  const pixOK = px[0] === 12 && px[1] === 34 && px[2] === 56 && px[3] === 255;
  const blocked = !px.some(v => v !== 0) || d1.length < 2000;
  const noisy = h1 !== h2 || (!pixOK && !blocked);

  r.row('Canvas hash (SHA-256)', `<code>${esc(short(h1))}</code>`, '', true);
  r.row('Data URL length', d1.length.toLocaleString());
  r.row('Stable between two renders', yesno(h1 === h2), h1 === h2 ? 'warn' : 'good');
  r.row('Pixel read-back exact', yesno(pixOK), pixOK ? 'warn' : 'good');
  r.row('Canvas blocked', yesno(blocked), blocked ? 'good' : '');
  r.node(Object.assign(c1, { className: 'fp-canvas' }));

  if (blocked) { r.find('good', 'Canvas read-back is blocked', 'Scripts only receive blank data.'); r.bits('Canvas', 0.5, true); r.part('canvas', 'blocked'); }
  else if (noisy) { r.find('good', 'Canvas output is randomised', 'Your browser adds noise, so the canvas hash changes between sessions (Brave farbling, Firefox RFP or an extension).'); r.bits('Canvas', 1.5, true); r.part('canvas', 'randomized'); ctx.noise = [...(ctx.noise || []), 'canvas']; }
  else { r.find('warn', 'Canvas fingerprint is stable', `Hash ${short(h1)} is identical on every render, so a tracker can use it as an ID.`, 'Use Brave, Firefox with resistFingerprinting, or Tor Browser to randomise it.'); r.bits('Canvas', 8); r.part('canvas', h1); }
}

const GL_VS = 'attribute vec2 p;varying vec2 v;void main(){v=p;gl_Position=vec4(p,0.,1.);}';
const GL_FS = 'precision mediump float;varying vec2 v;void main(){gl_FragColor=vec4(fract(sin(dot(v,vec2(12.9898,78.233)))*43758.5453),v.x*.5+.5,v.y*.5+.5,1.);}';
function glContext(kind) {
  const c = document.createElement('canvas'); c.width = c.height = 64;
  const gl = c.getContext(kind, { preserveDrawingBuffer: true, antialias: true });
  return gl ? { c, gl } : null;
}
function glRender(gl) {
  const mk = (t, s) => { const sh = gl.createShader(t); gl.shaderSource(sh, s); gl.compileShader(sh); return sh; };
  const p = gl.createProgram(); gl.attachShader(p, mk(gl.VERTEX_SHADER, GL_VS)); gl.attachShader(p, mk(gl.FRAGMENT_SHADER, GL_FS)); gl.linkProgram(p); gl.useProgram(p);
  const b = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
  const loc = gl.getAttribLocation(p, 'p'); gl.enableVertexAttribArray(loc); gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);
  gl.viewport(0, 0, 64, 64); gl.clearColor(0, 0, 0, 1); gl.clear(gl.COLOR_BUFFER_BIT); gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
  const px = new Uint8Array(64 * 64 * 4); gl.readPixels(0, 0, 64, 64, gl.RGBA, gl.UNSIGNED_BYTE, px);
  return px.join(',');
}

async function modWebGL(r) {
  const a = glContext('webgl') || glContext('experimental-webgl');
  if (!a) { r.row('WebGL', 'Not available', 'good'); r.find('good', 'WebGL is unavailable', 'No GPU information can be read.'); r.part('webgl', 'none'); return; }
  const { gl } = a;
  const dbg = gl.getExtension('WEBGL_debug_renderer_info');
  const uv = dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : null;
  const ur = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : null;
  r.row('Vendor (masked)', gl.getParameter(gl.VENDOR));
  r.row('Renderer (masked)', gl.getParameter(gl.RENDERER));
  r.row('Unmasked vendor', uv || 'hidden', uv ? 'warn' : 'good');
  r.row('Unmasked renderer', ur || 'hidden', ur ? 'bad' : 'good');
  r.row('WebGL version', gl.getParameter(gl.VERSION));
  r.row('GLSL version', gl.getParameter(gl.SHADING_LANGUAGE_VERSION));
  const P = ['MAX_TEXTURE_SIZE', 'MAX_CUBE_MAP_TEXTURE_SIZE', 'MAX_RENDERBUFFER_SIZE', 'MAX_VIEWPORT_DIMS', 'MAX_VERTEX_ATTRIBS', 'MAX_VERTEX_UNIFORM_VECTORS', 'MAX_VARYING_VECTORS', 'MAX_FRAGMENT_UNIFORM_VECTORS', 'MAX_TEXTURE_IMAGE_UNITS', 'MAX_COMBINED_TEXTURE_IMAGE_UNITS', 'MAX_VERTEX_TEXTURE_IMAGE_UNITS', 'ALIASED_LINE_WIDTH_RANGE', 'ALIASED_POINT_SIZE_RANGE', 'RED_BITS', 'GREEN_BITS', 'BLUE_BITS', 'ALPHA_BITS', 'DEPTH_BITS', 'STENCIL_BITS'];
  const pv = P.map(n => { const v = gl.getParameter(gl[n]); return [n, v && v.length != null ? [...v].join('×') : v]; });
  r.list('Capability parameters', pv.map(([k, v]) => `${k}: ${v}`));
  const prec = ['VERTEX_SHADER', 'FRAGMENT_SHADER'].flatMap(s => ['LOW_FLOAT', 'MEDIUM_FLOAT', 'HIGH_FLOAT'].map(p => { const f = gl.getShaderPrecisionFormat(gl[s], gl[p]); return f ? `${s[0]}${p[0]}:${f.rangeMin}/${f.rangeMax}/${f.precision}` : ''; })).join(' ');
  const exts = (gl.getSupportedExtensions() || []).sort();
  r.row('Extensions', exts.length);
  r.list('Supported extensions', exts);
  const g2 = glContext('webgl2'); r.row('WebGL 2', yesno(!!g2));
  let p2 = [];
  if (g2) {
    const q = g2.gl;
    p2 = ['MAX_3D_TEXTURE_SIZE', 'MAX_ARRAY_TEXTURE_LAYERS', 'MAX_COLOR_ATTACHMENTS', 'MAX_DRAW_BUFFERS', 'MAX_SAMPLES', 'MAX_UNIFORM_BUFFER_BINDINGS', 'MAX_UNIFORM_BLOCK_SIZE', 'MAX_VERTEX_UNIFORM_COMPONENTS', 'MAX_FRAGMENT_UNIFORM_COMPONENTS', 'MAX_TRANSFORM_FEEDBACK_SEPARATE_COMPONENTS', 'MAX_ELEMENTS_VERTICES', 'MAX_ELEMENTS_INDICES', 'MAX_TEXTURE_LOD_BIAS', 'MAX_VARYING_COMPONENTS', 'MIN_PROGRAM_TEXEL_OFFSET', 'MAX_PROGRAM_TEXEL_OFFSET'].map(n => `${n}: ${q.getParameter(q[n])}`);
    r.list('WebGL 2 parameters', p2);
    const e2 = (q.getSupportedExtensions() || []).sort(); r.row('WebGL 2 extensions', e2.length); r.list('WebGL 2 extension names', e2);
    p2.push(e2.join(','));
    q.getExtension('WEBGL_lose_context')?.loseContext();
  }

  const i1 = glRender(gl); const b = glContext('webgl'); const i2 = b ? glRender(b.gl) : i1;
  const [ih1, ih2] = await Promise.all([sha256(i1), sha256(i2)]);
  const rendNoise = ih1 !== ih2;
  r.row('Render hash', `<code>${esc(short(ih1))}</code>`, '', true);
  r.row('Render stable', yesno(!rendNoise), rendNoise ? 'good' : 'warn');
  gl.getExtension('WEBGL_lose_context')?.loseContext(); b?.gl.getExtension('WEBGL_lose_context')?.loseContext();

  const paramHash = await sha256(JSON.stringify(pv) + prec + exts.join(',') + p2.join('|'));
  r.row('Parameter hash', `<code>${esc(short(paramHash))}</code>`, '', true);
  ctx.webglRenderer = ur || gl.getParameter(gl.RENDERER) || '';
  r.part('webgl', [uv, ur, paramHash, rendNoise ? 'noise' : ih1].join('|'));
  r.bits('WebGL renderer', ur ? 6.5 : 2.5);
  r.bits('WebGL parameters', rendNoise ? 1 : 4, rendNoise);
  if (rendNoise) { ctx.noise = [...(ctx.noise || []), 'webgl']; r.find('good', 'WebGL render output is randomised', 'Identical shaders produced different pixels — noise injection is active.'); }
  if (ur) r.find('warn', `GPU model exposed: ${ur}`, 'Any script can read the graphics hardware and driver.', 'Firefox (resistFingerprinting), Safari and Brave mask or generalise this value.');
  else r.find('good', 'GPU model is masked', 'Only generic vendor/renderer strings are available.');
}

async function modWebGPU(r) {
  if (!navigator.gpu) { r.row('WebGPU', 'Not available', 'good'); r.note('Fewer APIs, fewer fingerprint surfaces.'); r.part('webgpu', 'none'); return; }
  const ad = await withTimeout(navigator.gpu.requestAdapter(), 4000).catch(() => null);
  if (!ad) { r.row('Adapter', 'None returned', 'info'); r.part('webgpu', 'noadapter'); return; }
  const info = ad.info || (await safe(() => ad.requestAdapterInfo?.())) || {};
  r.row('Vendor', info.vendor || '—', info.vendor ? 'warn' : '');
  r.row('Architecture', info.architecture || '—', info.architecture ? 'warn' : '');
  r.row('Device', info.device || '—', info.device ? 'warn' : '');
  r.row('Description', info.description || '—');
  r.row('Fallback adapter', yesno(ad.isFallbackAdapter));
  const feats = [...(ad.features || [])].sort(); r.row('Features', feats.length);
  r.list('Features', feats);
  const L = ['maxTextureDimension2D', 'maxBufferSize', 'maxStorageBufferBindingSize', 'maxComputeWorkgroupStorageSize', 'maxComputeInvocationsPerWorkgroup', 'maxBindGroups'];
  const lim = L.map(k => `${k}=${ad.limits?.[k]}`);
  r.list('Selected limits', lim);
  r.part('webgpu', [info.vendor, info.architecture, info.device, feats.join(','), lim.join(',')].join('|'));
  r.bits('WebGPU', 3.5);
  r.find('warn', 'WebGPU adapter details are readable', `${[info.vendor, info.architecture, info.device].filter(Boolean).join(' / ') || 'adapter info'} — a second, independent GPU fingerprint.`);
}

async function audioPass() {
  const AC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
  if (!AC) return null;
  const c = new AC(1, 5000, 44100);
  const osc = c.createOscillator(); osc.type = 'triangle'; osc.frequency.value = 10000;
  const comp = c.createDynamicsCompressor();
  [['threshold', -50], ['knee', 40], ['ratio', 12], ['attack', 0], ['release', 0.25]].forEach(([k, v]) => { if (comp[k]) comp[k].value = v; });
  osc.connect(comp); comp.connect(c.destination); osc.start(0);
  const buf = await withTimeout(c.startRendering(), 4000);
  const d = buf.getChannelData(0); let sum = 0;
  for (let i = 4500; i < 5000; i++) sum += Math.abs(d[i]);
  return { sum, hash: await sha256(Array.from(d.slice(4500, 5000)).join(',')) };
}
async function modAudio(r) {
  const a = await safe(audioPass); const b = a ? await safe(audioPass) : null;
  if (!a) { r.row('Audio fingerprint', 'Unavailable', 'good'); r.part('audio', 'none'); return; }
  const noisy = !b || a.hash !== b.hash;
  r.row('Compressor sum', a.sum.toFixed(10), noisy ? 'good' : 'warn');
  r.row('Buffer hash', `<code>${esc(short(a.hash))}</code>`, '', true);
  r.row('Stable between two renders', yesno(!noisy), noisy ? 'good' : 'warn');
  const live = await safe(async () => {
    const AC = window.AudioContext || window.webkitAudioContext; const x = new AC();
    const o = { rate: x.sampleRate, lat: x.baseLatency, out: x.outputLatency, ch: x.destination.maxChannelCount }; await x.close(); return o;
  });
  if (live) {
    r.row('Sample rate', live.rate + ' Hz'); r.row('Base latency', live.lat ?? '—'); r.row('Output latency', live.out ?? '—'); r.row('Max channels', live.ch);
    r.part('audioctx', `${live.rate}|${live.lat}|${live.ch}`);
  }
  if (noisy) { ctx.noise = [...(ctx.noise || []), 'audio']; r.part('audio', 'randomized'); r.bits('Audio', 1, true); r.find('good', 'Audio fingerprint is randomised', 'Repeated renders differ, so it cannot serve as a stable ID.'); }
  else { r.part('audio', a.hash); r.bits('Audio', 5.5); r.find('warn', 'Audio stack fingerprint is stable', 'The OfflineAudioContext output is deterministic for your hardware/driver/browser build.'); }
}

const FONTS = 'Arial|Arial Black|Arial Narrow|Arial Rounded MT Bold|Arial Unicode MS|Bahnschrift|Book Antiqua|Bookman Old Style|Calibri|Calibri Light|Cambria|Cambria Math|Candara|Century|Century Gothic|Century Schoolbook|Comic Sans MS|Consolas|Constantia|Corbel|Courier|Courier New|Ebrima|Franklin Gothic Medium|Gabriola|Gadugi|Georgia|Impact|Ink Free|Javanese Text|Leelawadee UI|Lucida Bright|Lucida Console|Lucida Handwriting|Lucida Sans|Lucida Sans Unicode|Malgun Gothic|Marlett|Microsoft Himalaya|Microsoft JhengHei|Microsoft New Tai Lue|Microsoft PhagsPa|Microsoft Sans Serif|Microsoft Tai Le|Microsoft YaHei|Microsoft Yi Baiti|MingLiU-ExtB|Mongolian Baiti|MS Gothic|MS Outlook|MS PGothic|MS Reference Sans Serif|MS UI Gothic|MV Boli|Myanmar Text|Nirmala UI|Palatino Linotype|Segoe MDL2 Assets|Segoe Print|Segoe Script|Segoe UI|Segoe UI Emoji|Segoe UI Symbol|Segoe UI Variable|SimSun|Sitka Text|Sylfaen|Symbol|Tahoma|Times New Roman|Trebuchet MS|Verdana|Webdings|Wingdings|Yu Gothic|Agency FB|Algerian|Baskerville Old Face|Bauhaus 93|Bell MT|Berlin Sans FB|Bernard MT Condensed|Bodoni MT|Broadway|Brush Script MT|Californian FB|Castellar|Centaur|Chiller|Colonna MT|Cooper Black|Copperplate Gothic|Curlz MT|Edwardian Script ITC|Elephant|Engravers MT|Eras Bold ITC|Felix Titling|Footlight MT Light|Forte|Freestyle Script|French Script MT|Garamond|Gigi|Gill Sans MT|Goudy Old Style|Haettenschweiler|Harlow Solid Italic|Harrington|High Tower Text|Imprint MT Shadow|Informal Roman|Jokerman|Juice ITC|Kristen ITC|Kunstler Script|Magneto|Maiandra GD|Matura MT Script Capitals|Mistral|Modern No. 20|Niagara Engraved|Old English Text MT|Onyx|Parchment|Playbill|Poor Richard|Pristina|Rage Italic|Ravie|Rockwell|Script MT Bold|Showcard Gothic|Snap ITC|Stencil|Tempus Sans ITC|Tw Cen MT|Viner Hand ITC|Vivaldi|Vladimir Script|Wide Latin|American Typewriter|Andale Mono|Apple Chancery|Apple Color Emoji|Apple SD Gothic Neo|Avenir|Avenir Next|Baskerville|Big Caslon|Chalkboard|Chalkduster|Cochin|Copperplate|Didot|Futura|Geneva|Gill Sans|Helvetica|Helvetica Neue|Herculanum|Hoefler Text|Lucida Grande|Marker Felt|Menlo|Monaco|Noteworthy|Optima|Palatino|Papyrus|PingFang SC|San Francisco|SF Pro Display|SF Mono|Skia|Snell Roundhand|Trattatello|Zapfino|DejaVu Sans|DejaVu Sans Mono|DejaVu Serif|Liberation Sans|Liberation Serif|Liberation Mono|Ubuntu|Ubuntu Mono|Cantarell|Droid Sans|Droid Serif|Droid Sans Mono|Noto Sans|Noto Serif|Noto Mono|Noto Color Emoji|Roboto|Roboto Mono|Open Sans|Lato|Source Sans Pro|Source Code Pro|Fira Sans|Fira Code|Fira Mono|Inter|Montserrat|Oswald|PT Sans|Nimbus Sans|FreeSans|FreeMono|FreeSerif|Terminus|Hack|Cascadia Code|Cascadia Mono|IBM Plex Sans|IBM Plex Mono|Tinos|Arimo|Cousine|Carlito|Caladea|Gentium|Lohit Devanagari|Kacst One|Dingbats|Zapf Dingbats|Courier 10 Pitch|Bitstream Vera Sans'.split('|');
const OS_MARK = {
  Windows: ['Segoe UI', 'Calibri', 'Consolas', 'Cambria', 'Candara', 'Corbel', 'Constantia', 'Segoe UI Emoji', 'MS Gothic', 'Microsoft YaHei'],
  macOS: ['Helvetica Neue', 'Menlo', 'Monaco', 'Apple Chancery', 'Lucida Grande', 'Avenir', 'Apple Color Emoji', 'Skia', 'Zapfino', 'SF Pro Display'],
  Linux: ['DejaVu Sans', 'Liberation Sans', 'Ubuntu', 'Cantarell', 'Noto Color Emoji', 'FreeSans', 'Nimbus Sans', 'Bitstream Vera Sans', 'Tinos', 'Arimo'],
  Android: ['Droid Sans', 'Droid Serif', 'Roboto', 'Noto Color Emoji'],
};
async function modFonts(r) {
  const span = document.createElement('span');
  span.textContent = 'mmMwWLliI0O&1 giqpyQ@\u20ac\u00c5\u017b';
  span.style.cssText = 'position:absolute;left:-9999px;top:-9999px;font-size:72px;font-variant:normal;letter-spacing:normal;white-space:nowrap;visibility:hidden';
  document.body.appendChild(span);
  const bases = ['monospace', 'sans-serif', 'serif'];
  const measure = ff => { span.style.fontFamily = ff; const b = span.getBoundingClientRect(); return b.width + 'x' + b.height; };
  const baseSz = Object.fromEntries(bases.map(b => [b, measure(b)]));
  const found = [];
  for (let i = 0; i < FONTS.length; i++) {
    const f = FONTS[i];
    if (bases.some(b => measure(`'${f}',${b}`) !== baseSz[b])) found.push(f);
    if (i % 40 === 39) { r.progress(`Scanning fonts… ${Math.round((i / FONTS.length) * 100)}%`); await sleep(0); }
  }
  span.remove();
  const scores = Object.fromEntries(Object.entries(OS_MARK).map(([os, l]) => [os, l.filter(f => found.includes(f)).length]));
  const guess = Object.entries(scores).sort((a, b) => b[1] - a[1])[0];
  ctx.fontOS = guess && guess[1] >= 2 ? guess[0] : null;
  const allDetected = found.length >= FONTS.length * 0.95;
  r.row('Fonts probed', FONTS.length);
  r.row('Fonts detected', found.length, found.length > 25 ? 'warn' : found.length ? '' : 'good');
  r.row('OS guess from fonts', ctx.fontOS || 'unclear', '');
  r.list('Detected fonts', found);
  r.part('fonts', found.join('|'));
  if (allDetected) { r.find('good', 'Font probe answers are spoofed', 'Almost every font reports as installed — a font-masking extension or browser feature is active.'); r.bits('Fonts', 1, true); ctx.noise = [...(ctx.noise || []), 'fonts']; }
  else if (!found.length) { r.find('good', 'No optional fonts detectable', 'The browser restricts fonts to a safe default set.'); r.bits('Fonts', 0.5); }
  else { r.bits('Fonts', found.length > 40 ? 8 : found.length > 15 ? 6.5 : 4.5); r.find(found.length > 25 ? 'warn' : 'info', `${found.length} installed fonts can be enumerated`, 'The font list is one of the strongest passive signals; it also shows the OS and installed software such as Office or Adobe.', 'Firefox RFP/Tor Browser limit it to a standard set.'); }
}

async function modMath(r) {
  const vals = [Math.tan(-1e300), Math.sinh(1), Math.expm1(1), Math.cosh(10), Math.atanh(0.5), Math.acosh(1e10), Math.log1p(1e-10), Math.pow(Math.PI, -100), Math.cbrt(100), Math.asinh(1), Math.exp(1) ** 3, Math.sin(Math.PI * 1e10)];
  const mh = await sha256(vals.join('|'));
  let nullErr = ''; try { null.x; } catch (e) { nullErr = e.message; }
  let stackHead = ''; try { throw new Error('x'); } catch (e) { stackHead = String(e.stack || '').split('\n').slice(0, 2).join(' ⏎ ').slice(0, 80); }
  const evalLen = (eval + '').length;
  r.row('Math hash', `<code>${esc(short(mh))}</code>`, '', true);
  r.row('tan(−1e300)', String(vals[0]));
  r.row('Error message (null.x)', nullErr);
  r.row('Stack format', stackHead || '—');
  r.row('eval.toString().length', evalLen + (evalLen === 33 ? ' (V8)' : evalLen === 37 ? ' (SpiderMonkey/JSC)' : ''));
  r.row('Intl version support', safeSync(() => Intl.supportedValuesOf('timeZone').length + ' timezones') || '—');
  r.part('math', `${mh}|${nullErr}|${evalLen}`);
  r.bits('JS engine / Math', 1.5);
  ctx.mathEngine = evalLen;
  r.note('Floating-point results and error strings differ by JS engine, version and CPU architecture.');
}

/* ====================== Modules: Tracking & integrity ====================== */

function idb(op, val) {
  return new Promise(res => {
    try {
      const q = indexedDB.open('000r_checkup', 1);
      q.onupgradeneeded = () => q.result.createObjectStore('kv');
      q.onerror = () => res(null);
      q.onsuccess = () => {
        const db = q.result;
        try {
          const tx = db.transaction('kv', op === 'get' ? 'readonly' : 'readwrite'); const st = tx.objectStore('kv');
          if (op === 'get') { const g = st.get('vid'); g.onsuccess = () => { db.close(); res(g.result ?? null); }; g.onerror = () => { db.close(); res(null); }; }
          else { if (op === 'set') st.put(val, 'vid'); else st.delete('vid'); tx.oncomplete = () => { db.close(); res(true); }; tx.onerror = () => { db.close(); res(false); }; }
        } catch { try { db.close(); } catch { /* */ } res(null); }
      };
    } catch { res(null); }
  });
}
const VID = '_000r_vid';
const STORES = {
  Cookie: { get: () => document.cookie.split('; ').find(c => c.startsWith(VID + '='))?.split('=')[1] || null, set: v => { document.cookie = `${VID}=${v}; max-age=31536000; path=/; SameSite=Lax${location.protocol === 'https:' ? '; Secure' : ''}`; }, del: () => { document.cookie = `${VID}=; max-age=0; path=/`; } },
  localStorage: { get: () => localStorage.getItem(VID), set: v => localStorage.setItem(VID, v), del: () => localStorage.removeItem(VID) },
  sessionStorage: { get: () => sessionStorage.getItem(VID), set: v => sessionStorage.setItem(VID, v), del: () => sessionStorage.removeItem(VID) },
  IndexedDB: { get: () => idb('get'), set: v => idb('set', v), del: () => idb('del') },
  'window.name': { get: () => (window.name.startsWith(VID + ':') ? window.name.slice(VID.length + 1) : null), set: v => { window.name = VID + ':' + v; }, del: () => { if (window.name.startsWith(VID + ':')) window.name = ''; } },
};
async function wipeStorage() {
  for (const s of Object.values(STORES)) await safe(() => s.del());
  safeSync(() => { localStorage.removeItem('_000r_meta'); localStorage.removeItem('_000r_lastfp'); });
}

async function modStorage(r) {
  const ids = {};
  for (const [n, s] of Object.entries(STORES)) ids[n] = await safe(() => s.get(), 'ERR');
  const found = Object.entries(ids).filter(([, v]) => v && v !== 'ERR');
  const blockedStores = Object.entries(ids).filter(([, v]) => v === 'ERR').map(([n]) => n);
  const rand = () => Array.from(crypto.getRandomValues(new Uint8Array(8)), b => b.toString(16).padStart(2, '0')).join('');
  const id = found[0]?.[1] || rand();
  const returning = found.length > 0;

  const writeOK = {};
  for (const [n, s] of Object.entries(STORES)) writeOK[n] = await safe(async () => { await s.set(id); return true; }, false);

  let meta = safeSync(() => JSON.parse(localStorage.getItem('_000r_meta'))) || null;
  const nowTs = Date.now();
  if (!meta) meta = { first: nowTs, visits: 0 };
  meta.visits++; meta.last = nowTs;
  safeSync(() => localStorage.setItem('_000r_meta', JSON.stringify(meta)));

  r.row('Tracker-style visitor ID', `<code>${esc(id)}</code>`, returning ? 'warn' : '', true);
  r.row('Status', returning ? `Returning — ID recovered from ${found.length}/${Object.keys(STORES).length} stores` : 'New visitor (or storage was cleared)', returning ? 'warn' : 'good');
  Object.keys(STORES).forEach(n => r.row(n, ids[n] === 'ERR' ? 'blocked' : ids[n] ? 'ID found (survived)' : writeOK[n] ? 'empty → ID written' : 'write failed', ids[n] === 'ERR' || !writeOK[n] ? 'good' : ids[n] ? 'warn' : ''));
  r.row('Visits recorded here', meta.visits);
  r.row('First seen', new Date(meta.first).toLocaleString());

  const last = safeSync(() => localStorage.getItem('_000r_lastfp'));
  if (ctx.fpHash) {
    if (last) {
      const same = last === ctx.fpHash;
      r.row('Fingerprint vs last visit', same ? 'Identical' : 'Changed', same ? 'warn' : 'good');
      r.find(same ? 'warn' : 'good', same ? 'Fingerprint is identical to your previous visit' : 'Fingerprint changed since your previous visit', same ? 'Even with cookies cleared, a tracker could re-identify you by fingerprint alone.' : 'Randomisation, an update or a different setup changed it — harder to link visits.');
    }
    safeSync(() => localStorage.setItem('_000r_lastfp', ctx.fpHash));
  }
  if (returning) r.find('warn', 'A persistent ID survived in browser storage', `Recovered from: ${found.map(f => f[0]).join(', ')}. A supercookie would re-create the others if you cleared only one.`, 'Clear all site data, or use Container tabs / auto-delete on close.');
  else r.find('good', 'No persistent identifier found from earlier visits', 'This is the first visit or your storage is cleared on exit.');
  if (blockedStores.length) r.find('good', `Storage blocked: ${blockedStores.join(', ')}`, 'Those channels cannot be used for tracking IDs.');
  r.html('<div class="actions-row"><button class="btn secondary" data-act="wipe" type="button">Wipe stored IDs &amp; re-scan</button></div>');
  r.note('The ID above is random and only stored in your own browser to demonstrate how supercookies work. It is never transmitted.');
  const est = await safe(() => navigator.storage?.estimate());
  if (est?.usage != null) r.row('Storage in use', `${(est.usage / 1024).toFixed(1)} KiB`);
}

async function modIntegrity(r) {
  const ua = navigator.userAgent; const p = ctx.ua || parseUA(ua);
  const check = (name, ok, sev, detail) => { r.row(name, ok ? 'Consistent' : 'Suspicious', ok ? 'good' : sev); if (!ok) r.find(sev, name, detail); };

  check('Automation flag (webdriver)', navigator.webdriver !== true, 'bad', 'navigator.webdriver is true — the browser is driven by automation (Selenium/Playwright/Puppeteer).');
  check('Headless markers in UA', !/HeadlessChrome|PhantomJS|Electron|SlimerJS/i.test(ua), 'warn', 'The UA string contains a headless or embedded-browser marker.');
  const pf = navigator.platform || '';
  const platOK = !pf || p.os === 'Unknown' || (p.os === 'Windows' && /^Win/i.test(pf)) || (p.os === 'macOS' && /^Mac/i.test(pf)) || (p.os === 'Linux' && /Linux|X11/i.test(pf)) || (p.os === 'Android' && /Linux|Android/i.test(pf)) || (p.os === 'iOS' && /iPhone|iPad|iPod|Mac/i.test(pf)) || (p.os === 'ChromeOS' && /Linux|CrOS/i.test(pf));
  check('UA vs navigator.platform', platOK, 'warn', `UA says ${p.os}, platform says “${pf}”. A spoofed user agent is easy to spot this way.`);
  const uad = navigator.userAgentData;
  if (uad?.platform) { const a = uad.platform.toLowerCase().replace('chrome os', 'chromeos'); const b = p.os.toLowerCase(); check('UA vs Client-Hints platform', a === b || a.includes(b) || b.includes(a), 'warn', `UA says ${p.os}, Client Hints say ${uad.platform}.`); }
  check('Mobile UA vs touch hardware', !(p.mobile && !navigator.maxTouchPoints), 'warn', 'A mobile user agent but no touch points — typical of a spoofed mobile UA.');
  check('Chromium UA has window.chrome', !(p.engine === 'Blink' && p.name !== 'Brave' && !window.chrome), 'warn', 'A Chromium user agent without the window.chrome object — typical of headless or spoofed environments.');
  check('Window dimensions', !(outerWidth === 0 && outerHeight === 0), 'warn', 'outerWidth/outerHeight are zero — a headless-browser trait.');
  check('Viewport fits in screen', innerWidth <= screen.width + 20 || window.visualViewport?.scale > 1, 'warn', 'The viewport is larger than the screen — inconsistent with real hardware.');
  const nP = ctx.perms?.notifications;
  if (nP && typeof Notification !== 'undefined') check('Notification permission coherence', !(Notification.permission === 'denied' && nP === 'prompt'), 'warn', 'Notification.permission disagrees with the Permissions API — a classic headless-Chrome tell.');
  if (ctx.webglRenderer) check('GPU is hardware-accelerated', !/SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(ctx.webglRenderer), 'info', `Renderer “${ctx.webglRenderer}” is a software rasteriser — typical of VMs and headless servers.`);
  if (ctx.fontOS && p.os !== 'Unknown') check('Installed fonts match claimed OS', ctx.fontOS === p.os || (p.os === 'Android' && ctx.fontOS === 'Linux') || (p.os === 'ChromeOS' && ctx.fontOS === 'Linux'), 'warn', `Fonts look like ${ctx.fontOS} but the UA claims ${p.os}.`);

  const geo = (await safe(() => getIP()))?.geo;
  if (geo) {
    const brOff = -new Date().getTimezoneOffset();
    if (geo.offsetMin != null) check('Browser timezone vs IP location', geo.offsetMin === brOff, 'warn', `Browser: ${Intl.DateTimeFormat().resolvedOptions().timeZone} (UTC${brOff >= 0 ? '+' : ''}${brOff / 60}) · IP: ${geo.tz || '?'} (UTC${geo.offsetMin >= 0 ? '+' : ''}${geo.offsetMin / 60}). Sites use this gap to detect VPNs and proxies.`);
    else if (geo.tz) check('Browser timezone vs IP location', geo.tz === Intl.DateTimeFormat().resolvedOptions().timeZone, 'warn', `Browser says ${Intl.DateTimeFormat().resolvedOptions().timeZone}, IP says ${geo.tz}.`);
    const lr = (navigator.language || '').split('-')[1]?.toUpperCase();
    if (lr && geo.cc) { const ok = lr === geo.cc.toUpperCase(); r.row('Language region vs IP country', `${lr} vs ${geo.cc.toUpperCase()}`, ok ? 'good' : 'info'); if (!ok) r.find('info', `Language region (${lr}) differs from IP country (${geo.cc.toUpperCase()})`, 'Not unusual (travel, expats) but another consistency signal fraud systems use.'); }
  }

  const natives = [
    ['navigator.permissions.query', () => navigator.permissions?.query],
    ['HTMLCanvasElement.toDataURL', () => HTMLCanvasElement.prototype.toDataURL],
    ['CanvasRenderingContext2D.getImageData', () => CanvasRenderingContext2D.prototype.getImageData],
    ['WebGLRenderingContext.getParameter', () => window.WebGLRenderingContext?.prototype.getParameter],
    ['AudioBuffer.getChannelData', () => window.AudioBuffer?.prototype.getChannelData],
    ['Date.getTimezoneOffset', () => Date.prototype.getTimezoneOffset],
    ['Intl.DateTimeFormat.resolvedOptions', () => Intl.DateTimeFormat.prototype.resolvedOptions],
    ['navigator.userAgent getter', () => Object.getOwnPropertyDescriptor(Navigator.prototype, 'userAgent')?.get],
    ['navigator.hardwareConcurrency getter', () => Object.getOwnPropertyDescriptor(Navigator.prototype, 'hardwareConcurrency')?.get],
    ['screen.width getter', () => Object.getOwnPropertyDescriptor(Screen.prototype, 'width')?.get],
    ['Element.getBoundingClientRect', () => Element.prototype.getBoundingClientRect],
  ];
  const isNative = f => typeof f === 'function' && /\{\s*\[native code\]\s*\}/.test(Function.prototype.toString.call(f));
  const tampered = natives.filter(([, g]) => { const f = safeSync(g); return f != null && !isNative(f); }).map(([n]) => n);
  r.row('Native functions tampered', tampered.length ? tampered.join(', ') : 'none', tampered.length ? 'warn' : 'good');
  if (tampered.length) r.find('warn', 'Overridden browser functions detected', `${tampered.join(', ')} are not native code. A script or extension is patching browser APIs — sites can detect the patch itself and treat it as a signal.`);

  const noise = [...new Set(ctx.noise || [])];
  r.row('Fingerprint randomisation', noise.length ? noise.join(', ') : 'none detected', noise.length ? 'good' : 'info');
  if (noise.length) r.find('good', `Fingerprint randomisation active (${noise.join(', ')})`, 'Brave farbling, Firefox RFP or an extension changes these values between sessions.');
  if (p.name === 'Firefox' && Intl.DateTimeFormat().resolvedOptions().timeZone === 'UTC' && navigator.hardwareConcurrency === 2) r.find('good', 'Resist-fingerprinting profile likely (Tor Browser / Firefox RFP)', 'UTC timezone and a fixed core count are standard anti-fingerprinting normalisations.');
  r.note('Checks compare what the browser says about itself in different places; anti-detect tools and spoofing extensions usually leave contradictions.');
}

/* ====================== Registry ====================== */

const SECTIONS = ['network', 'browser', 'device', 'fp', 'tracking'];
const MODULES = [
  { id: 'ip', sec: 'network', title: 'IP address & geolocation', desc: 'What every website sees before any script runs.', ext: true, run: modIP },
  { id: 'webrtc', sec: 'network', title: 'WebRTC leak test', desc: 'Can scripts learn your real or local address behind a VPN?', run: modWebRTC },
  { id: 'portscan', sec: 'network', title: 'Local port scan', desc: 'Active check: which localhost services can a webpage probe?', run: modPortScan },
  { id: 'dns', sec: 'network', title: 'DNS leak test', desc: 'Which resolvers answer for random hostnames.', ext: true, run: modDNS },
  { id: 'tls', sec: 'network', title: 'TLS & transport', desc: 'Protocol, key exchange, SNI encryption and WARP.', run: modTLS },
  { id: 'trace', sec: 'network', title: 'Cloudflare trace', desc: 'What Cloudflare\'s edge sees: data center, TLS, WARP and clock.', ext: true, run: modTrace },
  { id: 'tlsfp', sec: 'network', title: 'TLS & HTTP/2 fingerprint', desc: 'JA3, JA4 and the HTTP/2 hash that servers compute from your handshake.', ext: true, run: modTLSFP },
  { id: 'headers', sec: 'network', title: 'HTTP request headers', desc: 'Headers as received by a remote server.', ext: true, run: modHeaders },
  { id: 'browser', sec: 'browser', title: 'Browser & engine', desc: 'Navigator properties scripts can read freely.', run: modBrowser },
  { id: 'hints', sec: 'browser', title: 'Client Hints (UA-CH)', desc: 'Structured, high-entropy replacement for the UA string.', run: modHints },
  { id: 'privacy', sec: 'browser', title: 'Privacy signals & blockers', desc: 'GPC, DNT and tracker-blocking effectiveness.', run: modPrivacy },
  { id: 'caps', sec: 'browser', title: 'Web APIs & features', desc: 'Which platform features this browser exposes.', run: modCaps },
  { id: 'env', sec: 'browser', title: 'JS environment', desc: 'Navigator and window surface, injected globals, automation traces.', run: modEnv },
  { id: 'perms', sec: 'browser', title: 'Permissions', desc: 'Granted / denied states queried without prompting.', run: modPerms },
  { id: 'device', sec: 'device', title: 'Hardware & sensors', desc: 'CPU, memory, input devices, battery and network.', run: modDevice },
  { id: 'screen', sec: 'device', title: 'Screen, display & preferences', desc: 'Resolution, pixel ratio, gamut and media-query preferences.', run: modScreen },
  { id: 'geo', sec: 'device', title: 'Geolocation API', desc: 'Precise position on request, compared with IP geolocation.', run: modGeo },
  { id: 'locale', sec: 'device', title: 'Language, locale & time', desc: 'Timezone and Intl settings used to spot VPNs and group users.', run: modLocale },
  { id: 'media', sec: 'device', title: 'Media devices & codecs', desc: 'Codec support, device counts and installed speech voices.', run: modMedia },
  { id: 'canvas', sec: 'fp', title: 'Canvas fingerprint', desc: 'Text, emoji and shapes rendered by your GPU/OS font stack.', run: modCanvas },
  { id: 'webgl', sec: 'fp', title: 'WebGL fingerprint', desc: 'GPU model, driver limits and rendered pixels.', run: modWebGL },
  { id: 'webgpu', sec: 'fp', title: 'WebGPU adapter', desc: 'Next-generation GPU API with its own identifiers.', run: modWebGPU },
  { id: 'audio', sec: 'fp', title: 'Audio fingerprint', desc: 'Signal-processing differences in the audio stack.', run: modAudio },
  { id: 'fonts', sec: 'fp', title: 'Font enumeration', desc: 'Which of ~280 common fonts are installed.', run: modFonts, timeout: 40000 },
  { id: 'math', sec: 'fp', title: 'JS engine & math', desc: 'Floating-point quirks and error strings of the JS engine.', run: modMath },
  { id: 'storage', sec: 'tracking', title: 'Persistent identifiers', desc: 'Supercookie demo: does an ID survive in multiple stores?', run: modStorage, after: true },
  { id: 'integrity', sec: 'tracking', title: 'Automation & consistency', desc: 'Contradictions that reveal spoofing, bots or VPNs.', run: modIntegrity, after: true },
];
const MOD = Object.fromEntries(MODULES.map(m => [m.id, m]));
const BADGE = { bad: 'Threat', warn: 'Exposed', info: 'Info', good: 'Protected' };
const SEV_ORDER = { bad: 0, warn: 1, info: 2, good: 3 };

/* ====================== Rendering ====================== */

function buildCards() {
  SECTIONS.forEach(s => { const g = $('#grid-' + s); if (g) g.innerHTML = ''; });
  MODULES.forEach((m, i) => {
    const el = document.createElement('article');
    el.className = 'card'; el.id = 'm-' + m.id; el.style.animationDelay = (i % 6) * 40 + 'ms';
    el.innerHTML = `<header><h3>${esc(m.title)}</h3><span class="badge run">…</span></header><p class="desc">${esc(m.desc)}</p><div class="body"></div>`;
    $('#grid-' + m.sec).appendChild(el);
  });
}
function setLoading(id) {
  const el = $('#m-' + id); if (!el) return;
  const b = $('.badge', el); b.className = 'badge run'; b.textContent = '…';
  $('.body', el).innerHTML = '<div class="loading"><i class="spin"></i><span>Running…</span></div>';
}
const rowHTML = x => `<div class="row${x.s ? ' s-' + x.s : ''}"><span class="k">${esc(x.k)}</span><span class="v">${x.raw ? x.v : esc(x.v)}</span></div>`;
function renderCard(m) {
  const el = $('#m-' + m.id); const o = ctx.modules[m.id]; if (!el || !o) return;
  const rows = o.rows.map(rowHTML).join('');
  const notes = o.notes.map(n => `<p class="note">${esc(n)}</p>`).join('');
  const body = $('.body', el);
  body.innerHTML = rows + o.html.join('') + notes;
  o.nodes.forEach(n => body.appendChild(n));
  const fs = ctx.findings.filter(f => f.mod === m.id);
  const worst = fs.sort((a, b) => SEV_ORDER[a.sev] - SEV_ORDER[b.sev])[0]?.sev;
  const b = $('.badge', el); b.className = 'badge ' + (worst || 'info'); b.textContent = worst ? BADGE[worst] : 'Info';
}

let doneCount = 0;
function updateProgress() { const el = $('#status-line'); if (el && running) el.innerHTML = `<i class="spin"></i> Scanning… ${doneCount}/${MODULES.length} modules`; }

async function runModule(m) {
  const r = makeBuilder(m.id);
  setLoading(m.id);
  try {
    if (m.ext && !CFG.external) r.row('Status', 'Skipped — external lookups are turned off', 'info');
    else await withTimeout(m.run(r), m.timeout || CFG.moduleTimeout);
  } catch (e) {
    r.row('Notice', e?.message || String(e), 'warn');
  }
  ctx.modules[m.id] = r.o;
  renderCard(m);
  doneCount++; updateProgress();
}

/* ====================== Final analysis ====================== */

async function computeFingerprint() {
  const P = ctx.parts;
  const canon = JSON.stringify(Object.keys(P).sort().map(k => [k, P[k]]));
  ctx.fpHash = await sha256(canon);
}

function fmtCount(n) { return n >= 1e9 ? (n / 1e9).toFixed(1) + ' billion' : n >= 1e6 ? (n / 1e6).toFixed(1) + ' million' : n >= 1e3 ? Math.round(n / 1e3) + ',000' : Math.round(n); }

function finalize() {
  const f = ctx.findings; const n = s => f.filter(x => x.sev === s).length;
  // attributes are correlated, so later contributions are discounted (sorted, geometric decay)
  const bits = Object.values(ctx.entropy).sort((a, b) => b - a).reduce((a, b, i) => a + b * Math.pow(0.88, i), 0);
  let warnPenalty = Math.min(n('warn') * 3.5, 36);
  let score = 100 - n('bad') * 11 - warnPenalty - Math.max(0, bits - 18) * 0.7;
  score = Math.max(0, Math.min(100, Math.round(score)));
  ctx.score = score; ctx.bits = bits;
  const tier = score >= 80 ? 'strong' : score >= 60 ? 'fair' : score >= 40 ? 'weak' : 'exposed';
  const verdict = { strong: 'Strong protection', fair: 'Moderate protection', weak: 'Weak protection', exposed: 'Exposed' }[tier];
  const sub = {
    strong: 'Little leaks, and the fingerprint is hard to tie to you.',
    fair: 'Some signals leak, but several protections work. The warnings below show what is left.',
    weak: 'Trackers can recognise you fairly reliably. Start with the threats and warnings below.',
    exposed: 'Connection and browser reveal a lot; sites can identify and follow you without effort.',
  }[tier];

  const ring = $('#ring'); ring.dataset.tier = tier;
  $('#ring-arc').style.strokeDashoffset = 326.73 * (1 - score / 100);
  $('#score').textContent = score;
  $('#verdict').textContent = verdict; $('#verdict-sub').textContent = sub;
  $('#status-line').innerHTML = 'Scan complete';
  $('#counts').hidden = false;
  $('#c-bad').textContent = n('bad'); $('#c-warn').textContent = n('warn'); $('#c-info').textContent = n('info'); $('#c-good').textContent = n('good');

  const ipd = ctx.once.ipdata ? ctx.once.ipdata : null;
  Promise.resolve(ipd).then(d => {
    $('#st-ip').textContent = d?.primary || (CFG.external ? 'unavailable' : 'lookups off');
    const g = d?.geo; $('#st-loc').textContent = g ? [g.city, g.country].filter(Boolean).join(', ') + (g.org ? ' · ' + g.org : '') : '\u00a0';
  });
  $('#st-fp').textContent = short(ctx.fpHash);
  $('#st-bits').textContent = bits.toFixed(1) + ' bits';
  $('#st-bits-sub').textContent = bits >= 33 ? 'Probably unique among web users' : `≈ 1 in ${fmtCount(Math.pow(2, bits))} browsers`;
  const p = ctx.ua || parseUA();
  $('#st-browser').textContent = `${p.name} ${(p.ver || '').split('.')[0]}`.trim();
  $('#st-os').textContent = `${p.os} ${p.osVer}`.trim();

  renderFindings(); renderEntropy();
  MODULES.forEach(renderCard);
}

let activeFilter = 'all';
function renderFindings() {
  const list = $('#finding-list');
  const fs = [...ctx.findings].sort((a, b) => SEV_ORDER[a.sev] - SEV_ORDER[b.sev]);
  const shown = fs.filter(x => activeFilter === 'all' || x.sev === activeFilter);
  if (!shown.length) { list.innerHTML = '<p class="muted" style="padding:14px 20px;margin:0">Nothing in this category.</p>'; return; }
  list.innerHTML = shown.map(x => `
    <div class="finding ${x.sev}">
      <i class="dot"></i>
      <div><h4>${esc(x.title)}</h4>${x.detail ? `<p>${esc(x.detail)}</p>` : ''}${x.tip ? `<p class="tip">${esc(x.tip)}</p>` : ''}</div>
      <a class="mod" href="#m-${esc(x.mod)}">${esc(MOD[x.mod]?.title.split(' ')[0] || x.mod)}</a>
    </div>`).join('');
}
function renderEntropy() {
  const e = Object.entries(ctx.entropy).sort((a, b) => b[1] - a[1]);
  const max = Math.max(...e.map(x => x[1]), 1);
  $('#entropy').innerHTML = e.map(([k, v]) => `<div class="bar"><span title="${esc(k)}">${esc(k)}</span><span class="meter"><i class="${ctx.randomized[k] ? 'rand' : ''}" style="width:${(v / max) * 100}%"></i></span><b>${v.toFixed(1)}</b></div>`).join('') +
    (Object.keys(ctx.randomized).length ? '<p class="fine">Hatched bars: randomised by your browser, so they no longer identify you reliably.</p>' : '');
}

/* ====================== Orchestration ====================== */

let running = false;
async function start() {
  if (running) return; running = true;
  portScanToken++;
  document.querySelectorAll('[data-act="rerun"]').forEach(b => (b.disabled = true));
  resetCtx(); doneCount = 0; buildCards();
  const ring = $('#ring'); ring.dataset.tier = 'pending'; $('#score').textContent = '—';
  $('#verdict').textContent = 'Checking what your browser reveals';
  $('#verdict-sub').textContent = 'Everything below is collected the same way a tracking script would — all analysis stays in your browser.';
  $('#counts').hidden = true; $('#st-ip').textContent = '—'; $('#st-loc').textContent = '\u00a0'; $('#st-fp').textContent = '—'; $('#st-bits').textContent = '—'; $('#st-bits-sub').textContent = '\u00a0'; $('#st-browser').textContent = '—'; $('#st-os').textContent = '\u00a0';
  $('#finding-list').innerHTML = '<p class="muted" style="padding:14px 20px;margin:0">Waiting for scan results…</p>';
  $('#entropy').innerHTML = '<p class="muted">Waiting for scan results…</p>';
  updateProgress();
  try {
    await Promise.allSettled(MODULES.filter(m => !m.after).map(runModule));
    await computeFingerprint();
    for (const m of MODULES.filter(m => m.after)) await runModule(m);
    finalize();
  } catch (e) {
    console.error(e); $('#status-line').textContent = 'Scan finished with errors';
  } finally {
    running = false;
    document.querySelectorAll('[data-act="rerun"]').forEach(b => (b.disabled = false));
  }
}

function toast(msg) { const t = $('#toast'); t.textContent = msg; t.classList.add('show'); clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove('show'), 2400); }

function exportReport() {
  const modules = {};
  MODULES.forEach(m => { const o = ctx.modules[m.id]; if (o) modules[m.id] = { title: m.title, data: Object.fromEntries(o.rows.map(x => [x.k, String(x.raw ? x.v.replace(/<[^>]+>/g, '') : x.v)])) }; });
  const report = { generated: new Date().toISOString(), version: 2, privacyScore: ctx.score, fingerprintSha256: ctx.fpHash, estimatedEntropyBits: ctx.bits, entropyBreakdown: ctx.entropy, findings: ctx.findings, modules };
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }));
  a.download = `fingerprint-report-${Date.now()}.json`; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

async function copyText(t) {
  try { await navigator.clipboard.writeText(t); return true; } catch {
    const ta = document.createElement('textarea'); ta.value = t; ta.style.cssText = 'position:fixed;opacity:0'; document.body.appendChild(ta); ta.select();
    const ok = document.execCommand('copy'); ta.remove(); return ok;
  }
}

document.addEventListener('click', async e => {
  const f = e.target.closest('[data-filter]');
  if (f) { activeFilter = f.dataset.filter; $$('#filters .chip').forEach(c => c.classList.toggle('on', c === f)); if (ctx.score != null) renderFindings(); return; }
  const a = e.target.closest('[data-act]'); if (!a) return;
  const act = a.dataset.act;
  if (act === 'rerun') start();
  else if (act === 'export') { if (ctx.score == null) toast('Wait for the scan to finish'); else exportReport(); }
  else if (act === 'copy-fp') { if (!ctx.fpHash) return toast('Fingerprint not ready yet'); toast((await copyText(ctx.fpHash)) ? 'Fingerprint SHA-256 copied' : 'Copy failed'); }
  else if (act === 'geo') runGeo();
  else if (act === 'portscan') runPortProbe();
  else if (act === 'wipe') { await wipeStorage(); toast('Stored IDs wiped — re-scanning'); start(); }
});

function init() {
  const tg = $('#ext-toggle'); tg.checked = CFG.external;
  tg.addEventListener('change', () => { CFG.external = tg.checked; safeSync(() => localStorage.setItem('000r_ext', CFG.external ? '1' : '0')); start(); });

  const links = $$('#nav a'); const map = new Map(links.map(a => [a.getAttribute('href').slice(1), a]));
  const io = new IntersectionObserver(es => es.forEach(en => { if (en.isIntersecting) { links.forEach(l => l.classList.remove('on')); map.get(en.target.id)?.classList.add('on'); } }), { rootMargin: '-35% 0px -60% 0px' });
  map.forEach((_, id) => { const s = document.getElementById(id); if (s) io.observe(s); });

  start();
}

if (document.readyState === 'loading') window.addEventListener('DOMContentLoaded', init, { once: true });
else init();
})();
