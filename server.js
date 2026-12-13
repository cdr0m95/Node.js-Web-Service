'use strict';
// ===== CORS Proxy v3 (Icecast-ready) สำหรับ Render Web Service (Node.js) =====
// วิธีเรียก:
//   https://ชื่อบริการ.onrender.com/?url=http://radio.example.com:8000/live.mp3      ← สตรีม Icecast
//   https://ชื่อบริการ.onrender.com/meta?url=http://radio.example.com:8000/live.mp3  ← ชื่อเพลง (ICY metadata) เป็น JSON
//   https://ชื่อบริการ.onrender.com/?url=https://example.com/page                    ← proxy ทั่วไป
//   https://ชื่อบริการ.onrender.com/check?url=http://host:8000/live                  ← วินิจฉัยว่าติดที่ DNS / TCP / HTTP
//   https://ชื่อบริการ.onrender.com/healthz                                          ← health check ของ Render
//
// ตั้งค่าผ่าน Environment Variables (ดูรายละเอียดใน README หรือส่วน CONFIG ด้านล่าง)

const http = require('node:http');
const https = require('node:https');
const dns = require('node:dns');
const net = require('node:net');
const { pipeline, PassThrough } = require('node:stream');
const cheerio = require('cheerio');

// ===== CONFIG (อ่านจาก Environment Variables) =====
const list = v => (v ? v.split(',').map(s => s.trim()).filter(Boolean) : null);
const bool = (v, d) => (v === undefined || v === '' ? d : /^(1|true|yes|on)$/i.test(v));
const num = (v, d) => (Number.isFinite(Number(v)) && v !== undefined && v !== '' ? Number(v) : d);

const PORT = num(process.env.PORT, 3000);

// จำกัดโดเมนปลายทาง เช่น ALLOWED_HOSTS=.example.com,radio.mysite.net (ว่าง = ทุกโดเมน)
const ALLOWED_HOSTS = list(process.env.ALLOWED_HOSTS);
// จำกัดเว็บที่เรียกใช้ proxy ได้ เช่น ALLOWED_ORIGINS=https://myradio.com (ว่าง = ทุกเว็บ)
const ALLOWED_ORIGINS = list(process.env.ALLOWED_ORIGINS);
// URL สาธารณะของบริการ (Render ตั้ง RENDER_EXTERNAL_URL ให้อัตโนมัติ)
const PUBLIC_URL = process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || '';

const ALLOWED_METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'];

// timeout นับเฉพาะช่วงรอ header แรกจากต้นทาง (สตรีมวิทยุจะไม่ถูกตัด)
const FETCH_TIMEOUT_MS = num(process.env.FETCH_TIMEOUT_MS, 20000);
const MAX_REDIRECTS = 5;
const MAX_REWRITE_BYTES = 10 * 1024 * 1024; // HTML/CSS/playlist ที่ใหญ่กว่านี้จะไม่ถูกเขียนใหม่

const REWRITE_HTML = bool(process.env.REWRITE_HTML, true);
const REWRITE_CSS = bool(process.env.REWRITE_CSS, true);
const REWRITE_M3U8 = bool(process.env.REWRITE_M3U8, true);
const REWRITE_PLAYLIST = bool(process.env.REWRITE_PLAYLIST, true);
// true = segment HLS วิ่งผ่าน proxy ด้วย (กิน bandwidth ของ Render มาก)
const PROXY_SEGMENTS = bool(process.env.PROXY_SEGMENTS, true);
// บังคับเชื่อมต่อด้วย IPv4 เท่านั้น (แก้กรณีโดเมนมี AAAA แต่ผู้ให้บริการโฮสต์ออก IPv6 ไม่ได้ ทำให้ค้างจน timeout)
const FORCE_IPV4 = bool(process.env.FORCE_IPV4, false);
// สำหรับทดสอบในเครื่องเท่านั้น: อนุญาต localhost/IP ภายใน (ห้ามเปิดบน Render!)
const ALLOW_PRIVATE_HOSTS = bool(process.env.ALLOW_PRIVATE_HOSTS, false);

const DEFAULT_AUDIO_TYPE = 'audio/mpeg';
const META_MAX_BYTES = 256 * 1024;
const META_TIMEOUT_MS = 10000;

const DEFAULT_USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36';

const EXPOSE_HEADERS = [
  'Content-Type', 'Content-Length', 'Content-Range', 'Accept-Ranges',
  'icy-name', 'icy-genre', 'icy-url', 'icy-br', 'icy-description',
  'icy-metaint', 'icy-pub', 'icy-sr', 'icy-channels', 'icy-notice1', 'icy-notice2',
  'ice-audio-info', 'Server',
].join(', ');

// header ฝั่ง request ที่ไม่ส่งต่อไปยังต้นทาง
const DROP_REQUEST_HEADERS = new Set([
  'host', 'origin', 'referer', 'cookie', 'connection', 'keep-alive',
  'transfer-encoding', 'upgrade', 'te', 'trailer', 'proxy-authorization', 'proxy-connection',
  'forwarded', 'via', 'true-client-ip', 'x-real-ip', 'x-request-id', 'rndr-id',
  'accept-encoding', // บังคับ identity เพื่อให้ stream ได้ทันทีและเขียนข้อความใหม่ได้
]);

// header ฝั่ง response ที่ไม่ส่งกลับไปหาเบราว์เซอร์
const DROP_RESPONSE_HEADERS = new Set([
  'set-cookie', 'content-security-policy', 'content-security-policy-report-only',
  'x-frame-options', 'referrer-policy', 'connection', 'keep-alive',
  'transfer-encoding', 'upgrade', 'te', 'trailer', 'proxy-authenticate',
]);

// ---------- CORS / error ----------
function cors(req) {
  const origin = req.headers.origin;
  const allowOrigin =
    !ALLOWED_ORIGINS ? '*' :
    (origin && ALLOWED_ORIGINS.includes(origin)) ? origin : 'null';

  return {
    'access-control-allow-origin': allowOrigin,
    'access-control-allow-methods': ALLOWED_METHODS.join(', ') + ', OPTIONS',
    'access-control-allow-headers': req.headers['access-control-request-headers'] || '*',
    'access-control-expose-headers': EXPOSE_HEADERS,
    'access-control-max-age': '86400',
    vary: 'Origin',
  };
}

function sendError(req, res, status, message) {
  if (res.headersSent) { res.destroy(); return; }
  res.writeHead(status, { ...cors(req), 'content-type': 'text/plain; charset=utf-8' });
  res.end(message);
}

function sendJson(req, res, data, status = 200) {
  res.writeHead(status, {
    ...cors(req),
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  res.end(JSON.stringify(data));
}

// ---------- ตรวจปลายทาง ----------
function isHostAllowed(hostname) {
  if (!ALLOWED_HOSTS) return true;
  return ALLOWED_HOSTS.some(rule =>
    rule.startsWith('.')
      ? hostname === rule.slice(1) || hostname.endsWith(rule)
      : hostname === rule
  );
}

function isPrivateIp(ip) {
  ip = String(ip).toLowerCase();
  if (ip.startsWith('::ffff:') && net.isIP(ip.slice(7)) === 4) ip = ip.slice(7);
  const f = net.isIP(ip);
  if (f === 4) {
    const [a, b] = ip.split('.').map(Number);
    return (
      a === 0 || a === 10 || a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||   // CGNAT
      (a === 169 && b === 254) ||              // link-local / cloud metadata
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      a >= 224                                 // multicast / reserved
    );
  }
  if (f === 6) {
    return ip === '::1' || ip === '::' || /^f[cd]/.test(ip) || /^fe[89ab]/.test(ip);
  }
  return false;
}

function isPrivateHost(hostname) {
  if (ALLOW_PRIVATE_HOSTS) return false;
  const h = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) return true;
  return net.isIP(h) ? isPrivateIp(h) : false;
}

// กัน DNS rebinding / โดเมนที่ชี้เข้า IP ภายใน: ตรวจ IP จริงตอน resolve
function safeLookup(hostname, options, cb) {
  dns.lookup(hostname, options, (err, address, family) => {
    if (err) return cb(err);
    const addrs = Array.isArray(address) ? address : [{ address, family }];
    if (!ALLOW_PRIVATE_HOSTS && addrs.some(a => isPrivateIp(a.address))) {
      return cb(new Error('Private addresses are not allowed'));
    }
    cb(null, address, family);
  });
}

// คืนข้อความ error ถ้าไม่ผ่าน, null ถ้าผ่าน
function checkTarget(u) {
  if (!['http:', 'https:'].includes(u.protocol)) return 'Only http/https allowed';
  if (isPrivateHost(u.hostname)) return 'Private addresses are not allowed';
  if (!isHostAllowed(u.hostname)) return 'Target host not allowed: ' + u.hostname;
  return null;
}

function validateTarget(req, raw) {
  if (!raw) return { status: 400, message: 'Missing target URL. Usage: /?url=http://host:8000/stream' };
  let target;
  try { target = new URL(raw); } catch { return { status: 400, message: 'Invalid URL' }; }
  const err = checkTarget(target);
  if (err) return { status: err.startsWith('Only') ? 400 : 403, message: err };
  if (target.host === req.headers.host) return { status: 400, message: 'Cannot proxy this service itself' };
  return { target };
}

// ดึง URL ปลายทางแบบระบุตรงๆ จาก /?url=... หรือ /https://...
function explicitTarget(u) {
  let raw = null;
  if (u.pathname === '/') {
    if (u.search.startsWith('?url=')) {
      raw = u.search.slice(5);
    } else {
      const i = u.search.indexOf('&url=');
      if (i !== -1) raw = u.search.slice(i + 5);
    }
    if (raw && /^https?%3A/i.test(raw)) {
      try { raw = decodeURIComponent(raw); } catch {}
    }
  } else if (/^\/https?:\/+/i.test(u.pathname)) {
    raw = (u.pathname.slice(1) + u.search).replace(/^(https?:)\/+/i, '$1//');
  }
  return raw;
}

// ถ้าไม่ได้ระบุ url มาตรงๆ ให้ดูจาก Referer ว่าหน้าที่เรียกมาเป็นเว็บไหน
function resolveTarget(req, u) {
  const direct = explicitTarget(u);
  if (direct) return direct;
  const ref = req.headers.referer;
  if (ref) {
    try {
      const r = new URL(ref);
      if (r.host === req.headers.host) {
        const base = explicitTarget(r);
        if (base) return new URL(u.pathname + u.search, base).toString();
      }
    } catch {}
  }
  return null;
}

function getPublicOrigin(req) {
  if (PUBLIC_URL) return PUBLIC_URL.replace(/\/+$/, '');
  const proto = String(req.headers['x-forwarded-proto'] || 'http').split(',')[0].trim();
  return `${proto}://${req.headers.host}`;
}

// ---------- ตัวช่วยตรวจชนิดไฟล์ ----------
function isAudioType(ct) {
  // playlist (.m3u/.pls) ไม่ใช่สตรีมเสียง ต้องเข้าขั้นตอนเขียนลิงก์ใหม่
  if (/mpegurl|scpls/.test(ct)) return false;
  return ct.startsWith('audio/') || ct.includes('application/ogg') || ct.includes('video/ogg');
}

function looksLikeAudioStream(pathname) {
  return (
    /\.(mp3|aac|aacp|ogg|oga|opus|flac)$/i.test(pathname) ||
    // mount ของ Icecast มักไม่มีนามสกุล เช่น /live /stream
    (/^\/[\w-]+\/?$/.test(pathname) && !/\.(html?|php|css|js|json|xml|txt)$/i.test(pathname))
  );
}

// ---------- ตัวช่วยเขียนลิงก์ใหม่ ----------
function proxify(value, base, origin) {
  const v = (value || '').trim();
  if (!v || v.startsWith('#') || /^(javascript|mailto|tel|data|blob|about):/i.test(v)) return value;
  try {
    const abs = new URL(v, base);
    if (abs.protocol !== 'http:' && abs.protocol !== 'https:') return value;
    return origin + '/?url=' + encodeURIComponent(abs.toString());
  } catch {
    return value;
  }
}

function rewriteCss(css, base, origin) {
  return css
    .replace(/url\(\s*(['"]?)([^'")]+)\1\s*\)/gi, (m, q, u) => `url(${q}${proxify(u, base, origin)}${q})`)
    .replace(/@import\s+(['"])([^'"]+)\1/gi, (m, q, u) => `@import ${q}${proxify(u, base, origin)}${q}`);
}

// HLS (.m3u8) และ m3u ธรรมดา (รายการสตรีม Icecast)
function rewriteM3u8(text, base, origin) {
  const isHls = /#EXT-X-/.test(text);
  const toProxy = (u, force) => {
    try {
      const abs = new URL(u, base).toString();
      const isPlaylist = /\.m3u8?(\?|#|$)/i.test(abs);
      if (isHls && !force && !PROXY_SEGMENTS && !isPlaylist) return abs; // segment ดึงตรง
      return origin + '/?url=' + encodeURIComponent(abs);
    } catch {
      return u;
    }
  };
  return text
    .split(/\r?\n/)
    .map(line => {
      const t = line.trim();
      if (!t) return line;
      if (t.startsWith('#')) return line.replace(/URI="([^"]+)"/g, (m, u) => `URI="${toProxy(u, true)}"`);
      return toProxy(t, false);
    })
    .join('\n');
}

// .pls → File1=http://host:8000/live.mp3
function rewritePls(text, base, origin) {
  return text.replace(/^(\s*File\d+\s*=\s*)(.+?)\s*$/gim, (m, prefix, u) => prefix + proxify(u, base, origin));
}

const ATTR_RULES = [
  ['a', 'href'], ['area', 'href'], ['link', 'href'],
  ['script', 'src'], ['img', 'src'], ['iframe', 'src'], ['frame', 'src'],
  ['source', 'src'], ['video', 'src'], ['audio', 'src'], ['track', 'src'],
  ['embed', 'src'], ['input', 'src'],
  ['video', 'poster'], ['form', 'action'], ['object', 'data'],
];

// ใช้ cheerio แทน HTMLRewriter ของ Cloudflare
function rewriteHtml(html, base, origin) {
  const $ = cheerio.load(html);
  let cur = base;

  // <base href> : จดไว้คำนวณลิงก์ แล้วลบทิ้ง
  const baseHref = $('base[href]').first().attr('href');
  if (baseHref) { try { cur = new URL(baseHref, cur).toString(); } catch {} }
  $('base').remove();

  const prox = v => proxify(v, cur, origin);

  for (const [tag, attr] of ATTR_RULES) {
    $(`${tag}[${attr}]`).each((_, el) => {
      const v = $(el).attr(attr);
      if (v) $(el).attr(attr, prox(v));
    });
  }

  $('img[srcset], source[srcset]').each((_, el) => {
    const v = $(el).attr('srcset');
    if (!v) return;
    const out = v.split(',').map(part => {
      const bits = part.trim().split(/\s+/);
      if (bits[0]) bits[0] = prox(bits[0]);
      return bits.join(' ');
    });
    $(el).attr('srcset', out.join(', '));
  });

  $('[style]').each((_, el) => {
    const v = $(el).attr('style');
    if (v && /url\(/i.test(v)) $(el).attr('style', rewriteCss(v, cur, origin));
  });

  $('style').each((_, el) => {
    const t = $(el).html();
    if (t) $(el).html(rewriteCss(t, cur, origin));
  });

  // integrity จะไม่ตรงเมื่อไฟล์ถูกเขียนใหม่
  $('[integrity]').removeAttr('integrity');

  // เราส่งกลับเป็น UTF-8 เสมอ → ลบ meta charset เดิมแล้วใส่ใหม่ (สำคัญกับเว็บไทยเก่าที่เป็น TIS-620)
  $('meta[charset]').remove();
  $('meta[http-equiv]').filter((_, el) => /content-type/i.test($(el).attr('http-equiv') || '')).remove();
  $('head').prepend('<meta charset="utf-8">');

  return $.html();
}

// ---------- อ่าน/ถอดรหัสเนื้อหาที่ต้องเขียนใหม่ ----------
async function readBody(stream, limit = MAX_REWRITE_BYTES) {
  const chunks = [];
  let n = 0;
  for await (const c of stream) {
    n += c.length;
    if (n > limit) { stream.destroy(); throw new Error('Content too large to rewrite'); }
    chunks.push(c);
  }
  return Buffer.concat(chunks);
}

function decodeBody(buf, contentType, sniffHtml) {
  let label = (contentType.match(/charset=\s*["']?([^;"'\s]+)/i) || [])[1];
  if (!label && sniffHtml) {
    const head = buf.subarray(0, 2048).toString('latin1');
    label = (head.match(/<meta[^>]+charset\s*=\s*["']?([\w-]+)/i) || [])[1];
  }
  try {
    return new TextDecoder(label || 'utf-8').decode(buf);
  } catch {
    return buf.toString('utf8');
  }
}

// ---------- เชื่อมต่อต้นทาง (ใช้ http/https ของ Node → รองรับ "ICY 200 OK" ของ Shoutcast ด้วย) ----------
function buildUpstreamHeaders(req, target) {
  const h = {};
  for (const [k, v] of Object.entries(req.headers)) {
    if (DROP_REQUEST_HEADERS.has(k) || k.startsWith('cf-') || k.startsWith('sec-') ||
        k.startsWith('x-forwarded-') || k.startsWith('x-render-')) continue;
    h[k] = v;
  }
  if (!h['user-agent']) h['user-agent'] = DEFAULT_USER_AGENT;
  h['accept-encoding'] = 'identity';
  // ตั้ง Referer เป็นเว็บของต้นทางเอง ช่วยผ่านระบบกัน hotlink
  h.referer = target.origin + '/';
  return h;
}

class ProxyError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

// Shoutcast รุ่นเก่าตอบ "ICY 200 OK" ซึ่ง parser HTTP ของ Node ปฏิเสธ (HPE_INVALID_CONSTANT)
// → คุย TCP ตรงๆ แล้ว parse หัวตอบกลับเอง จากนั้นส่งต่อ body เป็น stream
function rawIcyRequest(u, method, headers) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({
      host: u.hostname.replace(/^\[|\]$/g, ''),
      port: Number(u.port) || 80,
      lookup: safeLookup,
      family: FORCE_IPV4 ? 4 : 0,
    });
    sock.setNoDelay(true);
    let buf = Buffer.alloc(0);
    let settled = false;
    const fail = e => { if (settled) return; settled = true; clearTimeout(timer); sock.destroy(); reject(e); };
    const timer = setTimeout(() => fail(new ProxyError(504, 'Upstream timeout')), FETCH_TIMEOUT_MS);

    sock.once('connect', () => {
      const lines = [`${method} ${u.pathname}${u.search} HTTP/1.0`, `Host: ${u.host}`];
      for (const [k, v] of Object.entries(headers)) {
        if (k === 'host' || k === 'connection') continue;
        lines.push(`${k}: ${Array.isArray(v) ? v.join(', ') : v}`);
      }
      lines.push('Connection: close', '', '');
      sock.write(lines.join('\r\n'));
    });
    sock.on('error', fail);
    sock.on('close', () => fail(new Error('Upstream closed before sending headers')));

    sock.on('data', function onData(chunk) {
      buf = Buffer.concat([buf, chunk]);
      const end = buf.indexOf('\r\n\r\n');
      if (end === -1) { if (buf.length > 16384) fail(new Error('Upstream header too large')); return; }
      sock.off('data', onData);

      const head = buf.subarray(0, end).toString('latin1').split('\r\n');
      const m = /^(?:ICY|HTTP\/\d(?:\.\d)?)\s+(\d{3})/i.exec(head[0]);
      if (!m) return fail(new Error('Unrecognized upstream response: ' + head[0].slice(0, 60)));

      settled = true;
      clearTimeout(timer);
      const hdrs = {};
      for (const line of head.slice(1)) {
        const i = line.indexOf(':');
        if (i < 1) continue;
        const k = line.slice(0, i).trim().toLowerCase();
        const v = line.slice(i + 1).trim();
        hdrs[k] = hdrs[k] ? hdrs[k] + ', ' + v : v;
      }
      const body = new PassThrough();
      body.statusCode = Number(m[1]);
      body.headers = hdrs;
      body.on('close', () => sock.destroy());
      sock.on('error', e => body.destroy(e));
      const rest = buf.subarray(end + 4);
      if (rest.length) body.write(rest);
      sock.pipe(body);
      resolve({ res: body, url: u.toString() });
    });
  });
}

function upstreamRequest(urlStr, { method, headers, bodyStream }, redirects = 0) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const lib = u.protocol === 'https:' ? https : http;
    let timer;

    const req = lib.request(u, { method, headers, lookup: safeLookup, agent: false, family: FORCE_IPV4 ? 4 : 0 }, res => {
      clearTimeout(timer);

      // ตาม redirect เอง (เฉพาะ GET/HEAD) เพื่อตรวจปลายทางใหม่ทุกครั้ง
      const loc = res.headers.location;
      if (!bodyStream && loc && [301, 302, 303, 307, 308].includes(res.statusCode) && redirects < MAX_REDIRECTS) {
        res.resume();
        let next;
        try { next = new URL(loc, u); } catch { return resolve({ res, url: u.toString() }); }
        const err = checkTarget(next);
        if (err) return reject(new ProxyError(403, err));
        return resolve(upstreamRequest(next.toString(), {
          method, headers: { ...headers, referer: next.origin + '/' },
        }, redirects + 1));
      }
      res.socket?.setNoDelay?.(true);
      resolve({ res, url: u.toString() });
    });

    // timeout เฉพาะช่วงรอ header แรก
    timer = setTimeout(() => req.destroy(new ProxyError(504, 'Upstream timeout')), FETCH_TIMEOUT_MS);
    req.on('error', e => {
      clearTimeout(timer);
      // ต้นทางตอบ "ICY 200 OK" → ใช้ทางสำรอง (TCP ตรง)
      if (!bodyStream && u.protocol === 'http:' && /HPE_INVALID_CONSTANT|Expected HTTP\//.test((e.code || '') + ' ' + e.message)) {
        return rawIcyRequest(u, method, headers).then(resolve, reject);
      }
      reject(e);
    });

    if (bodyStream) bodyStream.pipe(req);
    else req.end();
  });
}

function errorStatus(err) {
  if (err instanceof ProxyError) return err.status;
  if (err.message === 'Private addresses are not allowed') return 403;
  return 502;
}

// ---------- /meta : อ่านชื่อเพลงจาก ICY metadata ----------
function decodeIcy(bytes) {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return new TextDecoder('windows-1252').decode(bytes); // สถานีเก่ามักไม่ใช่ UTF-8
  }
}

async function handleMeta(req, res, target) {
  const headers = buildUpstreamHeaders(req, target);
  headers['icy-metadata'] = '1';
  headers.accept = '*/*';
  delete headers.range;

  const { res: up } = await upstreamRequest(target.toString(), { method: 'GET', headers });
  const h = up.headers;
  const info = {
    ok: up.statusCode >= 200 && up.statusCode < 300,
    status: up.statusCode,
    name: h['icy-name'] || null,
    genre: h['icy-genre'] || null,
    description: h['icy-description'] || null,
    url: h['icy-url'] || null,
    bitrate: h['icy-br'] || null,
    contentType: h['content-type'] || null,
    title: null,
    metaint: null,
  };

  const metaint = parseInt(h['icy-metaint'] || '', 10);
  if (!info.ok || !metaint) {
    up.destroy();
    if (info.ok) info.note = 'Server did not return icy-metaint (Icecast: try /status-json.xsl)';
    return sendJson(req, res, info, info.ok ? 200 : 502);
  }
  info.metaint = metaint;

  // ข้ามข้อมูลเสียง metaint ไบต์ → ไบต์ถัดไปคือความยาว metadata (หน่วย 16 ไบต์)
  const timer = setTimeout(() => up.destroy(), META_TIMEOUT_MS);
  let buf = Buffer.alloc(0);
  let need = metaint + 1;
  let metaLen = null;
  try {
    for await (const chunk of up) {
      buf = Buffer.concat([buf, chunk]);
      if (metaLen === null && buf.length >= metaint + 1) {
        metaLen = buf[metaint] * 16;
        need = metaint + 1 + metaLen;
      }
      if (buf.length >= need || buf.length > META_MAX_BYTES) break;
    }
  } catch {
    // ถูกตัดตอน timeout → ใช้เท่าที่อ่านได้
  } finally {
    clearTimeout(timer);
    up.destroy();
  }

  if (metaLen && buf.length >= need) {
    const text = decodeIcy(buf.subarray(metaint + 1, need)).replace(/\0+$/, '');
    const m = text.match(/StreamTitle='(.*?)';/s);
    info.title = m ? m[1] : null;
    info.raw = text;
  }
  return sendJson(req, res, info);
}

// ---------- /check : วินิจฉัยการเชื่อมต่อไปยังต้นทาง ----------
// ใช้ดูว่าติดที่ DNS, TCP (ถูกบล็อก/ค้าง) หรือ HTTP (รูปแบบคำตอบแปลก เช่น "ICY 200 OK")
function tcpProbe(address, port, family, timeoutMs, probe) {
  return new Promise(resolve => {
    const t0 = Date.now();
    let connectMs = null;
    let data = Buffer.alloc(0);
    let settled = false;
    const sock = net.connect({ host: address, port, family });
    const done = r => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.destroy();
      resolve({ address, family: 'IPv' + family, connectMs, ...r });
    };
    const timer = setTimeout(() => done({
      ok: false,
      error: connectMs === null ? 'TCP connect timeout (ไม่มีคำตอบเลย)' : 'เชื่อมต่อได้แต่ไม่มีข้อมูลตอบกลับ',
      waitedMs: Date.now() - t0,
    }), timeoutMs);

    sock.once('connect', () => {
      connectMs = Date.now() - t0;
      if (!probe) return done({ ok: true });
      sock.write(probe);
    });
    sock.on('data', d => {
      data = Buffer.concat([data, d]);
      if (data.length >= 1024 || data.includes('\r\n\r\n')) {
        done({ ok: true, firstBytes: data.toString('latin1').slice(0, 1024) });
      }
    });
    sock.on('error', e => done({ ok: false, error: e.code || e.message, waitedMs: Date.now() - t0 }));
    sock.on('close', () => done({
      ok: connectMs !== null && data.length > 0,
      error: data.length ? undefined : 'ต้นทางปิดการเชื่อมต่อทันที',
      firstBytes: data.length ? data.toString('latin1').slice(0, 1024) : undefined,
    }));
  });
}

async function handleCheck(req, res, target) {
  const host = target.hostname.replace(/^\[|\]$/g, '');
  const port = Number(target.port) || (target.protocol === 'https:' ? 443 : 80);
  const out = { target: target.toString(), host, port, node: process.version, forceIpv4: FORCE_IPV4, dns: {}, tests: [] };

  let v4 = [], v6 = [];
  if (net.isIP(host) === 4) v4 = [host];
  else if (net.isIP(host) === 6) v6 = [host];
  else {
    try { v4 = await dns.promises.resolve4(host); } catch (e) { out.dns.ipv4Error = e.code || e.message; }
    try { v6 = await dns.promises.resolve6(host); } catch (e) { out.dns.ipv6Error = e.code || e.message; }
  }
  out.dns.ipv4 = v4;
  out.dns.ipv6 = v6;

  const addrs = [...v4.map(a => ({ a, f: 4 })), ...v6.map(a => ({ a, f: 6 }))].slice(0, 6);
  const probe = target.protocol === 'http:'
    ? `GET ${target.pathname}${target.search} HTTP/1.0\r\nHost: ${target.host}\r\nUser-Agent: ${DEFAULT_USER_AGENT}\r\nAccept: */*\r\nIcy-MetaData: 1\r\nReferer: ${target.origin}/\r\nConnection: close\r\n\r\n`
    : null; // https: ทดสอบแค่ TCP

  out.tests = await Promise.all(addrs.map(({ a, f }) =>
    !ALLOW_PRIVATE_HOSTS && isPrivateIp(a)
      ? { address: a, family: 'IPv' + f, ok: false, error: 'private address (blocked)' }
      : tcpProbe(a, port, f, 8000, probe)
  ));

  if (!addrs.length) out.summary = 'DNS ไม่พบ IP ของโดเมนนี้';
  else if (out.tests.every(t => !t.ok && /timeout/.test(t.error || ''))) {
    out.summary = 'TCP ไม่ตอบเลยทุก IP → เซิร์ฟเวอร์น่าจะบล็อก IP ของโฮสต์นี้ (หรือสตรีมปิดอยู่)';
  } else if (out.tests.some(t => t.ok)) {
    const okTest = out.tests.find(t => t.ok);
    const first = (okTest.firstBytes || '').split(/\r?\n/)[0];
    out.summary = 'เชื่อมต่อได้ ' + (first ? '— บรรทัดแรกที่ต้นทางตอบ: ' + first : '');
    if (out.tests.some(t => !t.ok && t.family === 'IPv6') && !FORCE_IPV4) {
      out.summary += ' | หมายเหตุ: IPv6 ต่อไม่ได้ ถ้า proxy ค้าง ให้ตั้ง FORCE_IPV4=true';
    }
  } else {
    out.summary = 'เชื่อมต่อไม่สำเร็จ ดูรายละเอียดในแต่ละ test';
  }

  res.writeHead(200, { ...cors(req), 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(out, null, 2));
}

// ---------- ตัวหลัก ----------
async function handle(req, res) {
  const reqUrl = new URL(req.url, 'http://localhost');

  if (reqUrl.pathname === '/healthz') {
    res.writeHead(200, { 'content-type': 'text/plain' });
    return res.end('ok');
  }
  if (req.method === 'OPTIONS') {
    res.writeHead(204, cors(req));
    return res.end();
  }
  if (!ALLOWED_METHODS.includes(req.method)) return sendError(req, res, 405, 'Method not allowed');

  const origin = req.headers.origin;
  if (ALLOWED_ORIGINS && origin && !ALLOWED_ORIGINS.includes(origin)) {
    return sendError(req, res, 403, 'Origin not allowed');
  }

  // --- endpoint /meta?url=... ---
  if (reqUrl.pathname === '/meta') {
    const v = validateTarget(req, reqUrl.searchParams.get('url'));
    if (!v.target) return sendError(req, res, v.status, v.message);
    return handleMeta(req, res, v.target);
  }

  // --- endpoint /check?url=... (วินิจฉัยการเชื่อมต่อ) ---
  if (reqUrl.pathname === '/check') {
    const v = validateTarget(req, reqUrl.searchParams.get('url'));
    if (!v.target) return sendError(req, res, v.status, v.message);
    return handleCheck(req, res, v.target);
  }

  // --- proxy ปกติ ---
  const v = validateTarget(req, resolveTarget(req, reqUrl));
  if (!v.target) return sendError(req, res, v.status, v.message);
  const target = v.target;

  const publicOrigin = getPublicOrigin(req);
  const hasBody = !['GET', 'HEAD'].includes(req.method);

  const { res: up, url: finalUrl } = await upstreamRequest(target.toString(), {
    method: req.method,
    headers: buildUpstreamHeaders(req, target),
    bodyStream: hasBody ? req : null,
  });

  let contentType = String(up.headers['content-type'] || '').toLowerCase();
  const finalPath = new URL(finalUrl).pathname;

  // สร้าง header ตอบกลับ
  const out = {};
  for (const [k, val] of Object.entries(up.headers)) {
    if (DROP_RESPONSE_HEADERS.has(k) || k.startsWith('access-control-')) continue;
    out[k] = val;
  }
  Object.assign(out, cors(req));
  out['referrer-policy'] = 'same-origin'; // ให้เบราว์เซอร์ส่ง Referer กลับมา (ใช้ตอน fallback)
  if (out.location) out.location = proxify(out.location, finalUrl, publicOrigin);

  // ---------- สตรีมเสียง (Icecast / Shoutcast) ----------
  if (!contentType && up.statusCode >= 200 && up.statusCode < 300 && looksLikeAudioStream(finalPath)) {
    contentType = DEFAULT_AUDIO_TYPE;
    out['content-type'] = contentType;
  }
  if (isAudioType(contentType)) {
    out['cache-control'] = 'no-store, no-cache';
    out['x-accel-buffering'] = 'no';
    delete out.etag;
    delete out['last-modified'];
    res.writeHead(up.statusCode, out);
    res.flushHeaders();
    if (req.method === 'HEAD') { up.destroy(); return res.end(); }
    // ปิดการเชื่อมต่อต้นทางอัตโนมัติเมื่อผู้ฟังหลุด
    pipeline(up, res, () => {});
    return;
  }

  // ---------- เนื้อหาที่ต้องเขียนลิงก์ใหม่ ----------
  const pathname = finalPath.toLowerCase();
  const canRewrite = req.method !== 'HEAD' && up.statusCode === 200;

  if (canRewrite) {
    const finish = (body, type) => {
      delete out['content-length'];
      delete out['content-encoding'];
      if (type) out['content-type'] = type;
      res.writeHead(200, out);
      res.end(body);
    };

    if (REWRITE_HTML && contentType.includes('text/html')) {
      const text = decodeBody(await readBody(up), contentType, true);
      return finish(rewriteHtml(text, finalUrl, publicOrigin), 'text/html; charset=utf-8');
    }
    if (REWRITE_CSS && contentType.includes('text/css')) {
      const text = decodeBody(await readBody(up), contentType, false);
      return finish(rewriteCss(text, finalUrl, publicOrigin), 'text/css; charset=utf-8');
    }
    if (REWRITE_M3U8 && (pathname.endsWith('.m3u8') || pathname.endsWith('.m3u') || contentType.includes('mpegurl'))) {
      const text = decodeBody(await readBody(up), contentType, false);
      out['cache-control'] = 'no-cache';
      return finish(rewriteM3u8(text, finalUrl, publicOrigin));
    }
    if (REWRITE_PLAYLIST && (pathname.endsWith('.pls') || contentType.includes('scpls'))) {
      const text = decodeBody(await readBody(up), contentType, false);
      out['cache-control'] = 'no-cache';
      return finish(rewritePls(text, finalUrl, publicOrigin));
    }
  }

  // ---------- อื่นๆ: ส่งต่อตรงๆ ----------
  res.writeHead(up.statusCode, out);
  if (req.method === 'HEAD') { up.destroy(); return res.end(); }
  pipeline(up, res, () => {});
}

// ---------- เริ่มเซิร์ฟเวอร์ ----------
const server = http.createServer((req, res) => {
  handle(req, res).catch(err => {
    if (!res.headersSent) sendError(req, res, errorStatus(err), err.status === 504 ? 'Upstream timeout' : 'Proxy error: ' + err.message);
    else res.destroy();
  });
});

// Render แนะนำให้ keepAliveTimeout ยาวกว่าของ load balancer ไม่งั้นอาจเจอ 502 เป็นพักๆ
server.keepAliveTimeout = 120 * 1000;
server.headersTimeout = 125 * 1000;
server.requestTimeout = 0; // ไม่จำกัดเวลา (สตรีมยาวไม่รู้จบ)

server.listen(PORT, '0.0.0.0', () => console.log(`CORS proxy listening on :${PORT}`));

process.on('unhandledRejection', e => console.error('unhandledRejection', e));
process.on('uncaughtException', e => console.error('uncaughtException', e));
for (const sig of ['SIGTERM', 'SIGINT']) {
  process.on(sig, () => { server.close(() => process.exit(0)); setTimeout(() => process.exit(0), 5000).unref(); });
}
