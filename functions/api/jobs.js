// Cloudflare Pages Function: GET /api/jobs
// Bảo mật 3 lớp: Khóa 2 chiều HMAC-SHA256 + Anti-Replay Nonce + AES-256-GCM + Edge Cache 60s + Rate Limit

const enc = new TextEncoder();
const dec = new TextDecoder();
const SEC_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer'
};

const BOT_UA_RE = /curl|wget|python|scrapy|httpclient|go-http-client|axios|node-fetch|postman|insomnia|headless|playwright|puppeteer|selenium|phantom|bot|spider|crawl/i;

function isAllowedBrowser(request, expectedHost) {
  const ua = request.headers.get('User-Agent') || '';
  if (!ua || ua.length < 20 || BOT_UA_RE.test(ua)) return false;

  const xrw = request.headers.get('X-Requested-With') || '';
  if (xrw !== 'MovanWeb') return false;

  const sfs = (request.headers.get('Sec-Fetch-Site') || '').toLowerCase();
  if (sfs && sfs !== 'same-origin') return false;

  const ref = request.headers.get('Referer') || '';
  if (!ref) return false;
  try {
    const refHost = new URL(ref).hostname;
    if (refHost !== expectedHost && !refHost.endsWith('.movanjobs.pages.dev') && refHost !== 'movanjobs.pages.dev') return false;
  } catch { return false; }

  return true;
}

const ipHits = new Map();
function checkRateLimit(ip) {
  const now = Date.now();
  let arr = (ipHits.get(ip) || []).filter(t => now - t < 60000);
  if (arr.length >= 25) { ipHits.set(ip, arr); return false; }
  arr.push(now);
  ipHits.set(ip, arr);
  if (ipHits.size > 1000) ipHits.delete(ipHits.keys().next().value);
  return true;
}

function toHex(buf) {
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}

function fromB64(b64) {
  const bin = atob(b64);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr;
}

async function hmacHex(secret, message) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return toHex(await crypto.subtle.sign('HMAC', key, enc.encode(message)));
}

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function decryptPayload(resKey, ivB64, dataB64) {
  const keyBytes = await crypto.subtle.digest('SHA-256', enc.encode(resKey));
  const aesKey = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
  const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(ivB64) }, aesKey, fromB64(dataB64));
  return JSON.parse(dec.decode(plainBuf));
}

async function fetchAllJobs(env, forceRefresh) {
  const cache = caches.default;
  const cacheKey = new Request('https://movanjobs-edge-cache.internal/all-jobs-v1');
  if (!forceRefresh) {
    const cached = await cache.match(cacheKey);
    if (cached) return await cached.json();
  }

  const ts = String(Date.now());
  const nonceBytes = new Uint8Array(16);
  crypto.getRandomValues(nonceBytes);
  const nonce = toHex(nonceBytes);
  const reqSig = await hmacHex(env.BRIDGE_REQ_KEY, `GET:/api/secure/jobs:${ts}:${nonce}`);

  const upstream = await fetch(env.BRIDGE_URL, {
    headers: { 'x-mv-ts': ts, 'x-mv-nonce': nonce, 'x-mv-sig': reqSig }
  });
  if (!upstream.ok) throw new Error('Upstream rejected');

  const packet = await upstream.json();
  if (!packet || !packet.ts || !packet.iv || !packet.d || !packet.s) throw new Error('Invalid packet');

  const expectedResSig = await hmacHex(env.BRIDGE_RES_KEY, `${packet.ts}.${packet.iv}.${packet.d}`);
  if (!safeEqual(packet.s, expectedResSig)) throw new Error('Key verification failed');

  const allJobs = await decryptPayload(env.BRIDGE_RES_KEY, packet.iv, packet.d);
  await cache.put(cacheKey, new Response(JSON.stringify(allJobs), {
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=60' }
  }));
  return allJobs;
}

export async function onRequestGet(context) {
  const { request, env } = context;
  const host = new URL(request.url).hostname;
  if (!isAllowedBrowser(request, host)) {
    return Response.json({ success: false, error: 'Forbidden' }, { status: 403, headers: SEC_HEADERS });
  }
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  if (!checkRateLimit(ip)) {
    return Response.json({ success: false, error: 'Too many requests' }, { status: 429, headers: { ...SEC_HEADERS, 'Retry-After': '60' } });
  }
  if (!env.BRIDGE_URL || !env.BRIDGE_REQ_KEY || !env.BRIDGE_RES_KEY) {
    return Response.json({ success: false, error: 'Service unavailable' }, { status: 503, headers: SEC_HEADERS });
  }

  const url = new URL(request.url);
  const limit = Math.min(2500, Math.max(1, parseInt(url.searchParams.get('limit') || '2500', 10) || 2500));
  const refresh = url.searchParams.get('refresh') === '1';

  try {
    const allJobs = await fetchAllJobs(env, refresh);
    const byType = { 'Full-time': 0, Freelancer: 0 };
    const byIndustry = {};
    for (const j of allJobs) {
      byType[j.type] = (byType[j.type] || 0) + 1;
      byIndustry[j.industry] = (byIndustry[j.industry] || 0) + 1;
    }

    return Response.json({
      success: true,
      total: allJobs.length,
      byType,
      byIndustry,
      jobs: allJobs.slice(0, limit)
    }, {
      headers: { ...SEC_HEADERS, 'Cache-Control': 'public, max-age=60, stale-while-revalidate=120' }
    });
  } catch {
    return Response.json({ success: false, error: 'Unable to load jobs' }, { status: 500, headers: SEC_HEADERS });
  }
}
