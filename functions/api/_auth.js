/**
 * Helper Keamanan Admin RizkiWeb
 * - PBKDF2-SHA256 (100.000 iterasi + 16-byte random salt) untuk password di D1
 * - Constant-Time Comparison
 * - HttpOnly; Secure; SameSite=Strict Cookie + D1 Sessions
 * - Same-Origin CSRF Verification
 * - Brute-Force Rate Limiting (max 5 gagal / 15 menit per IP)
 * - Strict Image Data-URL & Clean-URL Sanitizer (Anti-XSS)
 */
export const SESSION_COOKIE_NAME = 'rizki_admin_session';
export const SESSION_TTL_SECONDS = 60 * 60 * 24;
export const RESET_TTL_SECONDS = 60 * 15;
export const RATE_LIMIT_MAX = 5;
export const RATE_LIMIT_WINDOW_SEC = 15 * 60;
export const RECOVERY_EMAIL = 'rizki.hadiprayitno@gmail.com';

export async function sha256Hex(text) {
  const data = new TextEncoder().encode(String(text || ''));
  const hashBuf = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function generateRandomHex(numBytes = 32) {
  const bytes = new Uint8Array(numBytes);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export const generateRandomToken = () => generateRandomHex(32);

export async function hashPasswordPbkdf2(password, saltHex) {
  const salt = saltHex || generateRandomHex(16);
  const keyMat = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(String(password)),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const derived = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: new TextEncoder().encode(salt),
      iterations: 100000,
      hash: 'SHA-256'
    },
    keyMat,
    256
  );
  const hashHex = Array.from(new Uint8Array(derived))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return { hash: hashHex, salt };
}

export async function verifyActivePassword(inputPass, env) {
  const passStr = String(inputPass || '');
  if (!passStr) return false;

  // Prioritas 1: Cek password yang dikelola di D1 (admin_credentials)
  if (env.DB) {
    try {
      const cred = await env.DB.prepare(
        'SELECT password_hash, salt FROM admin_credentials WHERE id = 1'
      ).first();
      if (cred && cred.password_hash && cred.salt) {
        const { hash } = await hashPasswordPbkdf2(passStr, cred.salt);
        return constantTimeEqual(hash, cred.password_hash);
      }
    } catch (_) {}
  }

  // Fallback awal: ADMIN_PASSWORD dari Cloudflare Pages Environment Variables
  if (!env.ADMIN_PASSWORD) return false;
  const [inputHash, secretHash] = await Promise.all([
    sha256Hex(passStr),
    sha256Hex(env.ADMIN_PASSWORD)
  ]);
  return constantTimeEqual(inputHash, secretHash);
}

export function verifySameOrigin(request) {
  const reqOrigin = new URL(request.url).origin;
  const originHeader = request.headers.get('Origin');
  if (originHeader && originHeader !== reqOrigin) {
    return false;
  }
  const refererHeader = request.headers.get('Referer');
  if (!originHeader && refererHeader) {
    try {
      if (new URL(refererHeader).origin !== reqOrigin) return false;
    } catch (_) {
      return false;
    }
  }
  return true;
}

export function sanitizeCleanUrl(raw, allowExternal = false) {
  const s = String(raw || '').trim();
  if (!s) return '';
  if (/^(javascript|data|vbscript):/i.test(s)) return '';
  if (allowExternal && /^https?:\/\//i.test(s)) {
    return s.slice(0, 300);
  }
  const cleaned = s.replace(/\/index\.html?$/i, '').replace(/\.html?$/i, '');
  if (!cleaned.startsWith('/')) return '/' + cleaned.replace(/^\/+/, '');
  return cleaned.slice(0, 200);
}

export function sanitizeImageDataUrl(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  // Hanya izinkan PNG/JPEG/WEBP base64 (tolak SVG demi anti-XSS) & batasi maks ~160KB
  if (/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(s) && s.length <= 220000) {
    return s;
  }
  return '';
}

export function getCookie(request, name) {
  const cookieHeader = request.headers.get('Cookie') || '';
  const parts = cookieHeader.split(';');
  for (const part of parts) {
    const [k, ...rest] = part.trim().split('=');
    if (k === name) return decodeURIComponent(rest.join('='));
  }
  return null;
}

export function buildSessionCookie(token, maxAgeSeconds) {
  return [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'Secure',
    'SameSite=Strict',
    `Max-Age=${maxAgeSeconds}`
  ].join('; ');
}

export async function checkRateLimit(request, env, prefix = 'rl:') {
  if (!env.DB) return { allowed: true };
  try {
    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    const ipHash = await sha256Hex(prefix + ip);
    const nowSec = Math.floor(Date.now() / 1000);
    const row = await env.DB.prepare(
      'SELECT attempts, window_start FROM login_attempts WHERE ip_hash = ?'
    ).bind(ipHash).first();
    if (row && nowSec - row.window_start < RATE_LIMIT_WINDOW_SEC && row.attempts >= RATE_LIMIT_MAX) {
      return { allowed: false, ipHash };
    }
    return { allowed: true, ipHash, row, nowSec };
  } catch (_) {
    return { allowed: true };
  }
}

export const checkLoginRateLimit = (request, env) => checkRateLimit(request, env, 'rl:');

export async function recordRateHit(env, ipHash, row, nowSec) {
  if (!env.DB || !ipHash) return;
  try {
    if (!row || nowSec - row.window_start >= RATE_LIMIT_WINDOW_SEC) {
      await env.DB.prepare(
        'INSERT INTO login_attempts (ip_hash, attempts, window_start) VALUES (?, 1, ?) ON CONFLICT(ip_hash) DO UPDATE SET attempts = 1, window_start = excluded.window_start'
      ).bind(ipHash, nowSec).run();
    } else {
      await env.DB.prepare(
        'UPDATE login_attempts SET attempts = attempts + 1 WHERE ip_hash = ?'
      ).bind(ipHash).run();
    }
  } catch (_) {}
}

export const recordFailedLogin = recordRateHit;

export async function clearFailedLogin(env, ipHash) {
  if (!env.DB || !ipHash) return;
  try {
    await env.DB.prepare('DELETE FROM login_attempts WHERE ip_hash = ?').bind(ipHash).run();
  } catch (_) {}
}

export async function verifyAdminSession(request, env) {
  if (!env.DB) return false;
  const rawToken = getCookie(request, SESSION_COOKIE_NAME);
  if (!rawToken || rawToken.length < 32) return false;

  const tokenHash = await sha256Hex(rawToken);
  const nowSec = Math.floor(Date.now() / 1000);

  await env.DB.prepare('DELETE FROM admin_sessions WHERE expires_at < ?').bind(nowSec).run();
  const row = await env.DB.prepare(
    'SELECT token_hash FROM admin_sessions WHERE token_hash = ? AND expires_at >= ?'
  ).bind(tokenHash, nowSec).first();

  return Boolean(row);
}

export function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Robots-Tag': 'noindex, nofollow, noarchive',
      ...extraHeaders
    }
  });
}
