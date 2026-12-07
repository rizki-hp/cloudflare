/**
 * RizkiWeb Unified Cloudflare Worker (Static Assets + D1 SQLite + Admin API + Edge SEO)
 * - Blokir akses langsung .html, .htm, .sql, .toml, .md, .htaccess, .jsonc -> 404
 * - Paksa X-Robots-Tag: noindex, nofollow, noarchive pada /admin & /api/*
 * - Server-Side SEO & OG Meta Injection pada '/'
 * - Endpoint /og-image, /api/content, dan /api/admin/* (PBKDF2-SHA256, Rate-Limit, Same-Origin CSRF)
 */

const BLOCKED_EXT_RE = /\.(html?|sql|toml|md|htaccess|env|jsonc?)$/i;
const SESSION_COOKIE_NAME = 'rizki_admin_session';
const SESSION_TTL_SECONDS = 60 * 60 * 24;
const RESET_TTL_SECONDS = 60 * 15;
const RATE_LIMIT_MAX = 5;
const RATE_LIMIT_WINDOW_SEC = 15 * 60;
const RECOVERY_EMAIL = 'rizki.hadiprayitno@gmail.com';

/* ==================== HELPERS ==================== */
function escAttr(str) {
  return String(str || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function safeJsonParse(str, fallback) {
  try { return JSON.parse(str); } catch (_) { return fallback; }
}

function slugifyId(str, idx) {
  const s = String(str || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40);
  return s || ('item-' + (idx + 1));
}

async function sha256Hex(text) {
  const data = new TextEncoder().encode(String(text || ''));
  const hashBuf = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hashBuf)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function generateRandomHex(numBytes = 32) {
  const bytes = new Uint8Array(numBytes);
  crypto.getRandomValues(bytes);
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function hashPasswordPbkdf2(password, saltHex) {
  const salt = saltHex || generateRandomHex(16);
  const keyMat = await crypto.subtle.importKey('raw', new TextEncoder().encode(String(password)), { name: 'PBKDF2' }, false, ['deriveBits']);
  const derived = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: new TextEncoder().encode(salt), iterations: 100000, hash: 'SHA-256' }, keyMat, 256);
  const hashHex = Array.from(new Uint8Array(derived)).map((b) => b.toString(16).padStart(2, '0')).join('');
  return { hash: hashHex, salt };
}

async function verifyActivePassword(inputPass, env) {
  const passStr = String(inputPass || '');
  if (!passStr) return false;
  if (env.DB) {
    try {
      const cred = await env.DB.prepare('SELECT password_hash, salt FROM admin_credentials WHERE id = 1').first();
      if (cred && cred.password_hash && cred.salt) {
        const { hash } = await hashPasswordPbkdf2(passStr, cred.salt);
        return constantTimeEqual(hash, cred.password_hash);
      }
    } catch (_) {}
  }
  if (!env.ADMIN_PASSWORD) return false;
  const [h1, h2] = await Promise.all([sha256Hex(passStr), sha256Hex(env.ADMIN_PASSWORD)]);
  return constantTimeEqual(h1, h2);
}

function verifySameOrigin(request) {
  const reqOrigin = new URL(request.url).origin;
  const originHeader = request.headers.get('Origin');
  if (originHeader && originHeader !== reqOrigin) return false;
  const ref = request.headers.get('Referer');
  if (!originHeader && ref) {
    try { if (new URL(ref).origin !== reqOrigin) return false; } catch (_) { return false; }
  }
  return true;
}

function sanitizeCleanUrl(raw, allowExternal = false) {
  const s = String(raw || '').trim();
  if (!s || /^(javascript|data|vbscript):/i.test(s)) return '';
  if (allowExternal && /^https?:\/\//i.test(s)) return s.slice(0, 300);
  const cleaned = s.replace(/\/index\.html?$/i, '').replace(/\.html?$/i, '');
  return (cleaned.startsWith('/') ? cleaned : '/' + cleaned.replace(/^\/+/, '')).slice(0, 200);
}

function sanitizeImageDataUrl(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  return (/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(s) && s.length <= 220000) ? s : '';
}

function getCookie(request, name) {
  const header = request.headers.get('Cookie') || '';
  for (const part of header.split(';')) {
    const [k, ...rest] = part.trim().split('=');
    if (k === name) return decodeURIComponent(rest.join('='));
  }
  return null;
}

function buildSessionCookie(token, maxAge) {
  return `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

function jsonResponse(payload, status = 200, extraHeaders = {}) {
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

async function checkRateLimit(request, env, prefix = 'rl:') {
  if (!env.DB) return { allowed: true };
  try {
    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    const ipHash = await sha256Hex(prefix + ip);
    const nowSec = Math.floor(Date.now() / 1000);
    const row = await env.DB.prepare('SELECT attempts, window_start FROM login_attempts WHERE ip_hash = ?').bind(ipHash).first();
    if (row && nowSec - row.window_start < RATE_LIMIT_WINDOW_SEC && row.attempts >= RATE_LIMIT_MAX) {
      return { allowed: false, ipHash };
    }
    return { allowed: true, ipHash, row, nowSec };
  } catch (_) { return { allowed: true }; }
}

async function recordRateHit(env, ipHash, row, nowSec) {
  if (!env.DB || !ipHash) return;
  try {
    if (!row || nowSec - row.window_start >= RATE_LIMIT_WINDOW_SEC) {
      await env.DB.prepare('INSERT INTO login_attempts (ip_hash, attempts, window_start) VALUES (?, 1, ?) ON CONFLICT(ip_hash) DO UPDATE SET attempts = 1, window_start = excluded.window_start').bind(ipHash, nowSec).run();
    } else {
      await env.DB.prepare('UPDATE login_attempts SET attempts = attempts + 1 WHERE ip_hash = ?').bind(ipHash).run();
    }
  } catch (_) {}
}

async function clearFailedLogin(env, ipHash) {
  if (!env.DB || !ipHash) return;
  try { await env.DB.prepare('DELETE FROM login_attempts WHERE ip_hash = ?').bind(ipHash).run(); } catch (_) {}
}

async function verifyAdminSession(request, env) {
  if (!env.DB) return false;
  const rawToken = getCookie(request, SESSION_COOKIE_NAME);
  if (!rawToken || rawToken.length < 32) return false;
  try {
    const tokenHash = await sha256Hex(rawToken);
    const nowSec = Math.floor(Date.now() / 1000);
    await env.DB.prepare('DELETE FROM admin_sessions WHERE expires_at < ?').bind(nowSec).run();
    const row = await env.DB.prepare('SELECT token_hash FROM admin_sessions WHERE token_hash = ? AND expires_at >= ?').bind(tokenHash, nowSec).first();
    return Boolean(row);
  } catch (_) { return false; }
}

async function serve404(url, env) {
  try {
    const res = await env.ASSETS.fetch(new Request(new URL('/404.html', url.origin).toString(), { method: 'GET' }));
    if (res.ok) {
      const body = await res.text();
      return new Response(body, {
        status: 404,
        headers: { 'Content-Type': 'text/html; charset=utf-8', 'X-Robots-Tag': 'noindex, nofollow', 'Cache-Control': 'no-store' }
      });
    }
  } catch (_) {}
  return new Response('404 — Halaman Tidak Ditemukan', { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
}

/* ==================== API HANDLERS ==================== */
async function handleOgImage(request, env) {
  if (env.DB) {
    try {
      const row = await env.DB.prepare("SELECT value FROM site_settings WHERE key = 'og_image_data'").first();
      if (row && row.value) {
        const m = /^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/.exec(row.value);
        if (m) {
          const bin = atob(m[2]);
          const bytes = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
          return new Response(bytes, { status: 200, headers: { 'Content-Type': m[1], 'Cache-Control': 'public, max-age=86400' } });
        }
      }
    } catch (_) {}
  }
  return env.ASSETS.fetch(new Request(new URL('/assets/og-rizkiweb.jpg', request.url).toString(), { method: 'GET' }));
}

async function handlePublicContent(env) {
  if (!env.DB) return jsonResponse({ ok: false, fallback: true }, 200);
  try {
    const [sRes, pRes, portRes, fRes] = await env.DB.batch([
      env.DB.prepare('SELECT key, value FROM site_settings'),
      env.DB.prepare('SELECT id, kicker, name, price, meta, features_json, is_featured, sort_order FROM packages ORDER BY sort_order ASC'),
      env.DB.prepare('SELECT id, title, category, filter_key, pkg, pkg_label, demo_url, domain, description, sort_order, is_active FROM portfolio_items WHERE is_active = 1 ORDER BY sort_order ASC'),
      env.DB.prepare('SELECT id, question, answer, sort_order FROM faqs WHERE is_active = 1 ORDER BY sort_order ASC')
    ]);
    const st = {};
    for (const r of sRes.results || []) st[r.key] = r.value;
    const tentang = safeJsonParse(st.tentang_json, null);
    if (tentang && st.about_photo) tentang.photo = st.about_photo;
    return jsonResponse({
      ok: true,
      hero: {
        badge: st.hero_badge || '', title_before: st.hero_title_before || '',
        title_highlight: st.hero_title_highlight || '', title_after: st.hero_title_after || '',
        sub: st.hero_sub || '', cta_primary: st.hero_cta_primary || '',
        cta_secondary: st.hero_cta_secondary || '', logo: st.brand_logo || ''
      },
      solusi: safeJsonParse(st.solusi_json, null),
      layanan: safeJsonParse(st.layanan_json, null),
      tentang,
      footer: safeJsonParse(st.footer_json, null),
      packages: (pRes.results || []).map((p) => ({
        id: p.id, kicker: p.kicker, name: p.name, price: Number(p.price) || 0,
        meta: p.meta, features: safeJsonParse(p.features_json, []), is_featured: Boolean(p.is_featured)
      })),
      portfolio: portRes.results || [],
      faqs: fRes.results || []
    }, 200, { 'Cache-Control': 'public, max-age=30' });
  } catch (_) { return jsonResponse({ ok: false, fallback: true }, 200); }
}

async function handleAdminApi(request, env, path) {
  const method = request.method.toUpperCase();

  if (path === '/api/admin/session' && method === 'GET') {
    return jsonResponse({ authenticated: await verifyAdminSession(request, env) });
  }

  if (method !== 'GET' && !verifySameOrigin(request)) {
    return jsonResponse({ ok: false, error: 'Permintaan tidak diizinkan.' }, 403);
  }

  if (path === '/api/admin/login' && method === 'POST') {
    if (!env.DB) return jsonResponse({ ok: false, error: 'Database belum terhubung.' }, 500);
    const rl = await checkRateLimit(request, env, 'rl:');
    if (!rl.allowed) return jsonResponse({ ok: false, error: 'Terlalu banyak percobaan gagal. Coba lagi dalam 15 menit.' }, 429);
    let body;
    try { body = await request.json(); } catch (_) { return jsonResponse({ ok: false, error: 'Format data tidak valid.' }, 400); }
    if (!(await verifyActivePassword(body.password, env))) {
      await recordRateHit(env, rl.ipHash, rl.row, rl.nowSec);
      return jsonResponse({ ok: false, error: 'Kata sandi tidak sesuai. Silakan coba lagi.' }, 401);
    }
    await clearFailedLogin(env, rl.ipHash);
    const rawToken = generateRandomHex(32);
    const tokenHash = await sha256Hex(rawToken);
    const expiresAt = Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS;
    await env.DB.prepare('INSERT INTO admin_sessions (token_hash, expires_at) VALUES (?, ?)').bind(tokenHash, expiresAt).run();
    return jsonResponse({ ok: true }, 200, { 'Set-Cookie': buildSessionCookie(rawToken, SESSION_TTL_SECONDS) });
  }

  if (path === '/api/admin/logout' && method === 'POST') {
    const rawToken = getCookie(request, SESSION_COOKIE_NAME);
    if (rawToken && env.DB) {
      await env.DB.prepare('DELETE FROM admin_sessions WHERE token_hash = ?').bind(await sha256Hex(rawToken)).run();
    }
    return jsonResponse({ ok: true }, 200, { 'Set-Cookie': buildSessionCookie('', 0) });
  }

  if (path === '/api/admin/forgot-password' && method === 'POST') {
    if (!env.DB) return jsonResponse({ ok: false, error: 'Database belum terhubung.' }, 500);
    const rl = await checkRateLimit(request, env, 'fp:');
    if (!rl.allowed) return jsonResponse({ ok: false, error: 'Terlalu banyak permintaan. Coba lagi dalam 15 menit.' }, 429);
    await recordRateHit(env, rl.ipHash, rl.row, rl.nowSec);
    if (!env.RESEND_API_KEY) return jsonResponse({ ok: false, error: 'Layanan email pemulihan belum diaktifkan di pengaturan server.' }, 503);
    const rawToken = generateRandomHex(32);
    const tokenHash = await sha256Hex(rawToken);
    const nowSec = Math.floor(Date.now() / 1000);
    await env.DB.batch([
      env.DB.prepare('DELETE FROM password_resets WHERE expires_at < ?').bind(nowSec),
      env.DB.prepare('INSERT INTO password_resets (token_hash, expires_at) VALUES (?, ?)').bind(tokenHash, nowSec + RESET_TTL_SECONDS)
    ]);
    const resetUrl = `${new URL(request.url).origin}/admin?reset=${encodeURIComponent(rawToken)}`;
    const fromEmail = env.RESET_FROM_EMAIL || 'RizkiWeb Admin <onboarding@resend.dev>';
    const mailRes = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        from: fromEmail,
        to: [RECOVERY_EMAIL],
        subject: 'Konfirmasi Reset Kata Sandi — Panel Admin RizkiWeb',
        html: `<div style="font-family:Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px;color:#0f172a;"><h2 style="margin:0 0 12px;color:#4f46e5;">Konfirmasi Reset Kata Sandi</h2><p style="font-size:14px;line-height:1.6;">Klik tombol di bawah untuk membuat kata sandi baru Panel Admin <strong>RizkiWeb</strong> (berlaku <strong>15 menit</strong>):</p><p style="margin:22px 0;"><a href="${resetUrl}" style="display:inline-block;background:#4f46e5;color:#ffffff;text-decoration:none;font-weight:700;padding:12px 20px;border-radius:8px;">Atur Kata Sandi Baru</a></p><p style="font-size:12px;color:#64748b;">Abaikan email ini jika Anda tidak meminta reset kata sandi.</p></div>`
      })
    });
    if (!mailRes.ok) return jsonResponse({ ok: false, error: 'Gagal mengirim email konfirmasi.' }, 502);
    return jsonResponse({ ok: true, message: 'Tautan konfirmasi reset kata sandi telah dikirim ke email pengelola.' });
  }

  if (path === '/api/admin/reset-password' && method === 'POST') {
    if (!env.DB) return jsonResponse({ ok: false, error: 'Database belum terhubung.' }, 500);
    let body;
    try { body = await request.json(); } catch (_) { return jsonResponse({ ok: false, error: 'Format data tidak valid.' }, 400); }
    const rawToken = String(body.token || '').trim();
    const newPass = String(body.newPassword || '');
    if (rawToken.length < 32) return jsonResponse({ ok: false, error: 'Tautan reset tidak valid.' }, 400);
    if (newPass.length < 8 || newPass.length > 128) return jsonResponse({ ok: false, error: 'Kata sandi baru minimal 8 karakter.' }, 400);
    const tokenHash = await sha256Hex(rawToken);
    const nowSec = Math.floor(Date.now() / 1000);
    const row = await env.DB.prepare('SELECT token_hash FROM password_resets WHERE token_hash = ? AND expires_at >= ?').bind(tokenHash, nowSec).first();
    if (!row) return jsonResponse({ ok: false, error: 'Tautan reset sudah kedaluwarsa atau tidak valid.' }, 400);
    const { hash, salt } = await hashPasswordPbkdf2(newPass);
    await env.DB.batch([
      env.DB.prepare("INSERT INTO admin_credentials (id, password_hash, salt, updated_at) VALUES (1, ?, ?, datetime('now')) ON CONFLICT(id) DO UPDATE SET password_hash = excluded.password_hash, salt = excluded.salt, updated_at = datetime('now')").bind(hash, salt),
      env.DB.prepare('DELETE FROM password_resets WHERE token_hash = ?').bind(tokenHash),
      env.DB.prepare('DELETE FROM admin_sessions')
    ]);
    return jsonResponse({ ok: true, message: 'Kata sandi berhasil direset. Silakan masuk.' });
  }

  // Protected Admin endpoints
  if (!(await verifyAdminSession(request, env))) {
    return jsonResponse({ ok: false, error: 'Sesi berakhir. Silakan masuk kembali.' }, 401);
  }

  if (path === '/api/admin/change-password' && method === 'POST') {
    let body;
    try { body = await request.json(); } catch (_) { return jsonResponse({ ok: false, error: 'Format data tidak valid.' }, 400); }
    const newPass = String(body.newPassword || '');
    if (newPass.length < 8 || newPass.length > 128) return jsonResponse({ ok: false, error: 'Kata sandi baru minimal 8 karakter.' }, 400);
    if (!(await verifyActivePassword(body.currentPassword, env))) return jsonResponse({ ok: false, error: 'Kata sandi saat ini tidak sesuai.' }, 401);
    const { hash, salt } = await hashPasswordPbkdf2(newPass);
    const curHash = await sha256Hex(getCookie(request, SESSION_COOKIE_NAME) || '');
    await env.DB.batch([
      env.DB.prepare("INSERT INTO admin_credentials (id, password_hash, salt, updated_at) VALUES (1, ?, ?, datetime('now')) ON CONFLICT(id) DO UPDATE SET password_hash = excluded.password_hash, salt = excluded.salt, updated_at = datetime('now')").bind(hash, salt),
      env.DB.prepare('DELETE FROM admin_sessions WHERE token_hash != ?').bind(curHash)
    ]);
    return jsonResponse({ ok: true, message: 'Kata sandi berhasil diperbarui.' });
  }

  if (path === '/api/admin/content' && method === 'GET') {
    const [sRes, pRes, portRes, fRes] = await env.DB.batch([
      env.DB.prepare('SELECT key, value FROM site_settings'),
      env.DB.prepare('SELECT id, kicker, name, price, meta, features_json, is_featured, sort_order FROM packages ORDER BY sort_order ASC'),
      env.DB.prepare('SELECT id, title, category, filter_key, pkg, pkg_label, demo_url, domain, description, sort_order, is_active FROM portfolio_items ORDER BY sort_order ASC'),
      env.DB.prepare('SELECT id, question, answer, sort_order, is_active FROM faqs ORDER BY sort_order ASC')
    ]);
    const st = {};
    for (const r of sRes.results || []) st[r.key] = r.value;
    const tentang = safeJsonParse(st.tentang_json, { pillars: [] });
    tentang.photo = st.about_photo || '';
    return jsonResponse({
      ok: true,
      hero: {
        badge: st.hero_badge || '', title_before: st.hero_title_before || '',
        title_highlight: st.hero_title_highlight || '', title_after: st.hero_title_after || '',
        sub: st.hero_sub || '', cta_primary: st.hero_cta_primary || '',
        cta_secondary: st.hero_cta_secondary || '', logo: st.brand_logo || ''
      },
      solusi: safeJsonParse(st.solusi_json, { left_items: [], right_items: [] }),
      layanan: safeJsonParse(st.layanan_json, { items: [] }),
      tentang,
      footer: safeJsonParse(st.footer_json, { socials: [] }),
      seo: { ...safeJsonParse(st.seo_json, {}), og_image: st.og_image_data || '' },
      packages: (pRes.results || []).map((p) => ({ ...p, price: Number(p.price) || 0, features: safeJsonParse(p.features_json, []), is_featured: Boolean(p.is_featured) })),
      portfolio: portRes.results || [],
      faqs: fRes.results || []
    });
  }

  if (path === '/api/admin/content' && method === 'PUT') {
    let body;
    try { body = await request.json(); } catch (_) { return jsonResponse({ ok: false, error: 'Format data tidak valid.' }, 400); }
    const section = String(body.section || '');
    const stmts = [];
    const upsert = (k, v, maxLen = 12000) => env.DB.prepare(
      "INSERT INTO site_settings (key, value, updated_at) VALUES (?, ?, datetime('now')) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')"
    ).bind(k, String(v || '').trim().slice(0, maxLen));

    if (section === 'hero' && body.hero) {
      const m = { badge: 'hero_badge', title_before: 'hero_title_before', title_highlight: 'hero_title_highlight', title_after: 'hero_title_after', sub: 'hero_sub', cta_primary: 'hero_cta_primary', cta_secondary: 'hero_cta_secondary' };
      for (const [f, k] of Object.entries(m)) if (typeof body.hero[f] === 'string') stmts.push(upsert(k, body.hero[f]));
      if (typeof body.hero.logo === 'string') stmts.push(upsert('brand_logo', body.hero.logo ? sanitizeImageDataUrl(body.hero.logo) : '', 220000));
    } else if (section === 'solusi' && body.solusi) {
      stmts.push(upsert('solusi_json', JSON.stringify({
        eyebrow: String(body.solusi.eyebrow || '').trim().slice(0, 120),
        title: String(body.solusi.title || '').trim().slice(0, 220),
        desc: String(body.solusi.desc || '').trim().slice(0, 500),
        left_title: String(body.solusi.left_title || '').trim().slice(0, 120),
        left_sub: String(body.solusi.left_sub || '').trim().slice(0, 180),
        left_items: (Array.isArray(body.solusi.left_items) ? body.solusi.left_items : []).slice(0, 12).map((i) => ({ bold: String(i.bold || '').trim().slice(0, 120), text: String(i.text || '').trim().slice(0, 320) })).filter((i) => i.bold || i.text),
        right_title: String(body.solusi.right_title || '').trim().slice(0, 120),
        right_sub: String(body.solusi.right_sub || '').trim().slice(0, 180),
        right_items: (Array.isArray(body.solusi.right_items) ? body.solusi.right_items : []).slice(0, 12).map((i) => ({ bold: String(i.bold || '').trim().slice(0, 120), text: String(i.text || '').trim().slice(0, 320) })).filter((i) => i.bold || i.text)
      })));
    } else if (section === 'layanan' && body.layanan) {
      stmts.push(upsert('layanan_json', JSON.stringify({
        eyebrow: String(body.layanan.eyebrow || '').trim().slice(0, 120),
        title: String(body.layanan.title || '').trim().slice(0, 220),
        desc: String(body.layanan.desc || '').trim().slice(0, 500),
        items: (Array.isArray(body.layanan.items) ? body.layanan.items : []).slice(0, 12).map((i) => ({ title: String(i.title || '').trim().slice(0, 140), desc: String(i.desc || '').trim().slice(0, 420) })).filter((i) => i.title)
      })));
    } else if (section === 'tentang' && body.tentang) {
      stmts.push(upsert('tentang_json', JSON.stringify({
        eyebrow: String(body.tentang.eyebrow || '').trim().slice(0, 120),
        title: String(body.tentang.title || '').trim().slice(0, 220),
        desc: String(body.tentang.desc || '').trim().slice(0, 500),
        name: String(body.tentang.name || '').trim().slice(0, 120),
        role: String(body.tentang.role || '').trim().slice(0, 180),
        bio: String(body.tentang.bio || '').trim().slice(0, 700),
        pillars: (Array.isArray(body.tentang.pillars) ? body.tentang.pillars : []).slice(0, 8).map((i) => ({ title: String(i.title || '').trim().slice(0, 120), desc: String(i.desc || '').trim().slice(0, 320) })).filter((i) => i.title)
      })));
      if (typeof body.tentang.photo === 'string') stmts.push(upsert('about_photo', body.tentang.photo ? sanitizeImageDataUrl(body.tentang.photo) : '', 220000));
    } else if (section === 'footer' && body.footer) {
      const allowed = new Set(['instagram', 'tiktok', 'facebook', 'linkedin', 'youtube', 'github', 'threads', 'x', 'website']);
      const socials = (Array.isArray(body.footer.socials) ? body.footer.socials : []).slice(0, 10).map((s) => {
        const u = sanitizeCleanUrl(s.url || '', true);
        if (!u || !/^https?:\/\//i.test(u)) return null;
        const p = allowed.has(String(s.platform || '').toLowerCase()) ? String(s.platform).toLowerCase() : 'website';
        return { platform: p, label: String(s.label || p).trim().slice(0, 40), url: u };
      }).filter(Boolean);
      stmts.push(upsert('footer_json', JSON.stringify({
        brand_sub: String(body.footer.brand_sub || '').trim().slice(0, 140),
        desc: String(body.footer.desc || '').trim().slice(0, 420),
        domisili: String(body.footer.domisili || '').trim().slice(0, 120),
        copyright: String(body.footer.copyright || '').trim().slice(0, 180),
        location_right: String(body.footer.location_right || '').trim().slice(0, 100),
        socials
      })));
    } else if (section === 'seo' && body.seo) {
      stmts.push(upsert('seo_json', JSON.stringify({
        title: String(body.seo.title || '').trim().slice(0, 140),
        description: String(body.seo.description || '').trim().slice(0, 320),
        og_title: String(body.seo.og_title || '').trim().slice(0, 140),
        og_description: String(body.seo.og_description || '').trim().slice(0, 320),
        og_version: String(Date.now())
      })));
      if (typeof body.seo.og_image === 'string') stmts.push(upsert('og_image_data', body.seo.og_image ? sanitizeImageDataUrl(body.seo.og_image) : '', 220000));
    } else if (section === 'packages' && Array.isArray(body.packages)) {
      stmts.push(env.DB.prepare('DELETE FROM packages'));
      body.packages.slice(0, 6).forEach((p, i) => {
        const feats = Array.isArray(p.features) ? p.features.map((f) => String(f || '').trim().slice(0, 200)).filter(Boolean).slice(0, 12) : [];
        stmts.push(env.DB.prepare("INSERT INTO packages (id, kicker, name, price, meta, features_json, is_featured, sort_order, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))")
          .bind(slugifyId(p.id || p.name, i), String(p.kicker || '').trim().slice(0, 100), String(p.name || '').trim().slice(0, 100), Math.max(0, Math.round(Number(p.price) || 0)), String(p.meta || '').trim().slice(0, 140), JSON.stringify(feats), p.is_featured ? 1 : 0, i + 1));
      });
    } else if (section === 'portfolio' && Array.isArray(body.portfolio)) {
      stmts.push(env.DB.prepare('DELETE FROM portfolio_items'));
      const pkgMap = { starter: 'Paket Starter', bisnis: 'Paket Bisnis', pro: 'Paket Pro / Custom' };
      const fSet = new Set(['kuliner-kopi', 'mua-wedding', 'jasa-properti']);
      body.portfolio.slice(0, 24).forEach((it, i) => {
        const title = String(it.title || '').trim().slice(0, 120);
        if (!title) return;
        const pid = slugifyId(it.id || title, i);
        const pk = pkgMap[it.pkg] ? it.pkg : 'bisnis';
        stmts.push(env.DB.prepare("INSERT INTO portfolio_items (id, title, category, filter_key, pkg, pkg_label, demo_url, domain, description, sort_order, is_active, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))")
          .bind(pid, title, String(it.category || 'Umum').trim().slice(0, 80), fSet.has(it.filter_key) ? it.filter_key : 'jasa-properti', pk, pkgMap[pk], sanitizeCleanUrl(it.demo_url || ('/demo/' + pid), false), sanitizeCleanUrl(it.domain || '', true), String(it.description || '').trim().slice(0, 420), i + 1, it.is_active ? 1 : 0));
      });
    } else if (section === 'faqs' && Array.isArray(body.faqs)) {
      stmts.push(env.DB.prepare('DELETE FROM faqs'));
      body.faqs.slice(0, 30).forEach((f, i) => {
        const q = String(f.question || '').trim().slice(0, 240);
        const a = String(f.answer || '').trim().slice(0, 1000);
        if (q && a) stmts.push(env.DB.prepare("INSERT INTO faqs (question, answer, sort_order, is_active, updated_at) VALUES (?, ?, ?, 1, datetime('now'))").bind(q, a, i + 1));
      });
    } else {
      return jsonResponse({ ok: false, error: 'Bagian tidak dikenali.' }, 400);
    }

    if (stmts.length > 0) await env.DB.batch(stmts);
    return jsonResponse({ ok: true, updated: stmts.length });
  }

  return jsonResponse({ ok: false, error: 'Endpoint tidak ditemukan.' }, 404);
}

/* ==================== MAIN WORKER FETCH ==================== */
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    // 1. Dynamic OG Image
    if (path === '/og-image') return handleOgImage(request, env);

    // 2. Public & Admin APIs
    if (path === '/api/content' && request.method === 'GET') return handlePublicContent(env);
    if (path.startsWith('/api/admin/')) return handleAdminApi(request, env, path);

    // 3. Blokir akses langsung .html, .sql, .toml, .md, .htaccess, .jsonc
    if (BLOCKED_EXT_RE.test(path) || path.includes('/.')) {
      return serve404(url, env);
    }

    // 4. Internal clean-URL resolution ke ./public agar /admin & /demo/mua tidak pernah 404
    let assetReq = request;
    if (path === '/admin' || path === '/admin/') {
      assetReq = new Request(new URL('/admin/index.html', url.origin).toString(), { method: 'GET' });
    } else if (/^\/demo\/[a-z0-9-]+\/?$/i.test(path)) {
      const cleanDemo = path.replace(/\/+$/, '');
      assetReq = new Request(new URL(cleanDemo + '/index.html', url.origin).toString(), { method: 'GET' });
    } else if (path === '/') {
      assetReq = new Request(new URL('/index.html', url.origin).toString(), { method: 'GET' });
    }

    const assetRes = await env.ASSETS.fetch(assetReq);

    if (assetRes.status === 404) {
      return serve404(url, env);
    }

    // 5. Paksa noindex + no-store pada /admin
    if (path === '/admin' || path.startsWith('/admin/')) {
      const h = new Headers(assetRes.headers);
      h.set('Content-Type', 'text/html; charset=utf-8');
      h.set('X-Robots-Tag', 'noindex, nofollow, noarchive, nosnippet');
      h.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
      return new Response(assetRes.body, { status: 200, headers: h });
    }

    // 6. Server-side SEO & OG Meta Injection khusus halaman utama '/'
    const ct = assetRes.headers.get('Content-Type') || '';
    if (path === '/' && ct.includes('text/html') && env.DB) {
      try {
        const resRows = await env.DB.prepare("SELECT key, value FROM site_settings WHERE key IN ('seo_json', 'og_image_data')").all();
        const map = {};
        for (const r of resRows.results || []) map[r.key] = r.value;
        if (map.seo_json) {
          const seo = JSON.parse(map.seo_json);
          const ogVer = encodeURIComponent(String(seo.og_version || '2'));
          const ogUrl = map.og_image_data ? `${url.origin}/og-image?v=${ogVer}` : `${url.origin}/assets/og-rizkiweb.jpg?v=${ogVer}`;
          let html = await assetRes.text();
          if (seo.title) html = html.replace(/<title>[^<]*<\/title>/i, `<title>${escAttr(seo.title)}<\/title>`);
          if (seo.description) html = html.replace(/<meta name="description" content="[^"]*" \/>/i, `<meta name="description" content="${escAttr(seo.description)}" \/>`);
          if (seo.og_title) {
            html = html.replace(/<meta property="og:title" content="[^"]*" \/>/i, `<meta property="og:title" content="${escAttr(seo.og_title)}" \/>`);
            html = html.replace(/<meta name="twitter:title" content="[^"]*" \/>/i, `<meta name="twitter:title" content="${escAttr(seo.og_title)}" \/>`);
          }
          if (seo.og_description) {
            html = html.replace(/<meta property="og:description" content="[^"]*" \/>/i, `<meta property="og:description" content="${escAttr(seo.og_description)}" \/>`);
            html = html.replace(/<meta name="twitter:description" content="[^"]*" \/>/i, `<meta name="twitter:description" content="${escAttr(seo.og_description)}" \/>`);
          }
          html = html.replace(/<meta property="og:image" content="[^"]*" \/>/i, `<meta property="og:image" content="${ogUrl}" \/>`);
          html = html.replace(/<meta property="og:image:secure_url" content="[^"]*" \/>/i, `<meta property="og:image:secure_url" content="${ogUrl}" \/>`);
          html = html.replace(/<link itemprop="image" href="[^"]*" \/>/i, `<link itemprop="image" href="${ogUrl}" \/>`);
          html = html.replace(/<meta name="twitter:image" content="[^"]*" \/>/i, `<meta name="twitter:image" content="${ogUrl}" \/>`);
          return new Response(html, { status: assetRes.status, statusText: assetRes.statusText, headers: assetRes.headers });
        }
      } catch (_) {}
    }

    return assetRes;
  }
};
