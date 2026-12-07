import {
  sha256Hex,
  verifyActivePassword,
  generateRandomToken,
  buildSessionCookie,
  verifySameOrigin,
  checkLoginRateLimit,
  recordFailedLogin,
  clearFailedLogin,
  SESSION_TTL_SECONDS,
  jsonResponse
} from '../_auth.js';

export async function onRequestPost(context) {
  const { request, env } = context;

  if (!verifySameOrigin(request)) {
    return jsonResponse({ ok: false, error: 'Permintaan tidak diizinkan.' }, 403);
  }
  if (!env.DB) {
    return jsonResponse({ ok: false, error: 'Layanan autentikasi belum siap.' }, 500);
  }

  const rl = await checkLoginRateLimit(request, env);
  if (!rl.allowed) {
    return jsonResponse({ ok: false, error: 'Terlalu banyak percobaan gagal. Silakan coba lagi dalam 15 menit.' }, 429);
  }

  let body;
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, error: 'Format permintaan tidak valid.' }, 400);
  }

  const isValid = await verifyActivePassword(body.password, env);
  if (!isValid) {
    await recordFailedLogin(env, rl.ipHash, rl.row, rl.nowSec);
    return jsonResponse({ ok: false, error: 'Kata sandi tidak sesuai. Silakan coba lagi.' }, 401);
  }

  await clearFailedLogin(env, rl.ipHash);
  const rawToken = generateRandomToken();
  const tokenHash = await sha256Hex(rawToken);
  const expiresAt = Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS;

  await env.DB.prepare(
    'INSERT INTO admin_sessions (token_hash, expires_at) VALUES (?, ?)'
  ).bind(tokenHash, expiresAt).run();

  return jsonResponse(
    { ok: true },
    200,
    { 'Set-Cookie': buildSessionCookie(rawToken, SESSION_TTL_SECONDS) }
  );
}
