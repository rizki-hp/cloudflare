import {
  verifySameOrigin,
  sha256Hex,
  hashPasswordPbkdf2,
  jsonResponse
} from '../_auth.js';

export async function onRequestPost(context) {
  const { request, env } = context;
  if (!verifySameOrigin(request)) {
    return jsonResponse({ ok: false, error: 'Permintaan tidak diizinkan.' }, 403);
  }
  if (!env.DB) {
    return jsonResponse({ ok: false, error: 'Layanan sementara tidak tersedia.' }, 500);
  }

  let body;
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, error: 'Format data tidak valid.' }, 400);
  }

  const rawToken = String(body.token || '').trim();
  const newPass = String(body.newPassword || '');
  if (!rawToken || rawToken.length < 32) {
    return jsonResponse({ ok: false, error: 'Tautan reset tidak valid.' }, 400);
  }
  if (newPass.length < 8 || newPass.length > 128) {
    return jsonResponse({ ok: false, error: 'Kata sandi baru minimal 8 karakter.' }, 400);
  }

  const tokenHash = await sha256Hex(rawToken);
  const nowSec = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare(
    'SELECT token_hash FROM password_resets WHERE token_hash = ? AND expires_at >= ?'
  ).bind(tokenHash, nowSec).first();

  if (!row) {
    return jsonResponse({ ok: false, error: 'Tautan reset sudah kedaluwarsa atau tidak valid.' }, 400);
  }

  const { hash, salt } = await hashPasswordPbkdf2(newPass);
  await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO admin_credentials (id, password_hash, salt, updated_at) VALUES (1, ?, ?, datetime('now')) ON CONFLICT(id) DO UPDATE SET password_hash = excluded.password_hash, salt = excluded.salt, updated_at = datetime('now')"
    ).bind(hash, salt),
    env.DB.prepare('DELETE FROM password_resets WHERE token_hash = ?').bind(tokenHash),
    env.DB.prepare('DELETE FROM admin_sessions')
  ]);

  return jsonResponse({ ok: true, message: 'Kata sandi berhasil direset. Silakan masuk dengan kata sandi baru.' });
}
