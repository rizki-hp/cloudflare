import {
  verifyAdminSession,
  verifySameOrigin,
  verifyActivePassword,
  hashPasswordPbkdf2,
  getCookie,
  sha256Hex,
  SESSION_COOKIE_NAME,
  jsonResponse
} from '../_auth.js';

export async function onRequestPost(context) {
  const { request, env } = context;
  if (!verifySameOrigin(request)) {
    return jsonResponse({ ok: false, error: 'Permintaan tidak diizinkan.' }, 403);
  }
  if (!(await verifyAdminSession(request, env))) {
    return jsonResponse({ ok: false, error: 'Sesi berakhir. Silakan masuk kembali.' }, 401);
  }

  let body;
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, error: 'Format data tidak valid.' }, 400);
  }

  const currentPass = String(body.currentPassword || '');
  const newPass = String(body.newPassword || '');
  if (newPass.length < 8 || newPass.length > 128) {
    return jsonResponse({ ok: false, error: 'Kata sandi baru minimal 8 karakter.' }, 400);
  }

  const validCurrent = await verifyActivePassword(currentPass, env);
  if (!validCurrent) {
    return jsonResponse({ ok: false, error: 'Kata sandi saat ini tidak sesuai.' }, 401);
  }

  const { hash, salt } = await hashPasswordPbkdf2(newPass);
  const rawToken = getCookie(request, SESSION_COOKIE_NAME) || '';
  const currentSessionHash = await sha256Hex(rawToken);

  await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO admin_credentials (id, password_hash, salt, updated_at) VALUES (1, ?, ?, datetime('now')) ON CONFLICT(id) DO UPDATE SET password_hash = excluded.password_hash, salt = excluded.salt, updated_at = datetime('now')"
    ).bind(hash, salt),
    // Cabut semua sesi perangkat lain demi keamanan
    env.DB.prepare('DELETE FROM admin_sessions WHERE token_hash != ?').bind(currentSessionHash)
  ]);

  return jsonResponse({ ok: true, message: 'Kata sandi berhasil diperbarui.' });
}
