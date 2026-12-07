import {
  SESSION_COOKIE_NAME,
  getCookie,
  sha256Hex,
  buildSessionCookie,
  verifySameOrigin,
  jsonResponse
} from '../_auth.js';

export async function onRequestPost(context) {
  const { request, env } = context;
  if (!verifySameOrigin(request)) {
    return jsonResponse({ ok: false, error: 'Permintaan tidak diizinkan.' }, 403);
  }
  const rawToken = getCookie(request, SESSION_COOKIE_NAME);
  if (rawToken && env.DB) {
    const tokenHash = await sha256Hex(rawToken);
    await env.DB.prepare('DELETE FROM admin_sessions WHERE token_hash = ?').bind(tokenHash).run();
  }
  return jsonResponse({ ok: true }, 200, { 'Set-Cookie': buildSessionCookie('', 0) });
}
