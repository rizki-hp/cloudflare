import {
  verifySameOrigin,
  checkRateLimit,
  recordRateHit,
  generateRandomToken,
  sha256Hex,
  RESET_TTL_SECONDS,
  RECOVERY_EMAIL,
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

  const rl = await checkRateLimit(request, env, 'fp:');
  if (!rl.allowed) {
    return jsonResponse({ ok: false, error: 'Terlalu banyak permintaan. Coba lagi dalam 15 menit.' }, 429);
  }
  await recordRateHit(env, rl.ipHash, rl.row, rl.nowSec);

  if (!env.RESEND_API_KEY) {
    return jsonResponse({
      ok: false,
      error: 'Layanan pengiriman email pemulihan belum diaktifkan di pengaturan server.'
    }, 503);
  }

  const rawToken = generateRandomToken();
  const tokenHash = await sha256Hex(rawToken);
  const nowSec = Math.floor(Date.now() / 1000);
  const expiresAt = nowSec + RESET_TTL_SECONDS;

  await env.DB.batch([
    env.DB.prepare('DELETE FROM password_resets WHERE expires_at < ?').bind(nowSec),
    env.DB.prepare('INSERT INTO password_resets (token_hash, expires_at) VALUES (?, ?)').bind(tokenHash, expiresAt)
  ]);

  const origin = new URL(request.url).origin;
  const resetUrl = `${origin}/admin?reset=${encodeURIComponent(rawToken)}`;
  const fromEmail = env.RESET_FROM_EMAIL || 'RizkiWeb Admin <onboarding@resend.dev>';

  const mailRes = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${env.RESEND_API_KEY}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      from: fromEmail,
      to: [RECOVERY_EMAIL],
      subject: 'Konfirmasi Reset Kata Sandi — Panel Admin RizkiWeb',
      html: `
        <div style="font-family:Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px;color:#0f172a;">
          <h2 style="margin:0 0 12px;color:#4f46e5;">Konfirmasi Reset Kata Sandi</h2>
          <p style="font-size:14px;line-height:1.6;">Ada permintaan pengaturan ulang kata sandi untuk Panel Admin <strong>RizkiWeb</strong>. Klik tombol di bawah untuk membuat kata sandi baru (berlaku <strong>15 menit</strong>):</p>
          <p style="margin:22px 0;">
            <a href="${resetUrl}" style="display:inline-block;background:#4f46e5;color:#ffffff;text-decoration:none;font-weight:700;padding:12px 20px;border-radius:8px;">Atur Kata Sandi Baru</a>
          </p>
          <p style="font-size:12px;color:#64748b;">Jika Anda tidak merasa meminta reset kata sandi, abaikan email ini.</p>
        </div>
      `
    })
  });

  if (!mailRes.ok) {
    return jsonResponse({ ok: false, error: 'Gagal mengirim email konfirmasi. Silakan coba lagi nanti.' }, 502);
  }

  return jsonResponse({
    ok: true,
    message: 'Tautan konfirmasi reset kata sandi telah dikirim ke email pengelola.'
  });
}
