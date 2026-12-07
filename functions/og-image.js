/**
 * GET /og-image — Menyajikan gambar thumbnail OG (1200x630 JPEG) dari D1
 * atau fallback otomatis ke /assets/og-rizkiweb.jpg agar crawler WhatsApp/IG selalu membacanya.
 */
export async function onRequestGet(context) {
  const { request, env } = context;

  if (env.DB) {
    try {
      const row = await env.DB.prepare(
        "SELECT value FROM site_settings WHERE key = 'og_image_data'"
      ).first();
      if (row && row.value) {
        const m = /^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/.exec(row.value);
        if (m) {
          const mime = m[1];
          const binStr = atob(m[2]);
          const bytes = new Uint8Array(binStr.length);
          for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
          return new Response(bytes, {
            status: 200,
            headers: {
              'Content-Type': mime,
              'Cache-Control': 'public, max-age=86400'
            }
          });
        }
      }
    } catch (_) {}
  }

  // Fallback ke gambar OG bawaan di /assets/og-rizkiweb.jpg
  const fallbackUrl = new URL('/assets/og-rizkiweb.jpg', request.url);
  return env.ASSETS.fetch(new Request(fallbackUrl.toString(), { method: 'GET' }));
}
