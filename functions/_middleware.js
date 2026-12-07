/**
 * Global Cloudflare Pages Middleware
 * 1. Memblokir akses langsung .html, .htm, .sql, .toml, .md, .htaccess, .env, .json -> 404.
 * 2. Memaksa X-Robots-Tag: noindex, nofollow, noarchive pada /admin dan /api.
 * 3. Server-Side SEO & OG Meta Injection dari D1 pada halaman utama '/' (agar terbaca WhatsApp/IG/Google).
 */
const BLOCKED_EXT_RE = /\.(html?|sql|toml|md|htaccess|env|json)$/i;

function escAttr(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export async function onRequest(context) {
  const { request, env, next } = context;
  const url = new URL(request.url);
  const path = url.pathname;

  if (!path.startsWith('/api/') && (BLOCKED_EXT_RE.test(path) || path.includes('/.'))) {
    try {
      const notFoundUrl = new URL('/404', url.origin);
      const assetRes = await env.ASSETS.fetch(new Request(notFoundUrl.toString(), { method: 'GET' }));
      const body = await assetRes.text();
      return new Response(body, {
        status: 404,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'X-Robots-Tag': 'noindex, nofollow',
          'Cache-Control': 'no-store'
        }
      });
    } catch (_) {
      return new Response('404 — Halaman Tidak Ditemukan', {
        status: 404,
        headers: { 'Content-Type': 'text/plain; charset=utf-8', 'X-Robots-Tag': 'noindex, nofollow' }
      });
    }
  }

  const response = await next();

  if (path === '/admin' || path.startsWith('/admin/') || path.startsWith('/api/')) {
    const newHeaders = new Headers(response.headers);
    newHeaders.set('X-Robots-Tag', 'noindex, nofollow, noarchive, nosnippet');
    newHeaders.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers: newHeaders
    });
  }

  // Server-side SEO & OG Injection khusus halaman utama '/'
  const ct = response.headers.get('Content-Type') || '';
  if (path === '/' && ct.includes('text/html') && env.DB) {
    try {
      const resRows = await env.DB.prepare(
        "SELECT key, value FROM site_settings WHERE key IN ('seo_json', 'og_image_data')"
      ).all();
      const map = {};
      for (const r of resRows.results || []) map[r.key] = r.value;
      if (map.seo_json) {
        const seo = JSON.parse(map.seo_json);
        const ogVer = encodeURIComponent(String(seo.og_version || '2'));
        const ogUrl = map.og_image_data
          ? `${url.origin}/og-image?v=${ogVer}`
          : `${url.origin}/assets/og-rizkiweb.jpg?v=${ogVer}`;

        let html = await response.text();
        if (seo.title) {
          html = html.replace(/<title>[^<]*<\/title>/i, `<title>${escAttr(seo.title)}<\/title>`);
        }
        if (seo.description) {
          html = html.replace(/<meta name="description" content="[^"]*" \/>/i, `<meta name="description" content="${escAttr(seo.description)}" \/>`);
        }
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

        return new Response(html, {
          status: response.status,
          statusText: response.statusText,
          headers: response.headers
        });
      }
    } catch (_) {}
  }

  return response;
}
