import { jsonResponse } from './_auth.js';

function safeJsonParse(str, fallback) {
  try { return JSON.parse(str); } catch (_) { return fallback; }
}

export async function onRequestGet(context) {
  const { env } = context;
  if (!env.DB) return jsonResponse({ ok: false, fallback: true }, 200);

  try {
    const [settingsRes, packagesRes, portfolioRes, faqsRes] = await env.DB.batch([
      env.DB.prepare('SELECT key, value FROM site_settings'),
      env.DB.prepare('SELECT id, kicker, name, price, meta, features_json, is_featured, sort_order FROM packages ORDER BY sort_order ASC'),
      env.DB.prepare('SELECT id, title, category, filter_key, pkg, pkg_label, demo_url, domain, description, sort_order, is_active FROM portfolio_items WHERE is_active = 1 ORDER BY sort_order ASC'),
      env.DB.prepare('SELECT id, question, answer, sort_order FROM faqs WHERE is_active = 1 ORDER BY sort_order ASC')
    ]);

    const settings = {};
    for (const row of settingsRes.results || []) settings[row.key] = row.value;

    const tentang = safeJsonParse(settings.tentang_json, null);
    if (tentang && settings.about_photo) tentang.photo = settings.about_photo;

    return jsonResponse(
      {
        ok: true,
        hero: {
          badge: settings.hero_badge || '',
          title_before: settings.hero_title_before || '',
          title_highlight: settings.hero_title_highlight || '',
          title_after: settings.hero_title_after || '',
          sub: settings.hero_sub || '',
          cta_primary: settings.hero_cta_primary || '',
          cta_secondary: settings.hero_cta_secondary || '',
          logo: settings.brand_logo || ''
        },
        solusi: safeJsonParse(settings.solusi_json, null),
        layanan: safeJsonParse(settings.layanan_json, null),
        tentang,
        footer: safeJsonParse(settings.footer_json, null),
        packages: (packagesRes.results || []).map((p) => ({
          id: p.id,
          kicker: p.kicker,
          name: p.name,
          price: Number(p.price) || 0,
          meta: p.meta,
          features: safeJsonParse(p.features_json, []),
          is_featured: Boolean(p.is_featured)
        })),
        portfolio: portfolioRes.results || [],
        faqs: faqsRes.results || []
      },
      200,
      { 'Cache-Control': 'public, max-age=30' }
    );
  } catch (_) {
    return jsonResponse({ ok: false, fallback: true }, 200);
  }
}
