import { verifyAdminSession, verifySameOrigin, sanitizeCleanUrl, sanitizeImageDataUrl, jsonResponse } from '../_auth.js';

function safeJsonParse(str, fallback) {
  try { return JSON.parse(str); } catch (_) { return fallback; }
}

function slugifyId(str, idx) {
  const s = String(str || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40);
  return s || ('item-' + (idx + 1));
}

export async function onRequestGet(context) {
  const { request, env } = context;
  if (!(await verifyAdminSession(request, env))) {
    return jsonResponse({ ok: false, error: 'Sesi tidak valid.' }, 401);
  }

  const [settingsRes, packagesRes, portfolioRes, faqsRes] = await env.DB.batch([
    env.DB.prepare('SELECT key, value FROM site_settings'),
    env.DB.prepare('SELECT id, kicker, name, price, meta, features_json, is_featured, sort_order FROM packages ORDER BY sort_order ASC'),
    env.DB.prepare('SELECT id, title, category, filter_key, pkg, pkg_label, demo_url, domain, description, sort_order, is_active FROM portfolio_items ORDER BY sort_order ASC'),
    env.DB.prepare('SELECT id, question, answer, sort_order, is_active FROM faqs ORDER BY sort_order ASC')
  ]);

  const settings = {};
  for (const row of settingsRes.results || []) settings[row.key] = row.value;

  const tentang = safeJsonParse(settings.tentang_json, { pillars: [] });
  tentang.photo = settings.about_photo || '';

  return jsonResponse({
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
    solusi: safeJsonParse(settings.solusi_json, { left_items: [], right_items: [] }),
    layanan: safeJsonParse(settings.layanan_json, { items: [] }),
    tentang,
    footer: safeJsonParse(settings.footer_json, { socials: [] }),
    seo: { ...safeJsonParse(settings.seo_json, {}), og_image: settings.og_image_data || '' },
    packages: (packagesRes.results || []).map((p) => ({
      ...p,
      price: Number(p.price) || 0,
      features: safeJsonParse(p.features_json, []),
      is_featured: Boolean(p.is_featured)
    })),
    portfolio: portfolioRes.results || [],
    faqs: faqsRes.results || []
  });
}

export async function onRequestPut(context) {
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

  const section = String(body.section || '');
  const stmts = [];
  const upsertSetting = (k, v, maxLen = 12000) => env.DB.prepare(
    "INSERT INTO site_settings (key, value, updated_at) VALUES (?, ?, datetime('now')) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')"
  ).bind(k, String(v || '').trim().slice(0, maxLen));

  if (section === 'hero' && body.hero && typeof body.hero === 'object') {
    const map = {
      badge: 'hero_badge',
      title_before: 'hero_title_before',
      title_highlight: 'hero_title_highlight',
      title_after: 'hero_title_after',
      sub: 'hero_sub',
      cta_primary: 'hero_cta_primary',
      cta_secondary: 'hero_cta_secondary'
    };
    for (const [field, key] of Object.entries(map)) {
      if (typeof body.hero[field] === 'string') stmts.push(upsertSetting(key, body.hero[field]));
    }
    if (typeof body.hero.logo === 'string') {
      const safeLogo = body.hero.logo ? sanitizeImageDataUrl(body.hero.logo) : '';
      stmts.push(upsertSetting('brand_logo', safeLogo, 220000));
    }
  } else if (section === 'solusi' && body.solusi && typeof body.solusi === 'object') {
    const clean = {
      eyebrow: String(body.solusi.eyebrow || '').trim().slice(0, 120),
      title: String(body.solusi.title || '').trim().slice(0, 220),
      desc: String(body.solusi.desc || '').trim().slice(0, 500),
      left_title: String(body.solusi.left_title || '').trim().slice(0, 120),
      left_sub: String(body.solusi.left_sub || '').trim().slice(0, 180),
      left_items: (Array.isArray(body.solusi.left_items) ? body.solusi.left_items : []).slice(0, 12).map((it) => ({
        bold: String(it.bold || '').trim().slice(0, 120),
        text: String(it.text || '').trim().slice(0, 320)
      })).filter((it) => it.bold || it.text),
      right_title: String(body.solusi.right_title || '').trim().slice(0, 120),
      right_sub: String(body.solusi.right_sub || '').trim().slice(0, 180),
      right_items: (Array.isArray(body.solusi.right_items) ? body.solusi.right_items : []).slice(0, 12).map((it) => ({
        bold: String(it.bold || '').trim().slice(0, 120),
        text: String(it.text || '').trim().slice(0, 320)
      })).filter((it) => it.bold || it.text)
    };
    stmts.push(upsertSetting('solusi_json', JSON.stringify(clean)));
  } else if (section === 'layanan' && body.layanan && typeof body.layanan === 'object') {
    const clean = {
      eyebrow: String(body.layanan.eyebrow || '').trim().slice(0, 120),
      title: String(body.layanan.title || '').trim().slice(0, 220),
      desc: String(body.layanan.desc || '').trim().slice(0, 500),
      items: (Array.isArray(body.layanan.items) ? body.layanan.items : []).slice(0, 12).map((it) => ({
        title: String(it.title || '').trim().slice(0, 140),
        desc: String(it.desc || '').trim().slice(0, 420)
      })).filter((it) => it.title)
    };
    stmts.push(upsertSetting('layanan_json', JSON.stringify(clean)));
  } else if (section === 'tentang' && body.tentang && typeof body.tentang === 'object') {
    const clean = {
      eyebrow: String(body.tentang.eyebrow || '').trim().slice(0, 120),
      title: String(body.tentang.title || '').trim().slice(0, 220),
      desc: String(body.tentang.desc || '').trim().slice(0, 500),
      name: String(body.tentang.name || '').trim().slice(0, 120),
      role: String(body.tentang.role || '').trim().slice(0, 180),
      bio: String(body.tentang.bio || '').trim().slice(0, 700),
      pillars: (Array.isArray(body.tentang.pillars) ? body.tentang.pillars : []).slice(0, 8).map((it) => ({
        title: String(it.title || '').trim().slice(0, 120),
        desc: String(it.desc || '').trim().slice(0, 320)
      })).filter((it) => it.title)
    };
    stmts.push(upsertSetting('tentang_json', JSON.stringify(clean)));
    if (typeof body.tentang.photo === 'string') {
      const safePhoto = body.tentang.photo ? sanitizeImageDataUrl(body.tentang.photo) : '';
      stmts.push(upsertSetting('about_photo', safePhoto, 220000));
    }
  } else if (section === 'footer' && body.footer && typeof body.footer === 'object') {
    const allowedPlatforms = new Set(['instagram', 'tiktok', 'facebook', 'linkedin', 'youtube', 'github', 'threads', 'x', 'website']);
    const socials = (Array.isArray(body.footer.socials) ? body.footer.socials : []).slice(0, 10).map((s) => {
      const url = sanitizeCleanUrl(s.url || '', true);
      if (!url || !/^https?:\/\//i.test(url)) return null;
      const plat = allowedPlatforms.has(String(s.platform || '').toLowerCase()) ? String(s.platform).toLowerCase() : 'website';
      return {
        platform: plat,
        label: String(s.label || plat).trim().slice(0, 40),
        url
      };
    }).filter(Boolean);
    const clean = {
      brand_sub: String(body.footer.brand_sub || '').trim().slice(0, 140),
      desc: String(body.footer.desc || '').trim().slice(0, 420),
      domisili: String(body.footer.domisili || '').trim().slice(0, 120),
      copyright: String(body.footer.copyright || '').trim().slice(0, 180),
      location_right: String(body.footer.location_right || '').trim().slice(0, 100),
      socials
    };
    stmts.push(upsertSetting('footer_json', JSON.stringify(clean)));
  } else if (section === 'seo' && body.seo && typeof body.seo === 'object') {
    const cleanSeo = {
      title: String(body.seo.title || '').trim().slice(0, 140),
      description: String(body.seo.description || '').trim().slice(0, 320),
      og_title: String(body.seo.og_title || '').trim().slice(0, 140),
      og_description: String(body.seo.og_description || '').trim().slice(0, 320),
      og_version: String(Date.now())
    };
    stmts.push(upsertSetting('seo_json', JSON.stringify(cleanSeo)));
    if (typeof body.seo.og_image === 'string') {
      const safeOg = body.seo.og_image ? sanitizeImageDataUrl(body.seo.og_image) : '';
      stmts.push(upsertSetting('og_image_data', safeOg, 220000));
    }
  } else if (section === 'packages' && Array.isArray(body.packages)) {
    stmts.push(env.DB.prepare('DELETE FROM packages'));
    const list = body.packages.slice(0, 6);
    for (let i = 0; i < list.length; i++) {
      const p = list[i];
      const pid = slugifyId(p.id || p.name, i);
      const price = Math.max(0, Math.round(Number(p.price) || 0));
      const features = Array.isArray(p.features)
        ? p.features.map((f) => String(f || '').trim().slice(0, 200)).filter(Boolean).slice(0, 12)
        : [];
      stmts.push(
        env.DB.prepare(
          "INSERT INTO packages (id, kicker, name, price, meta, features_json, is_featured, sort_order, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))"
        ).bind(pid, String(p.kicker || '').trim().slice(0, 100), String(p.name || '').trim().slice(0, 100), price, String(p.meta || '').trim().slice(0, 140), JSON.stringify(features), p.is_featured ? 1 : 0, i + 1)
      );
    }
  } else if (section === 'portfolio' && Array.isArray(body.portfolio)) {
    stmts.push(env.DB.prepare('DELETE FROM portfolio_items'));
    const pkgMap = { starter: 'Paket Starter', bisnis: 'Paket Bisnis', pro: 'Paket Pro / Custom' };
    const filterMap = new Set(['kuliner-kopi', 'mua-wedding', 'jasa-properti']);
    const list = body.portfolio.slice(0, 24);
    for (let i = 0; i < list.length; i++) {
      const item = list[i];
      const title = String(item.title || '').trim().slice(0, 120);
      if (!title) continue;
      const pid = slugifyId(item.id || title, i);
      const pkgKey = pkgMap[item.pkg] ? item.pkg : 'bisnis';
      const filterKey = filterMap.has(item.filter_key) ? item.filter_key : 'jasa-properti';
      const cleanDemoUrl = sanitizeCleanUrl(item.demo_url || ('/demo/' + pid), false);
      const cleanDomain = sanitizeCleanUrl(item.domain || '', true);
      stmts.push(
        env.DB.prepare(
          "INSERT INTO portfolio_items (id, title, category, filter_key, pkg, pkg_label, demo_url, domain, description, sort_order, is_active, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))"
        ).bind(pid, title, String(item.category || 'Umum').trim().slice(0, 80), filterKey, pkgKey, pkgMap[pkgKey], cleanDemoUrl, cleanDomain, String(item.description || '').trim().slice(0, 420), i + 1, item.is_active ? 1 : 0)
      );
    }
  } else if (section === 'faqs' && Array.isArray(body.faqs)) {
    stmts.push(env.DB.prepare('DELETE FROM faqs'));
    const list = body.faqs.slice(0, 30);
    for (let i = 0; i < list.length; i++) {
      const q = String(list[i].question || '').trim().slice(0, 240);
      const a = String(list[i].answer || '').trim().slice(0, 1000);
      if (!q || !a) continue;
      stmts.push(
        env.DB.prepare(
          "INSERT INTO faqs (question, answer, sort_order, is_active, updated_at) VALUES (?, ?, ?, 1, datetime('now'))"
        ).bind(q, a, i + 1)
      );
    }
  } else {
    return jsonResponse({ ok: false, error: 'Bagian yang disimpan tidak dikenali.' }, 400);
  }

  if (stmts.length > 0) await env.DB.batch(stmts);
  return jsonResponse({ ok: true, updated: stmts.length });
}
