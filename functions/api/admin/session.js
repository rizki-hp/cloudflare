/**
 * GET /api/admin/session — Cek status login admin
 */
import { verifyAdminSession, jsonResponse } from '../_auth.js';

export async function onRequestGet(context) {
  const isAuthed = await verifyAdminSession(context.request, context.env);
  return jsonResponse({ authenticated: isAuthed }, 200);
}
