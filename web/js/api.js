// Cliente mínimo para la API REST de Supabase (PostgREST). Solo lectura con la clave pública "anon".
const CFG = window.INTEL_CONFIG || {};

// Clave pública: la nueva "publishable" (sb_publishable_…) o la antigua "anon" (JWT).
const KEY = CFG.SUPABASE_KEY || CFG.SUPABASE_PUBLISHABLE_KEY || CFG.SUPABASE_ANON_KEY || "";
export const configured = Boolean(CFG.SUPABASE_URL && KEY);

export class ApiError extends Error {}

/**
 * rest("stories", [["select","*"],["module","eq.tech"]], {count:true, limit:24, offset:0})
 * Devuelve {rows, total}.
 */
export async function rest(table, params = [], { count = false, limit, offset } = {}) {
  if (!configured) throw new ApiError("Falta configurar SUPABASE_URL y SUPABASE_KEY en js/config.js");
  const qs = new URLSearchParams();
  for (const [k, v] of params) if (v !== undefined && v !== null && v !== "") qs.append(k, v);
  if (limit != null) qs.set("limit", String(limit));
  if (offset) qs.set("offset", String(offset));
  const url = `${CFG.SUPABASE_URL.replace(/\/$/, "")}/rest/v1/${table}?${qs}`;
  const headers = { apikey: KEY };
  // Las claves antiguas (JWT) también se envían como Bearer; las nuevas sb_publishable_ solo en "apikey".
  if (KEY.startsWith("eyJ")) headers.Authorization = `Bearer ${KEY}`;
  if (count) headers.Prefer = "count=exact";
  let res;
  try {
    res = await fetch(url, { headers });
  } catch (e) {
    throw new ApiError("No se pudo conectar con la base de datos: " + e.message);
  }
  if (!res.ok) {
    let msg = res.statusText;
    try { const j = await res.json(); msg = j.message || j.hint || msg; } catch { /* sin cuerpo */ }
    if (res.status === 503 || res.status === 540) msg += " (¿proyecto de Supabase en pausa?)";
    throw new ApiError(`Error ${res.status}: ${msg}`);
  }
  const rows = await res.json();
  let total = null;
  const cr = res.headers.get("content-range");
  if (cr && cr.includes("/")) {
    const t = cr.split("/")[1];
    total = t === "*" ? null : Number(t);
  }
  return { rows, total };
}

// Escapa un valor para usarlo dentro de or=(...) / filtros de PostgREST.
export function pgq(v) {
  return `"${String(v).replace(/["\\]/g, "").trim()}"`;
}

export function likeTerm(v) {
  return `*${String(v).replace(/[*"(),\\]/g, " ").trim()}*`;
}
