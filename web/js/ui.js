// Utilidades de presentación y componentes reutilizables. Todo texto externo pasa por esc().
const CFG = window.INTEL_CONFIG || {};
export const TZ = CFG.TIMEZONE || Intl.DateTimeFormat().resolvedOptions().timeZone;

export const TECH_CATEGORIES = [
  "Inteligencia Artificial", "Modelos de IA y LLM", "Microsoft / Windows / Azure", "Apple / iOS / macOS",
  "Google / Android / Cloud", "Amazon / AWS", "Procesadores (NVIDIA, AMD, Intel)", "Hardware y componentes",
  "Servidores, almacenamiento y centros de datos", "Redes y networking", "Linux y sistemas operativos",
  "Cloud Computing", "Virtualización y contenedores", "Software empresarial", "Bases de datos",
  "Programación y desarrollo", "Lanzamientos y productos", "Innovación tecnológica", "Otra tecnología",
];
export const CYBER_CATEGORIES = [
  "Cyberattacks", "Ransomware", "Data Breaches", "Data Leaks", "Zero-Day Vulnerabilities", "Exploited Vulnerabilities",
  "Critical CVEs", "Advanced Persistent Threats (APT)", "Phishing Campaigns", "Malware", "Spyware", "DDoS Attacks",
  "Supply Chain Attacks", "Cloud Security Incidents", "Network Security", "Identity and Access Management",
  "Credential Leaks", "Cyber Espionage", "Attacks against governments", "Attacks against financial institutions",
  "Attacks against healthcare organizations", "Attacks against technology companies", "Hacktivism", "Other security news",
];
export const LEVELS = ["Crítica", "Alta", "Media", "Baja"];
export const STATUSES = ["En investigación", "Confirmado", "Mitigado", "Sin información suficiente"];

export const FLAG_LABELS = {
  sin_ia: ["Sin análisis IA (clasificación automática provisional)", false],
  fecha_incierta: ["La fuente no indica fecha de publicación", false],
  fecha_futura: ["La fuente publicó una fecha inválida", false],
  posible_republicacion: ["Posible noticia antigua republicada", true],
  fuente_baja_confianza: ["Fuente de baja confianza", true],
  fuente_unica: ["Una sola fuente", false],
  atribucion_descartada: ["Atribución descartada: no consta en las fuentes", false],
  organizacion_no_verificada: ["Organización no confirmada en las fuentes", false],
  afirmacion_no_verificada: ["Afirmación NO verificada", true],
  respuesta_ia_incompleta: ["Análisis IA incompleto", false],
};

const ST_CLASS = { "Confirmado": "confirmado", "En investigación": "investigacion", "Mitigado": "mitigado", "Sin información suficiente": "sininfo" };
export function statusHtml(s) { return `<strong class="st ${ST_CLASS[s] || ""}">${esc(s)}</strong>`; }

export function filterBox(innerFormHtml, activeCount) {
  const mobile = window.matchMedia("(max-width: 860px)").matches;
  return `<details class="filter-box" ${!mobile || activeCount ? "open" : ""}><summary>Filtros${activeCount ? ` (${activeCount} activos)` : ""}<span>▾</span></summary>${innerFormHtml}</details>`;
}

const VERIF = { confirmado: "Confirmado oficialmente", reportado: "Reportado por medios", no_verificado: "No verificado" };

export function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

export function safeUrl(u) {
  try {
    const x = new URL(u);
    return x.protocol === "https:" || x.protocol === "http:" ? x.href : "#";
  } catch { return "#"; }
}

export function fmtDate(iso, withTime = true) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d)) return esc(iso);
  return d.toLocaleString("es", {
    timeZone: TZ, day: "2-digit", month: "short", year: "numeric",
    ...(withTime ? { hour: "2-digit", minute: "2-digit" } : {}),
  });
}

export function fmtDay(isoDay) {
  // fecha sin hora (YYYY-MM-DD): no aplicar zona horaria
  if (!isoDay) return "—";
  const [y, m, d] = isoDay.slice(0, 10).split("-").map(Number);
  return new Date(Date.UTC(y, m - 1, d)).toLocaleDateString("es", { timeZone: "UTC", day: "2-digit", month: "short", year: "numeric" });
}

export function rel(iso) {
  if (!iso) return "—";
  const diff = (Date.now() - new Date(iso).getTime()) / 1000;
  const fut = diff < 0;
  const a = Math.abs(diff);
  let t;
  if (a < 60) t = "unos segundos";
  else if (a < 3600) t = `${Math.round(a / 60)} min`;
  else if (a < 86400) t = `${Math.round(a / 3600)} h`;
  else t = `${Math.round(a / 86400)} d`;
  return fut ? `en ${t}` : `hace ${t}`;
}

export function levelBadge(level, score) {
  if (!level) return "";
  return `<span class="badge lvl lvl-${esc(level)}">${esc(level)}${score != null ? ` <span class="score">${score}</span>` : ""}</span>`;
}

export function flagChips(flags = []) {
  return (flags || [])
    .filter((f) => FLAG_LABELS[f] && f !== "fuente_unica")
    .map((f) => `<span class="chip flag ${FLAG_LABELS[f][1] ? "bad" : ""}" title="${esc(FLAG_LABELS[f][0])}">${esc(FLAG_LABELS[f][0])}</span>`)
    .join("");
}

export function cveChips(cves = [], max = 6) {
  return (cves || []).slice(0, max)
    .map((c) => `<a class="chip cve" href="https://nvd.nist.gov/vuln/detail/${esc(c)}" target="_blank" rel="noopener">${esc(c)}</a>`)
    .join("") + ((cves || []).length > max ? `<span class="chip">+${cves.length - max}</span>` : "");
}

export const STORY_SELECT =
  "*,articles(url,title,source_name,source_domain,source_tier,published_at,country)";

function primaryArticle(st) {
  const arts = (st.articles || []).slice().sort((a, b) => a.source_tier - b.source_tier);
  return arts[0];
}

function sourcesText(st) {
  const names = [...new Set((st.articles || []).map((a) => a.source_name))];
  if (!names.length) return "—";
  return names.slice(0, 3).join(", ") + (names.length > 3 ? ` +${names.length - 3}` : "");
}

export function storyCard(st) {
  const art = primaryArticle(st);
  const title = st.title_es || st.title_original;
  const cyber = st.module === "cyber";
  const facts = [];
  if (cyber) {
    if (st.affected_org) facts.push(["Afectado", esc(st.affected_org)]);
    if (st.attack_type) facts.push(["Tipo de ataque", esc(st.attack_type)]);
    if (st.country) facts.push(["País", esc(st.country)]);
    if (st.status) facts.push(["Estado", statusHtml(st.status)]);
    if (st.threat_actor) facts.push(["Grupo atacante", `${esc(st.threat_actor)}${st.actor_attribution ? ` <small class="note">(${esc(st.actor_attribution)})</small>` : ""}`]);
    if (st.incident_date) facts.push(["Fecha incidente", fmtDay(st.incident_date)]);
    if (st.verification) facts.push(["Verificación", esc(VERIF[st.verification] || st.verification)]);
  }
  return `
  <article class="card lvl-${esc(st.importance_level || "Baja")}">
    <div class="top">
      ${levelBadge(st.importance_level, st.importance_score)}
      ${st.category ? `<span class="chip cat">${esc(st.category)}</span>` : ""}
      ${st.source_count > 1 ? `<span class="chip ok" title="Fuentes independientes">${st.source_count} fuentes</span>` : ""}
    </div>
    <h3><a href="#/story/${st.id}">${esc(title)}</a></h3>
    ${st.title_es && st.title_es !== st.title_original ? `<div class="orig">${esc(st.title_original)}</div>` : ""}
    ${st.summary_es ? `<p class="summary">${esc(st.summary_es)}</p>` : ""}
    ${facts.length ? `<div class="facts">${facts.map(([k, v]) => `<div><span>${k}</span>${v}</div>`).join("")}</div>` : ""}
    ${cyber && st.impact ? `<div class="meta"><span>Impacto: <b>${esc(st.impact)}</b></span></div>` : ""}
    <div class="meta">
      <span>Publicado: <b>${fmtDate(st.published_at)}</b></span>
      <span>Fuente: <b>${esc(sourcesText(st))}</b></span>
      ${!cyber && st.region ? `<span>Región: <b>${esc(st.region)}</b></span>` : ""}
      ${st.last_updated && st.first_seen && new Date(st.last_updated) - new Date(st.first_seen) > 3600e3 ? `<span>Actualizada ${rel(st.last_updated)}</span>` : ""}
    </div>
    <div class="foot">
      ${cveChips(st.cves)}
      ${flagChips(st.flags)}
      ${(st.tags || []).slice(0, 4).map((t) => `<span class="chip tag">#${esc(t)}</span>`).join("")}
      <span class="links">
        <a href="#/story/${st.id}">Detalle</a>
        ${art ? `<a href="${esc(safeUrl(art.url))}" target="_blank" rel="noopener noreferrer">Fuente original ↗</a>` : ""}
      </span>
    </div>
  </article>`;
}

export function storyRow(st) {
  return `<div class="row-item">
    ${levelBadge(st.importance_level, st.importance_score)}
    <div><a class="t" href="#/story/${st.id}">${esc(st.title_es || st.title_original)}</a>
      <div class="sub">${esc(st.category || "")}${st.affected_org ? " · " + esc(st.affected_org) : ""}${st.country ? " · " + esc(st.country) : ""}</div></div>
    <span class="when">${rel(st.first_seen)}</span>
  </div>`;
}

export function bars(items, cls = "") {
  const max = Math.max(1, ...items.map((i) => i.n));
  return `<div class="bars">${items.map((i) => `
    <div class="bar ${cls}"><span class="name" title="${esc(i.name)}">${esc(i.name)}</span>
      <div class="track"><div class="fill" style="width:${(100 * i.n) / max}%"></div></div>
      <span class="n">${i.n}</span></div>`).join("")}</div>`;
}

export function cvssClass(score, sev) {
  const s = Number(score);
  if (sev === "CRITICAL" || s >= 9) return "c";
  if (sev === "HIGH" || s >= 7) return "h";
  if (sev === "MEDIUM" || s >= 4) return "m";
  return "l";
}

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

export function loading(text = "Cargando…") { return `<div class="loading">${esc(text)}</div>`; }
export function errorBox(e) { return `<div class="error-box">⚠ ${esc(e.message || e)}</div>`; }
export function empty(text = "No hay resultados con estos filtros.") { return `<div class="empty">${esc(text)}</div>`; }

export function options(list, selected, placeholder = "Todas") {
  return `<option value="">${esc(placeholder)}</option>` + list.map((o) => {
    const [v, label] = Array.isArray(o) ? o : [o, o];
    return `<option value="${esc(v)}" ${String(v) === String(selected ?? "") ? "selected" : ""}>${esc(label)}</option>`;
  }).join("");
}

// Inicio del día de hoy en la zona horaria configurada, como ISO UTC.
export function startOfTodayISO() {
  const now = new Date();
  const parts = new Intl.DateTimeFormat("en-CA", { timeZone: TZ, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).formatToParts(now);
  const g = (t) => Number(parts.find((p) => p.type === t).value);
  const msSinceMidnight = (g("hour") * 60 + g("minute")) * 60e3 + now.getSeconds() * 1e3;
  return new Date(now.getTime() - msSinceMidnight).toISOString();
}

// Convierte "YYYY-MM-DD" (fecha local del usuario) a ISO UTC del inicio/fin del día.
export function dayBoundISO(day, end = false) {
  if (!day) return "";
  const d = new Date(`${day}T${end ? "23:59:59" : "00:00:00"}`);
  return isNaN(d) ? "" : d.toISOString();
}
