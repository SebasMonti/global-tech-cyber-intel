import { configured, likeTerm, rest } from "./api.js";
import {
  $, $$, CYBER_CATEGORIES, FLAG_LABELS, LEVELS, STATUSES, STORY_SELECT, TECH_CATEGORIES, bars, cveChips,
  cvssClass, dayBoundISO, empty, errorBox, esc, flagChips, fmtDate, fmtDay, levelBadge, loading, options, rel,
  filterBox, safeUrl, startOfTodayISO, statusHtml, storyCard, storyRow,
} from "./ui.js";

const PAGE = 24;
const view = $("#view");
let lastListHash = "#/overview";
let health = null;

// ============================================================ Router
const routes = { overview, tech: (p) => newsPage("tech", p), cyber: (p) => newsPage("cyber", p), cve: cvePage, history, status: statusPage, search: searchPage };

function parseHash() {
  const h = location.hash || "#/overview";
  const [path, query = ""] = h.slice(2).split("?");
  const [route, id] = path.split("/");
  return { route: route || "overview", id, params: new URLSearchParams(query) };
}

async function router() {
  const { route, id, params } = parseHash();
  $("#sidebar").classList.remove("open");
  if (route === "story") {
    if (!view.dataset.rendered) await renderRoute("overview", new URLSearchParams());
    return openStory(id);
  }
  closeModal(false);
  lastListHash = location.hash || "#/overview";
  await renderRoute(route, params);
}

async function renderRoute(route, params) {
  const fn = routes[route] || overview;
  $$("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.route === route));
  view.dataset.rendered = "1";
  if (!configured) {
    view.innerHTML = setupHelp();
    return;
  }
  try {
    await fn(params);
  } catch (e) {
    console.error(e);
    view.innerHTML = errorBox(e);
  }
  view.focus({ preventScroll: true });
}

function setHashParams(route, obj) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(obj)) if (v) p.set(k, v);
  const q = p.toString();
  location.hash = `#/${route}${q ? "?" + q : ""}`;
}

function readForm(form) {
  const out = {};
  for (const el of form.elements) {
    if (!el.name) continue;
    out[el.name] = el.type === "checkbox" ? (el.checked ? "1" : "") : el.value.trim();
  }
  return out;
}

// ============================================================ Health / status
async function loadHealth() {
  try {
    const [{ rows: [ov] }, { rows: last }] = await Promise.all([rest("v_overview"), rest("v_last_runs")]);
    health = { ov, last };
  } catch (e) {
    health = { error: e };
  }
  renderHealth();
  return health;
}

function renderHealth() {
  const foot = $("#sidebar-status");
  const banner = $("#banner");
  const meta = $("#topbar-meta");
  if (!health || health.error) {
    foot.innerHTML = `<div class="pulse err"></div><span>Sin conexión</span>`;
    banner.innerHTML = health?.error ? `<div class="banner err">⚠ ${esc(health.error.message)}</div>` : "";
    return;
  }
  const { ov, last } = health;
  const msgs = [];
  let level = "ok";
  if (!last.length) {
    msgs.push(["info", "Todavía no hay ejecuciones registradas. La primera recolección llenará el dashboard (ejecuta el workflow «Collect» en GitHub Actions o espera al siguiente ciclo horario)."]);
    level = "warn";
  } else {
    const ageH = ov.last_success ? (Date.now() - new Date(ov.last_success)) / 3600e3 : Infinity;
    if (ageH > 2.5) {
      msgs.push(["err", `La recolección no se completa con éxito desde ${ov.last_success ? fmtDate(ov.last_success) + " (" + rel(ov.last_success) + ")" : "nunca"}. Revisa GitHub Actions y la página Estado del sistema.`]);
      level = "err";
    }
    const failed = last.filter((r) => r.status === "error");
    const partial = last.filter((r) => r.status === "partial");
    if (failed.length) {
      msgs.push(["err", `Errores en la última ejecución de: ${failed.map((r) => r.job).join(", ")}. <a href="#/status">Ver detalle</a>`]);
      level = "err";
    } else if (partial.length) {
      const n = partial.reduce((s, r) => s + (r.errors?.length || 0), 0);
      msgs.push(["warn", `Última recolección completada con ${n} incidencia(s) (fuentes caídas o cuota de IA). <a href="#/status">Ver detalle</a>`]);
      if (level === "ok") level = "warn";
    }
  }
  banner.innerHTML = msgs.map(([cls, m]) => `<div class="banner ${cls}">${cls === "info" ? "ℹ" : "⚠"} <span>${m}</span></div>`).join("");
  foot.innerHTML = `<div class="pulse ${level}"></div><span>${ov.last_success ? "Actualizado " + rel(ov.last_success) : "Sin datos aún"}</span>`;
  meta.innerHTML = `Última: ${ov.last_success ? fmtDate(ov.last_success) : "—"}<br>Próxima: ${nextRunText(ov.next_run)}`;
}

function nextRunText(next) {
  const minute = (window.INTEL_CONFIG || {}).CRON_MINUTE ?? 17;
  let t = next ? new Date(next) : null;
  if (!t || t < new Date(Date.now() - 20 * 60e3)) {
    t = new Date();
    t.setUTCMinutes(minute, 0, 0);
    if (t <= new Date()) t = new Date(t.getTime() + 3600e3);
  } else if (t < new Date()) {
    return "en curso…";
  }
  return `${fmtDate(t.toISOString())} (${rel(t.toISOString())})`;
}

// ============================================================ Overview
async function overview() {
  view.innerHTML = `<div class="page-head"><div><h1>Overview</h1><p>Panorama mundial de tecnología y ciberseguridad, actualizado cada hora.</p></div></div>${loading()}`;
  const today = startOfTodayISO();
  const since24 = new Date(Date.now() - 24 * 3600e3).toISOString();
  const [h, crit, cyber24, tech24, top, latestCyber, cats, kev] = await Promise.all([
    health ? Promise.resolve(health) : loadHealth(),
    rest("stories", [["select", "id"], ["importance_level", "eq.Crítica"], ["first_seen", `gte.${today}`]], { count: true, limit: 1 }),
    rest("stories", [["select", "id"], ["module", "eq.cyber"], ["first_seen", `gte.${since24}`]], { count: true, limit: 1 }),
    rest("stories", [["select", "id"], ["module", "eq.tech"], ["first_seen", `gte.${since24}`]], { count: true, limit: 1 }),
    rest("stories", [["select", STORY_SELECT], ["first_seen", `gte.${since24}`], ["order", "importance_score.desc.nullslast,published_at.desc"]], { limit: 6 }),
    rest("stories", [["select", "id,title_es,title_original,importance_level,importance_score,category,affected_org,country,first_seen"], ["module", "eq.cyber"], ["order", "first_seen.desc,importance_score.desc"]], { limit: 10 }),
    rest("v_category_counts", [["order", "last_7d.desc"]]),
    rest("vulnerabilities", [["select", "cve_id,kev_name,vendor,product,cvss_score,severity,kev_date_added"], ["kev", "is.true"], ["order", "kev_date_added.desc.nullslast,priority_score.desc"]], { limit: 8 }),
  ]);
  const ov = h.ov || {};
  const kpi = (label, value, sub = "", color = "", small = false) =>
    `<div class="kpi" style="${color ? `--kc:${color}` : ""}"><div class="label">${label}</div><div class="value ${small ? "small" : ""}">${value}</div><div class="sub">${sub}</div></div>`;

  const catData = (m) => cats.rows.filter((r) => r.module === m && r.last_7d > 0).slice(0, 12).map((r) => ({ name: r.category, n: r.last_7d }));

  view.innerHTML = `
  <div class="page-head"><div><h1>Overview</h1><p>Panorama mundial de tecnología y ciberseguridad, actualizado cada hora.</p></div></div>
  <div class="kpis">
    ${kpi("Noticias tecnológicas", ov.tech_total ?? 0, `+${tech24.total ?? 0} en 24 h`, "var(--accent)")}
    ${kpi("Incidentes de ciberseguridad", ov.cyber_total ?? 0, `+${cyber24.total ?? 0} en 24 h`, "var(--crit)")}
    ${kpi("Críticas hoy", crit.total ?? 0, "nivel Crítica, ambos módulos", "var(--crit)")}
    ${kpi("Incidentes últimas 24 h", cyber24.total ?? 0, "ciberseguridad", "var(--high)")}
    ${kpi("Nuevas en CISA KEV (7 días)", ov.kev_7d ?? 0, `${ov.kev_total ?? 0} en el catálogo`, "var(--high)")}
    ${kpi("Última actualización", ov.last_success ? rel(ov.last_success) : "—", ov.last_success ? fmtDate(ov.last_success) : "sin ejecuciones", "var(--ok)", true)}
    ${kpi("Próxima actualización", nextRunText(ov.next_run).split(" (")[0], "cada hora en el servidor", "var(--info)", true)}
  </div>

  <h2 class="section">Noticias más importantes de la jornada <a href="#/history?range=1">ver todas</a></h2>
  ${top.rows.length ? `<div class="cards">${top.rows.map(storyCard).join("")}</div>` : empty("Aún no hay noticias en las últimas 24 horas.")}

  <div class="grid-2" style="margin-top:8px">
    <div>
      <h2 class="section">Últimos incidentes de ciberseguridad <a href="#/cyber?sort=recent">ver todos</a></h2>
      <div class="panel list-compact">${latestCyber.rows.length ? latestCyber.rows.map(storyRow).join("") : empty("Sin incidentes registrados.")}</div>
    </div>
    <div>
      <h2 class="section">Distribución por categoría (7 días)</h2>
      <div class="panel">
        <div class="tabs" id="cat-tabs"><button class="on" data-m="tech">Tecnología</button><button data-m="cyber">Ciberseguridad</button></div>
        <div id="cat-bars" style="margin-top:14px"></div>
      </div>
    </div>
  </div>

  <h2 class="section">Vulnerabilidades explotadas activamente (CISA KEV) <a href="#/cve?kev=1&sort=kev">ver todas</a></h2>
  <div class="panel list-compact">${kev.rows.length ? kev.rows.map((v) => `
    <div class="row-item">
      <span class="cvss ${cvssClass(v.cvss_score, v.severity)}">${v.cvss_score ?? "n/d"}</span>
      <div><a class="t mono" href="https://nvd.nist.gov/vuln/detail/${esc(v.cve_id)}" target="_blank" rel="noopener">${esc(v.cve_id)}</a>
        <div class="sub">${esc(v.kev_name || [v.vendor, v.product].filter(Boolean).join(" "))}</div></div>
      <span class="when">${v.kev_date_added ? fmtDay(v.kev_date_added) : ""}</span>
    </div>`).join("") : empty("Sin datos de CISA KEV todavía.")}</div>`;

  const drawCats = (m) => {
    const d = catData(m);
    $("#cat-bars").innerHTML = d.length ? bars(d, m === "cyber" ? "cyber" : "") : empty("Sin datos en los últimos 7 días.");
  };
  drawCats("tech");
  $$("#cat-tabs button").forEach((b) => b.addEventListener("click", () => {
    $$("#cat-tabs button").forEach((x) => x.classList.toggle("on", x === b));
    drawCats(b.dataset.m);
  }));
}

// ============================================================ News pages
async function facets(module) {
  const { rows } = await rest("v_facets", [["module", `eq.${module}`], ["order", "n.desc"]], { limit: 2000 });
  const by = {};
  for (const r of rows) (by[r.facet] ||= []).push(r.value);
  return by;
}

function storyParams(module, f) {
  let select = STORY_SELECT;
  const p = [];
  if (module) p.push(["module", `eq.${module}`]);
  if (f.category) p.push(["category", `eq.${f.category}`]);
  if (f.level) p.push(["importance_level", `eq.${f.level}`]);
  if (f.from) p.push(["published_at", `gte.${dayBoundISO(f.from)}`]);
  if (f.to) p.push(["published_at", `lte.${dayBoundISO(f.to, true)}`]);
  if (f.source) {
    select += ",src:articles!inner(source_name)";
    p.push(["src.source_name", `eq.${f.source}`]);
  }
  if (f.attack) p.push(["attack_type", `eq.${f.attack}`]);
  if (f.country) p.push(["country", `eq.${f.country}`]);
  if (f.status) p.push(["status", `eq.${f.status}`]);
  if (f.actor) p.push(["threat_actor", `eq.${f.actor}`]);
  if (f.org) p.push(["affected_org", `ilike.${likeTerm(f.org)}`]);
  if (f.cve) p.push(["cves", `cs.{${f.cve.toUpperCase().replace(/[^A-Z0-9-]/g, "")}}`]);
  if (f.q) {
    const t = likeTerm(f.q);
    const cols = ["title_es", "title_original", "summary_es", "affected_org", "threat_actor", "category"];
    p.push(["or", `(${cols.map((c) => `${c}.ilike."${t}"`).join(",")})`]);
  }
  p.unshift(["select", select]);
  p.push(["order", f.sort === "recent" ? "first_seen.desc,importance_score.desc" : "importance_score.desc.nullslast,published_at.desc"]);
  return p;
}

async function newsPage(module, params) {
  const f = Object.fromEntries(params.entries());
  const active = Object.entries(f).filter(([k, v]) => v && !['sort', 'range'].includes(k)).length;
  const cyber = module === "cyber";
  view.innerHTML = loading();
  const fc = await facets(module);
  const cats = cyber ? CYBER_CATEGORIES : TECH_CATEGORIES;
  view.innerHTML = `
  <div class="page-head"><div>
    <h1>${cyber ? "Cybersecurity &amp; Hacking News" : "Technology News"}</h1>
    <p>${cyber ? "Ataques, filtraciones, vulnerabilidades explotadas y amenazas en todo el mundo." : "Lo más relevante del sector tecnológico mundial, resumido en español."}</p>
  </div></div>
  ${filterBox(`  <form class="filters" id="filters">
    <label>Palabras clave<input name="q" value="${esc(f.q || "")}" placeholder="${cyber ? "LockBit, hospital, VPN…" : "GPU, Azure, Llama…"}"></label>
    ${cyber ? `
      <label>Tipo de ataque<select name="attack">${options(fc.attack_type || [], f.attack, "Todos")}</select></label>
      <label>País<select name="country">${options(fc.country || [], f.country, "Todos")}</select></label>
      <label>Empresa afectada<input name="org" value="${esc(f.org || "")}" placeholder="Nombre"></label>
      <label>Severidad<select name="level">${options(LEVELS, f.level, "Todas")}</select></label>
      <label>CVE<input name="cve" value="${esc(f.cve || "")}" placeholder="CVE-2026-…"></label>
      <label>Grupo atacante<select name="actor">${options(fc.threat_actor || [], f.actor, "Todos")}</select></label>
      <label>Estado<select name="status">${options(STATUSES, f.status, "Todos")}</select></label>
      <label>Categoría<select name="category">${options(cats, f.category, "Todas")}</select></label>`
    : `
      <label>Categoría<select name="category">${options(cats, f.category, "Todas")}</select></label>
      <label>Fuente<select name="source">${options(fc.source || [], f.source, "Todas")}</select></label>
      <label>Importancia<select name="level">${options(LEVELS, f.level, "Todas")}</select></label>`}
    <label>Desde<input type="date" name="from" value="${esc(f.from || "")}"></label>
    <label>Hasta<input type="date" name="to" value="${esc(f.to || "")}"></label>
    <label>Orden<select name="sort">${options([["", "Más importantes"], ["recent", "Más recientes"]], f.sort || "", "Más importantes").replace(/<option value="">Más importantes<\/option>/, "")}</select></label>
    <div class="actions"><button class="btn primary" type="submit">Aplicar</button><button class="btn ghost" type="button" id="reset">Limpiar</button></div>
  </form>`, active)}
  <div class="result-meta"><span id="count">…</span></div>
  <div class="cards" id="list">${loading()}</div>
  <div class="more" id="more"></div>`;

  $("#filters").addEventListener("submit", (e) => { e.preventDefault(); setHashParams(module, readForm(e.target)); });
  $("#reset").addEventListener("click", () => setHashParams(module, {}));
  await pagedList(() => storyParams(module, f), $("#list"), $("#more"), $("#count"), storyCard, "noticias");
}

async function pagedList(paramsFn, listEl, moreEl, countEl, render, noun, table = "stories") {
  let offset = 0;
  const load = async (first) => {
    moreEl.innerHTML = loading();
    try {
      const { rows, total } = await rest(table, paramsFn(), { count: true, limit: PAGE, offset });
      if (first) listEl.innerHTML = "";
      listEl.insertAdjacentHTML("beforeend", rows.map(render).join(""));
      offset += rows.length;
      if (countEl) countEl.textContent = `${total ?? offset} ${noun}`;
      if (first && !rows.length) listEl.innerHTML = empty();
      moreEl.innerHTML = total != null && offset < total ? `<button class="btn">Cargar más (${total - offset} restantes)</button>` : "";
      moreEl.querySelector("button")?.addEventListener("click", () => load(false));
    } catch (e) {
      moreEl.innerHTML = "";
      if (first) listEl.innerHTML = errorBox(e); else moreEl.innerHTML = errorBox(e);
    }
  };
  await load(true);
}

// ============================================================ CVE page
function vulnParams(f) {
  const p = [["select", "*"]];
  if (f.severity) p.push(["severity", `eq.${f.severity}`]);
  if (f.kev) p.push(["kev", "is.true"]);
  if (f.min) p.push(["cvss_score", `gte.${Number(f.min) || 0}`]);
  if (f.from) p.push(["published_at", `gte.${dayBoundISO(f.from)}`]);
  if (f.to) p.push(["published_at", `lte.${dayBoundISO(f.to, true)}`]);
  if (f.q) {
    const t = likeTerm(f.q);
    p.push(["or", `(${["cve_id", "vendor", "product", "description", "kev_name"].map((c) => `${c}.ilike."${t}"`).join(",")})`]);
  }
  const order = { recent: "published_at.desc.nullslast", kev: "kev_date_added.desc.nullslast,priority_score.desc", cvss: "cvss_score.desc.nullslast,published_at.desc" }[f.sort]
    || "priority_score.desc,published_at.desc.nullslast";
  p.push(["order", order]);
  return p;
}

function vulnRow(v) {
  const products = (v.affected_products || []).slice(0, 4).join(", ") || [v.vendor, v.product].filter(Boolean).join(" ") || "—";
  return `<tr>
    <td data-l="CVE" class="mono"><a href="${esc(safeUrl(v.source_url || `https://nvd.nist.gov/vuln/detail/${v.cve_id}`))}" target="_blank" rel="noopener">${esc(v.cve_id)}</a>
      ${v.kev ? `<div class="kev">● CISA KEV</div>` : ""}</td>
    <td data-l="CVSS"><span class="cvss ${cvssClass(v.cvss_score, v.severity)}">${v.cvss_score ?? "n/d"}</span>
      <div class="note">${esc(v.severity === "SIN_PUNTUACION" ? "sin puntuación" : v.severity || "")}${v.cvss_version ? " · v" + esc(v.cvss_version) : ""}</div></td>
    <td data-l="Descripción" class="desc">${esc(v.description_es || v.description || v.kev_name || "—")}
      ${v.description_es ? `<div class="note">Traducción automática de la descripción oficial (NVD).</div>` : ""}</td>
    <td data-l="Productos">${esc(products)}</td>
    <td data-l="Explotación">${esc(v.exploitation_status || "—")}${v.kev && v.kev_ransomware === "Known" ? `<div class="kev">Usada en ransomware</div>` : ""}
      ${v.kev_due_date ? `<div class="note">Plazo CISA: ${fmtDay(v.kev_due_date)}</div>` : ""}</td>
    <td data-l="Publicada" class="mono">${v.published_at ? fmtDate(v.published_at, false) : v.kev_date_added ? "KEV " + fmtDay(v.kev_date_added) : "—"}</td>
    <td data-l="Prioridad" class="mono">${v.priority_score}</td>
  </tr>`;
}

async function cvePage(params) {
  const f = Object.fromEntries(params.entries());
  const active = Object.entries(f).filter(([k, v]) => v && !['sort', 'range'].includes(k)).length;
  view.innerHTML = `
  <div class="page-head"><div><h1>CVE &amp; Vulnerabilities</h1>
    <p>Fuentes oficiales: NIST NVD, catálogo CISA KEV (explotación confirmada) y FIRST EPSS (probabilidad de explotación).</p></div></div>
  ${filterBox(`  <form class="filters" id="filters">
    <label>Buscar<input name="q" value="${esc(f.q || "")}" placeholder="CVE, fabricante, producto…"></label>
    <label>Severidad<select name="severity">${options([["CRITICAL", "Crítica"], ["HIGH", "Alta"], ["MEDIUM", "Media"], ["LOW", "Baja"]], f.severity, "Todas")}</select></label>
    <label>CVSS mínimo<input type="number" step="0.1" min="0" max="10" name="min" value="${esc(f.min || "")}"></label>
    <label>Desde<input type="date" name="from" value="${esc(f.from || "")}"></label>
    <label>Hasta<input type="date" name="to" value="${esc(f.to || "")}"></label>
    <label>Orden<select name="sort">${options([["recent", "Más recientes"], ["kev", "Añadidas a KEV"], ["cvss", "CVSS"]], f.sort, "Prioridad")}</select></label>
    <label class="check"><input type="checkbox" name="kev" ${f.kev ? "checked" : ""}> Solo explotadas activamente</label>
    <div class="actions"><button class="btn primary" type="submit">Aplicar</button><button class="btn ghost" type="button" id="reset">Limpiar</button></div>
  </form>`, active)}
  <div class="result-meta"><span id="count">…</span><span class="note">Prioridad = CVSS + explotación confirmada (KEV) + probabilidad EPSS.</span></div>
  <div class="table-wrap"><table class="responsive"><thead><tr><th>CVE</th><th>CVSS</th><th>Descripción</th><th>Productos afectados</th><th>Explotación</th><th>Publicación</th><th>Prior.</th></tr></thead>
  <tbody id="list"></tbody></table></div>
  <div class="more" id="more"></div>`;
  $("#filters").addEventListener("submit", (e) => { e.preventDefault(); setHashParams("cve", readForm(e.target)); });
  $("#reset").addEventListener("click", () => setHashParams("cve", {}));
  await pagedList(() => vulnParams(f), $("#list"), $("#more"), $("#count"), vulnRow, "vulnerabilidades", "vulnerabilities");
  if (!$("#list").querySelector("tr")) $("#list").innerHTML = `<tr><td colspan="7">${empty()}</td></tr>`;
}

// ============================================================ History
async function history(params) {
  const f = Object.fromEntries(params.entries());
  const active = Object.entries(f).filter(([k, v]) => v && !['sort', 'range'].includes(k)).length;
  const range = f.range || (f.from ? "custom" : "7");
  let from = f.from, to = f.to;
  if (range !== "custom") {
    const d = new Date(Date.now() - (Number(range) - 1) * 86400e3);
    from = d.toLocaleDateString("en-CA");
    to = new Date().toLocaleDateString("en-CA");
  }
  view.innerHTML = `
  <div class="page-head"><div><h1>History</h1><p>Archivo completo: las noticias no se eliminan automáticamente.</p></div></div>
  ${filterBox(`  <form class="filters" id="filters">
    <label>Periodo<select name="range">${options([["1", "Hoy / 24 h"], ["7", "Últimos 7 días"], ["30", "Últimos 30 días"], ["90", "Últimos 90 días"], ["365", "Último año"], ["custom", "Personalizado"]], range, "Últimos 7 días").replace(/<option value="">[^<]*<\/option>/, "")}</select></label>
    <label>Desde<input type="date" name="from" value="${esc(from || "")}"></label>
    <label>Hasta<input type="date" name="to" value="${esc(to || "")}"></label>
    <label>Módulo<select name="module">${options([["tech", "Tecnología"], ["cyber", "Ciberseguridad"]], f.module, "Ambos")}</select></label>
    <label>Importancia<select name="level">${options(LEVELS, f.level, "Todas")}</select></label>
    <label>Palabras clave<input name="q" value="${esc(f.q || "")}"></label>
    <div class="actions"><button class="btn primary" type="submit">Aplicar</button></div>
  </form>`, active)}
  <div class="panel"><div class="result-meta" style="margin:0 0 4px"><strong>Volumen diario</strong>
    <span class="legend"><span><i style="background:#22d3ee88"></i>Tecnología</span><span><i style="background:#ff4d5e99"></i>Ciberseguridad</span></span></div>
    <div id="chart">${loading()}</div></div>
  <div class="result-meta" style="margin-top:16px"><span id="count">…</span></div>
  <div id="list"></div><div class="more" id="more"></div>`;

  const form = $("#filters");
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const v = readForm(form);
    if (v.range !== "custom") { delete v.from; delete v.to; }
    setHashParams("history", v);
  });
  form.elements.from.addEventListener("change", () => (form.elements.range.value = "custom"));
  form.elements.to.addEventListener("change", () => (form.elements.range.value = "custom"));

  // Gráfico diario
  const dp = [["order", "day.asc"]];
  if (from) dp.push(["day", `gte.${from}`]);
  if (to) dp.push(["day", `lte.${to}`]);
  if (f.module) dp.push(["module", `eq.${f.module}`]);
  const { rows: days } = await rest("v_daily_counts", dp, { limit: 1000 });
  const map = {};
  for (const r of days) (map[r.day] ||= { tech: 0, cyber: 0 })[r.module] = r.total;
  const list = [];
  for (let d = new Date(from + "T00:00:00Z"); d <= new Date(to + "T00:00:00Z") && list.length < 400; d = new Date(d.getTime() + 86400e3)) {
    const k = d.toISOString().slice(0, 10);
    list.push({ k, ...(map[k] || { tech: 0, cyber: 0 }) });
  }
  const max = Math.max(1, ...list.map((x) => x.tech + x.cyber));
  $("#chart").innerHTML = list.length ? `<div class="chart">${list.map((x) => `
      <div class="col" title="${fmtDay(x.k)}: ${x.tech} tecnología, ${x.cyber} ciberseguridad">
        <div class="seg t" style="height:${(100 * x.tech) / max}%"></div><div class="seg c" style="height:${(100 * x.cyber) / max}%"></div>
      </div>`).join("")}</div>
      <div class="chart-axis"><span>${fmtDay(list[0].k)}</span><span>máx. ${max}/día</span><span>${fmtDay(list[list.length - 1].k)}</span></div>` : empty();

  // Listado agrupado por día
  let lastDay = "";
  const render = (st) => {
    const day = new Date(st.first_seen).toLocaleDateString("es", { weekday: "long", day: "numeric", month: "long", year: "numeric" });
    const head = day !== lastDay ? `<div class="day-head">${esc(day)}</div>` : "";
    lastDay = day;
    return head + `<div class="panel list-compact" style="padding:4px 14px;border-radius:8px;margin-bottom:4px">${storyRow(st)}</div>`;
  };
  const sp = () => {
    const p = [["select", "id,title_es,title_original,importance_level,importance_score,category,affected_org,country,first_seen,module"]];
    if (from) p.push(["first_seen", `gte.${dayBoundISO(from)}`]);
    if (to) p.push(["first_seen", `lte.${dayBoundISO(to, true)}`]);
    if (f.module) p.push(["module", `eq.${f.module}`]);
    if (f.level) p.push(["importance_level", `eq.${f.level}`]);
    if (f.q) {
      const t = likeTerm(f.q);
      p.push(["or", `(title_es.ilike."${t}",title_original.ilike."${t}",summary_es.ilike."${t}")`]);
    }
    p.push(["order", "first_seen.desc"]);
    return p;
  };
  await pagedList(sp, $("#list"), $("#more"), $("#count"), render, "registros en el periodo");
}

// ============================================================ Status
async function statusPage() {
  view.innerHTML = loading();
  await loadHealth();
  const [{ rows: runs }, { rows: sources }] = await Promise.all([
    rest("runs", [["select", "*"], ["order", "started_at.desc"]], { limit: 60 }),
    rest("source_health", [["select", "*"], ["order", "consecutive_failures.desc,name.asc"]], { limit: 500 }),
  ]);
  const badge = (s) => `<span class="chip ${s === "success" ? "ok" : s === "partial" ? "flag" : s === "error" ? "flag bad" : ""}">${esc({ success: "Correcta", partial: "Parcial", error: "Error", running: "En curso" }[s] || s)}</span>`;
  const dur = (r) => r.finished_at ? `${Math.round((new Date(r.finished_at) - new Date(r.started_at)) / 1000)} s` : "—";
  const statTxt = (r) => {
    const s = r.stats || {};
    if (r.job === "vulns") return `KEV nuevas ${s.kev_new ?? 0} · NVD guardadas ${s.nvd_saved ?? 0} · EPSS ${s.epss_updated ?? 0}`;
    if (r.job === "notify") return `enviadas ${s.sent ?? 0}`;
    return `fuentes ${(s.sources ?? 0) - (s.sources_failed ?? 0)}/${s.sources ?? 0} · artículos nuevos ${s.new_articles ?? 0} · historias nuevas ${s.new_stories ?? 0} · actualizadas ${s.updated_stories ?? 0} · IA ${s.ai_analyzed ?? 0}${s.ai_failed ? ` (pend. ${s.ai_failed})` : ""}`;
  };
  view.innerHTML = `
  <div class="page-head"><div><h1>Estado del sistema</h1><p>Registro de ejecuciones automáticas y salud de cada fuente.</p></div></div>
  <h2 class="section">Últimas ejecuciones</h2>
  <div class="table-wrap"><table class="responsive"><thead><tr><th>Inicio</th><th>Trabajo</th><th>Estado</th><th>Duración</th><th>Resultado</th><th>Incidencias</th></tr></thead><tbody>
  ${runs.map((r) => `<tr><td data-l="Inicio" class="mono">${fmtDate(r.started_at)}</td><td data-l="Trabajo">${esc(r.job)}</td><td data-l="Estado">${badge(r.status)}</td>
    <td data-l="Duración" class="mono">${dur(r)}</td><td data-l="Resultado">${esc(statTxt(r))}</td>
    <td data-l="Incidencias">${(r.errors || []).length ? `<details><summary>${r.errors.length}</summary><div class="note">${r.errors.map((e) => esc(e)).join("<br>")}</div></details>` : "—"}</td></tr>`).join("") || `<tr><td colspan="6">${empty("Sin ejecuciones todavía.")}</td></tr>`}
  </tbody></table></div>
  <h2 class="section">Fuentes</h2>
  <div class="table-wrap"><table class="responsive"><thead><tr><th>Fuente</th><th>Módulo</th><th>Último OK</th><th>Ítems</th><th>Fallos seguidos</th><th>Último error</th></tr></thead><tbody>
  ${sources.map((s) => `<tr><td data-l="Fuente">${esc(s.name)}</td><td data-l="Módulo">${esc(s.module)}</td><td data-l="Último OK" class="mono">${s.last_ok ? rel(s.last_ok) : "nunca"}</td>
    <td data-l="Ítems" class="mono">${s.items_last ?? "—"}</td><td data-l="Fallos" class="mono" style="color:${s.consecutive_failures ? "var(--crit)" : "inherit"}">${s.consecutive_failures}</td>
    <td data-l="Error" class="note">${s.consecutive_failures ? esc(s.last_error || "") + (s.last_error_at ? ` (${rel(s.last_error_at)})` : "") : "—"}</td></tr>`).join("") || `<tr><td colspan="6">${empty("Sin datos.")}</td></tr>`}
  </tbody></table></div>`;
}

// ============================================================ Search
async function searchPage(params) {
  const q = (params.get("q") || "").trim();
  $("#search-input").value = q;
  if (!q) { view.innerHTML = empty("Escribe algo en la búsqueda global."); return; }
  view.innerHTML = `<div class="page-head"><div><h1>Resultados para “${esc(q)}”</h1></div></div>${loading()}`;
  const t = likeTerm(q);
  const cve = /^cve-\d{4}-\d{4,7}$/i.test(q) ? q.toUpperCase() : null;
  const orStories = ["title_es", "title_original", "summary_es", "affected_org", "threat_actor"].map((c) => `${c}.ilike."${t}"`);
  if (cve) orStories.push(`cves.cs.{${cve}}`);
  const [stories, vulns] = await Promise.all([
    rest("stories", [["select", STORY_SELECT], ["or", `(${orStories.join(",")})`], ["order", "importance_score.desc.nullslast,published_at.desc"]], { limit: 40, count: true }),
    rest("vulnerabilities", [["select", "*"], ["or", `(${["cve_id", "vendor", "product", "description", "kev_name"].map((c) => `${c}.ilike."${t}"`).join(",")})`], ["order", "priority_score.desc"]], { limit: 10 }),
  ]);
  view.innerHTML = `<div class="page-head"><div><h1>Resultados para “${esc(q)}”</h1><p>${stories.total ?? stories.rows.length} noticias · ${vulns.rows.length} vulnerabilidades</p></div></div>
    ${vulns.rows.length ? `<h2 class="section">Vulnerabilidades</h2><div class="table-wrap"><table class="responsive"><thead><tr><th>CVE</th><th>CVSS</th><th>Descripción</th><th>Productos</th><th>Explotación</th><th>Publicación</th><th>Prior.</th></tr></thead><tbody>${vulns.rows.map(vulnRow).join("")}</tbody></table></div>` : ""}
    <h2 class="section">Noticias e incidentes</h2>
    ${stories.rows.length ? `<div class="cards">${stories.rows.map(storyCard).join("")}</div>` : empty("Sin coincidencias.")}`;
}

// ============================================================ Story modal
async function openStory(id) {
  const modal = $("#modal");
  const body = $("#modal-body");
  modal.hidden = false;
  document.body.style.overflow = "hidden";
  body.innerHTML = loading();
  try {
    const { rows } = await rest("stories", [["select", "*,articles(*)"], ["id", `eq.${Number(id)}`], ["articles.order", "source_tier.asc,published_at.asc"]]);
    const st = rows[0];
    if (!st) { body.innerHTML = empty("Noticia no encontrada."); return; }
    const cyber = st.module === "cyber";
    const kv = (k, v) => (v ? `<div><span>${k}</span>${v}</div>` : "");
    const b = st.score_breakdown || {};
    const factorNames = { global_impact: "Impacto global", severity: "Gravedad", affected_scale: "Afectados", org_prominence: "Importancia de la organización", novelty: "Novedad", tech_relevance: "Relevancia tecnológica", source_credibility: "Credibilidad de fuentes", corroboration: "Confirmación independiente" };
    const tierName = { 1: "oficial / primaria", 2: "especializada", 3: "descubrimiento", 4: "baja confianza" };
    body.innerHTML = `
      <div class="top" style="display:flex;gap:8px;flex-wrap:wrap">${levelBadge(st.importance_level, st.importance_score)}
        <span class="chip cat">${esc(st.category || "")}</span><span class="chip">${cyber ? "Ciberseguridad" : "Tecnología"}</span></div>
      <h2 class="title">${esc(st.title_es || st.title_original)}</h2>
      <div class="note">Título original: ${esc(st.title_original)}</div>
      ${st.summary_es ? `<p style="font-size:15px;color:#c9d5e0">${esc(st.summary_es)}</p>` : `<p class="note">Sin resumen IA todavía. ${st.articles?.[0]?.excerpt ? "Extracto de la fuente: " + esc(st.articles[0].excerpt) : ""}</p>`}
      <div class="foot" style="display:flex;gap:6px;flex-wrap:wrap">${flagChips(st.flags)}${(st.flags || []).includes("fuente_unica") ? `<span class="chip flag">${FLAG_LABELS.fuente_unica[0]}</span>` : ""}</div>
      <div class="kv">
        ${kv("Publicación", fmtDate(st.published_at))}
        ${kv("Detectada", fmtDate(st.first_seen))}
        ${st.last_updated !== st.first_seen ? kv("Última novedad", fmtDate(st.last_updated)) : ""}
        ${kv("País / región", esc(st.country || st.region || ""))}
        ${cyber ? kv("Organización afectada", esc(st.affected_org || "No identificada")) : ""}
        ${cyber ? kv("Tipo de ataque", esc(st.attack_type || "")) : ""}
        ${cyber ? kv("Grupo atacante", st.threat_actor ? `${esc(st.threat_actor)}<div class="note">Atribución: ${esc(st.actor_attribution || "según las fuentes")}</div>` : "No atribuido") : ""}
        ${cyber ? kv("Fecha del incidente", st.incident_date ? fmtDay(st.incident_date) : "No indicada") : ""}
        ${cyber ? kv("Estado", st.status ? statusHtml(st.status) : "") : ""}
        ${cyber ? kv("Verificación", esc({ confirmado: "Confirmado oficialmente", reportado: "Reportado por medios fiables", no_verificado: "No verificado (afirmación)" }[st.verification] || "")) : ""}
        ${cyber ? kv("Impacto conocido", esc(st.impact || "")) : ""}
      </div>
      ${st.cves?.length ? `<div style="display:flex;gap:6px;flex-wrap:wrap">${cveChips(st.cves, 30)}</div>` : ""}
      ${(st.tags || []).length ? `<div style="margin-top:10px;display:flex;gap:6px;flex-wrap:wrap">${st.tags.map((t) => `<span class="chip tag">#${esc(t)}</span>`).join("")}</div>` : ""}
      <h2 class="section">Fuentes (${st.articles.length})</h2>
      <div class="sources">${st.articles.map((a) => `
        <a href="${esc(safeUrl(a.url))}" target="_blank" rel="noopener noreferrer"><div><strong>${esc(a.source_name)}</strong> — ${esc(a.title)}
          <br><small>${fmtDate(a.published_at)} · fuente ${esc(tierName[a.source_tier] || a.source_tier)}${a.date_flag ? " · " + esc(FLAG_LABELS[a.date_flag]?.[0] || a.date_flag) : ""}</small></div><span>↗</span></a>`).join("")}</div>
      ${b.weights ? `<h2 class="section">Cálculo de importancia</h2><div class="breakdown">${bars(Object.keys(factorNames).map((k) => ({ name: `${factorNames[k]} (${Math.round((b.weights[k] || 0) * 100)}%)`, n: b[k] ?? 0 })))}</div>
        ${(b.adjustments || []).length ? `<p class="note">Ajustes: ${esc(b.adjustments.join(", "))}</p>` : ""}` : ""}
      <p class="note" style="margin-top:16px">${st.ai_processed ? `Analizado por IA (${esc(st.ai_model || "")}) ${rel(st.analyzed_at)}. La IA solo usa el texto de las fuentes listadas; los datos no confirmados se omiten.` : "Clasificación automática provisional; el análisis IA se completará en una próxima ejecución."}</p>`;
  } catch (e) {
    body.innerHTML = errorBox(e);
  }
}

function closeModal(navigate = true) {
  const modal = $("#modal");
  if (modal.hidden) return;
  modal.hidden = true;
  document.body.style.overflow = "";
  if (navigate && location.hash.startsWith("#/story/")) location.hash = lastListHash;
}

function setupHelp() {
  return `<div class="panel" style="max-width:760px">
    <h1 style="margin-top:0">Configuración pendiente</h1>
    <p>Este dashboard lee los datos de tu base de datos Supabase. Crea <code>web/js/config.js</code> a partir de <code>config.example.js</code>
    con tu <b>SUPABASE_URL</b> y la clave pública <b>SUPABASE_KEY</b> (Publishable key), o configura las variables del repositorio para que el workflow de GitHub Pages lo genere.</p>
    <p class="note">Consulta el README, sección «Despliegue».</p></div>`;
}

// ============================================================ Boot
$("#menu-btn").addEventListener("click", () => $("#sidebar").classList.toggle("open"));
$("#search-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const q = $("#search-input").value.trim();
  if (q) location.hash = `#/search?q=${encodeURIComponent(q)}`;
});
document.addEventListener("keydown", (e) => {
  if (e.key === "/" && !/input|textarea|select/i.test(document.activeElement.tagName)) { e.preventDefault(); $("#search-input").focus(); }
  if (e.key === "Escape") closeModal();
});
$$("[data-close]").forEach((el) => el.addEventListener("click", () => closeModal()));
window.addEventListener("hashchange", router);

if (configured) loadHealth();
router();

// Refresco automático: estado cada minuto; vista actual cada 5 minutos si la pestaña está visible.
setInterval(() => { if (configured && !document.hidden) loadHealth(); }, 60e3);
setInterval(() => {
  if (!configured || document.hidden || !$("#modal").hidden) return;
  const { route } = parseHash();
  if (["overview", "status"].includes(route)) router();
}, 5 * 60e3);
