"""Notificaciones configurables por Telegram (Bot API) y correo (SMTP). Ambos gratuitos."""
from __future__ import annotations

import html
import logging
import smtplib
from datetime import datetime, time as dtime, timedelta, timezone
from email.message import EmailMessage
from zoneinfo import ZoneInfo

import httpx

from .config import Settings, load_yaml
from .db import DB

log = logging.getLogger(__name__)

LEVEL_ICON = {"Crítica": "🔴", "Alta": "🟠", "Media": "🟡", "Baja": "⚪"}


class Notifier:
    def __init__(self, settings: Settings, db: DB, client: httpx.Client, rules: dict | None = None):
        self.s = settings
        self.db = db
        self.client = client
        self.cfg = rules if rules is not None else load_yaml("notifications.yaml")
        self.channels = [c for c in self.cfg.get("channels", []) if self._channel_ready(c)]
        self.sent = 0
        self.errors: list[str] = []

    def _channel_ready(self, c: str) -> bool:
        if c == "telegram":
            return bool(self.s.telegram_bot_token and self.s.telegram_chat_id)
        if c == "email":
            return bool(self.s.smtp_host and self.s.smtp_user and self.s.smtp_password and self.s.email_to)
        return False

    def _redact(self, text: str) -> str:
        """Los errores se guardan en runs.errors, que es de lectura pública: nunca deben llevar credenciales."""
        for secret in (self.s.telegram_bot_token, self.s.telegram_chat_id, self.s.smtp_password,
                       self.s.smtp_user, self.s.email_from, self.s.email_to):
            if secret:
                text = text.replace(secret, "***")
        return text

    # -------------------------------------------------------------- reglas
    def _quiet_now(self) -> bool:
        q = self.cfg.get("quiet_hours") or {}
        if not q.get("enabled"):
            return False
        tz = ZoneInfo(q.get("timezone", "UTC"))
        now = datetime.now(tz).time()
        start = dtime.fromisoformat(q.get("start", "23:00"))
        end = dtime.fromisoformat(q.get("end", "07:00"))
        return (start <= now or now < end) if start > end else (start <= now < end)

    def match_story(self, st: dict) -> str | None:
        rules = self.cfg.get("rules", {})
        score = st.get("importance_score") or 0
        for name, r in rules.items():
            if not r.get("enabled", True) or name == "kev_new":
                continue
            if r.get("module") and r["module"] != st["module"]:
                continue
            if score < r.get("min_score", 0):
                continue
            if r.get("attack_types") and st.get("attack_type") not in r["attack_types"]:
                continue
            if r.get("tags_any"):
                hay = " ".join((st.get("tags") or []) + [st.get("category") or "", st.get("attack_type") or ""]).lower()
                if not any(t.lower() in hay for t in r["tags_any"]):
                    continue
            return name
        return None

    def collect(self) -> list[tuple[str, str, str, dict]]:
        """Devuelve [(entity_type, entity_id, rule, row)] pendientes de notificar."""
        since = datetime.now(timezone.utc) - timedelta(hours=self.cfg.get("max_age_hours", 6))
        out = []
        for st in self.db.notification_candidates(since):
            rule = self.match_story(st)
            if rule and not self.db.already_notified("story", str(st["id"])):
                out.append(("story", str(st["id"]), rule, st))
        kr = self.cfg.get("rules", {}).get("kev_new", {})
        if kr.get("enabled", True):
            recent = datetime.now(timezone.utc).date() - timedelta(days=2)
            for v in self.db.new_kev_since(since):
                if v.get("kev_date_added") and v["kev_date_added"] < recent:
                    continue  # carga inicial del catálogo: no son novedades
                if float(v.get("cvss_score") or 0) < float(kr.get("min_cvss", 0)):
                    continue
                if not self.db.already_notified("vuln", v["cve_id"]):
                    out.append(("vuln", v["cve_id"], "kev_new", v))
        return out

    # ------------------------------------------------------------ formatos
    def _fmt_story(self, st: dict, rule: str) -> tuple[str, str]:
        e = html.escape
        icon = LEVEL_ICON.get(st.get("importance_level"), "•")
        rule_desc = self.cfg["rules"].get(rule, {}).get("description", rule)
        title = st.get("title_es") or st.get("title_original")
        lines = [f"{icon} <b>{e(rule_desc)}</b> · {st.get('importance_score')}/100", f"<b>{e(title)}</b>"]
        if st.get("summary_es"):
            lines.append(e(st["summary_es"][:600]))
        meta = []
        for label, key in (("Afectado", "affected_org"), ("País", "country"), ("Tipo", "attack_type"),
                           ("Estado", "status"), ("Grupo", "threat_actor")):
            if st.get(key):
                meta.append(f"{label}: {e(str(st[key]))}")
        if st.get("cves"):
            meta.append("CVE: " + e(", ".join(st["cves"][:5])))
        if meta:
            lines.append(" · ".join(meta))
        if "afirmacion_no_verificada" in (st.get("flags") or []):
            lines.append("⚠️ Afirmación no verificada")
        if self.s.dashboard_url:
            lines.append(f'<a href="{e(self.s.dashboard_url)}#/story/{st["id"]}">Ver en el dashboard</a>')
        return title, "\n".join(lines)

    def _fmt_vuln(self, v: dict) -> tuple[str, str]:
        e = html.escape
        title = f"{v['cve_id']} explotada activamente"
        lines = [f"🛑 <b>Nueva vulnerabilidad en CISA KEV</b> · prioridad {v.get('priority_score')}/100",
                 f"<b>{e(v['cve_id'])}</b> — {e(v.get('kev_name') or '')}",
                 f"{e((v.get('vendor') or '') + ' ' + (v.get('product') or ''))} · CVSS {v.get('cvss_score') or 'n/d'}"]
        if v.get("kev_required_action"):
            lines.append("Acción: " + e(v["kev_required_action"][:300]))
        lines.append(f'<a href="{e(v["source_url"])}">NVD</a>')
        return title, "\n".join(lines)

    # ------------------------------------------------------------- envío
    def send_telegram(self, text: str) -> None:
        r = self.client.post(
            f"https://api.telegram.org/bot{self.s.telegram_bot_token}/sendMessage",
            json={"chat_id": self.s.telegram_chat_id, "text": text[:4000], "parse_mode": "HTML",
                  "disable_web_page_preview": True},
            timeout=20,
        )
        r.raise_for_status()

    def send_email(self, subject: str, html_body: str) -> None:
        msg = EmailMessage()
        msg["Subject"] = subject[:180]
        msg["From"] = self.s.email_from
        msg["To"] = self.s.email_to
        msg.set_content("Este mensaje requiere un cliente con soporte HTML.")
        msg.add_alternative("<div style='font-family:sans-serif'>" + html_body.replace("\n", "<br>") + "</div>",
                            subtype="html")
        if self.s.smtp_port == 465:
            with smtplib.SMTP_SSL(self.s.smtp_host, self.s.smtp_port, timeout=30) as smtp:
                smtp.login(self.s.smtp_user, self.s.smtp_password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(self.s.smtp_host, self.s.smtp_port, timeout=30) as smtp:
                smtp.starttls()
                smtp.login(self.s.smtp_user, self.s.smtp_password)
                smtp.send_message(msg)

    def _send(self, channel: str, subject: str, body: str) -> None:
        if channel == "telegram":
            self.send_telegram(body)
        else:
            self.send_email("[Intel] " + subject, body)

    def run(self) -> dict:
        if not self.cfg.get("enabled", True) or not self.channels:
            return {"sent": 0, "skipped": "sin canales configurados"}
        pending = self.collect()
        quiet = self._quiet_now()
        if quiet:
            pending = [p for p in pending if p[0] == "story" and p[3].get("importance_level") == "Crítica"]
        limit = int(self.cfg.get("max_per_run", 5))
        individual, overflow = pending[:limit], pending[limit:]
        for etype, eid, rule, row in individual:
            subject, body = self._fmt_story(row, rule) if etype == "story" else self._fmt_vuln(row)
            for ch in self.channels:
                try:
                    self._send(ch, subject, body)
                    self.db.mark_notified(etype, eid, ch, rule)
                    self.sent += 1
                except Exception as exc:  # noqa: BLE001
                    self.errors.append(self._redact(f"{ch}: {type(exc).__name__}: {exc}")[:300])
        if overflow:
            lines = [f"📋 <b>Resumen: {len(overflow)} alertas adicionales</b>"]
            for etype, eid, rule, row in overflow[:25]:
                t = (row.get("title_es") or row.get("title_original")) if etype == "story" else f"{eid} (CISA KEV)"
                lines.append(f"• {html.escape(str(t))[:160]}")
            for ch in self.channels:
                try:
                    self._send(ch, f"{len(overflow)} alertas adicionales", "\n".join(lines))
                    for etype, eid, rule, _ in overflow:
                        self.db.mark_notified(etype, eid, ch, rule + ":digest")
                    self.sent += 1
                except Exception as exc:  # noqa: BLE001
                    self.errors.append(self._redact(f"{ch} digest: {exc}")[:300])
        return {"sent": self.sent, "pending": len(pending), "quiet_hours": quiet}
