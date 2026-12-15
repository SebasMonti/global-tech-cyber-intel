"""CLI del recolector.

  python -m intel init-db                 crea/actualiza las tablas
  python -m intel run [--jobs ...]        ejecución completa (la que lanza GitHub Actions cada hora)
  python -m intel check-sources           prueba todas las fuentes sin escribir en la base de datos
  python -m intel test-ai                 comprueba que la cadena de proveedores de IA responde
  python -m intel test-notify             envía un mensaje de prueba a Telegram / correo
  python -m intel export --month 2026-12  exporta un mes a JSONL.gz (copia de seguridad / archivo)
"""
from __future__ import annotations

import argparse
import gzip
import json
import logging
import os
import sys

from .config import load_settings, load_sources

JOBS = ["vulns", "cyber", "tech", "notify"]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="intel", description="Global Tech & Cyber Intelligence collector")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-db")
    r = sub.add_parser("run")
    r.add_argument("--jobs", nargs="+", default=JOBS, choices=JOBS)
    r.add_argument("--no-ai", action="store_true", help="desactiva la IA en esta ejecución")
    r.add_argument("--trigger", default=os.getenv("INTEL_TRIGGER", "manual"))
    c = sub.add_parser("check-sources")
    c.add_argument("--module", choices=["tech", "cyber"], default=None)
    sub.add_parser("test-ai")
    sub.add_parser("test-notify")
    e = sub.add_parser("export")
    e.add_argument("--month", required=True, help="AAAA-MM")
    e.add_argument("--out", default=None)
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    settings = load_settings()

    if args.cmd == "check-sources":
        from .fetch import fetch_all, source_url
        cfg = load_sources()
        mods = [args.module] if args.module else ["cyber", "tech"]
        bad = 0
        for m in mods:
            for res in fetch_all(cfg[m], {}, settings.fetch_workers):
                ok = "OK " if not res.error else "ERR"
                bad += bool(res.error)
                print(f"{ok} [{m}] {res.source['name']:<38} {len(res.items):>3} items  {res.elapsed:>5}s  "
                      f"{res.error or source_url(res.source)[:80]}")
        return 1 if bad else 0

    if args.cmd == "test-ai":
        from .ai import AIClient
        if not settings.ai_providers:
            print("No hay proveedores de IA configurados (GEMINI_API_KEY / GROQ_API_KEY / OPENROUTER_API_KEY …)")
            return 1
        ai = AIClient(settings.ai_providers)
        data, model = ai.complete_json([{"role": "user", "content": 'Responde exactamente {"ok": true} en JSON.'}])
        print(model, data)
        return 0

    from .db import DB
    db = DB(settings.database_url)
    try:
        if args.cmd == "init-db":
            db.init_schema()
            print("Esquema aplicado correctamente.")
            return 0
        if args.cmd == "test-notify":
            from .fetch import make_client
            from .notify import Notifier
            n = Notifier(settings, db, make_client())
            if not n.channels:
                print("No hay canales configurados (TELEGRAM_BOT_TOKEN/TELEGRAM_CHAT_ID o SMTP_*).")
                return 1
            for ch in n.channels:
                n._send(ch, "Prueba", "✅ <b>Global Tech &amp; Cyber Intelligence</b>: notificaciones configuradas.")
                print(f"Enviado por {ch}")
            return 0
        if args.cmd == "export":
            rows = db.export_month(args.month)
            out = args.out or f"export-{args.month}.jsonl.gz"
            with gzip.open(out, "wt", encoding="utf-8") as fh:
                for row in rows:
                    fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            print(f"{len(rows)} historias exportadas a {out}")
            return 0
        if args.cmd == "run":
            from .pipeline import Pipeline
            if args.no_ai:
                settings.ai_providers = []
            result = Pipeline(settings, db, trigger=args.trigger).run(args.jobs)
            summary = {k: v["status"] for k, v in result.items()}
            print(json.dumps({"summary": summary, "detail": result}, ensure_ascii=False, default=str, indent=2))
            # Código de salida ≠ 0 solo si TODO falló, para que GitHub Actions lo marque en rojo.
            return 1 if summary and all(s == "error" for s in summary.values()) else 0
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
