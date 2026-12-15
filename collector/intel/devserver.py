"""Servidor de desarrollo local (opcional).

Sirve el dashboard (carpeta web/) y un SUBCONJUNTO de la API REST de PostgREST
sobre cualquier PostgreSQL, para trabajar en local sin Supabase:

    DATABASE_URL=postgresql://... python -m intel.devserver --port 8765

No es para producción: en producción el dashboard usa la API REST de Supabase.
Solo admite lectura (GET) y los filtros que usa el dashboard.
"""
from __future__ import annotations

import argparse
import json
import mimetypes
import os
import re
from datetime import date, datetime
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import psycopg
from psycopg import sql
from psycopg.rows import dict_row

from .config import ROOT

WEB = ROOT / "web"
TABLES = {"stories", "articles", "vulnerabilities", "runs", "source_health", "v_overview", "v_last_runs",
          "v_category_counts", "v_daily_counts", "v_facets"}
IDENT = re.compile(r"^[a-z_][a-z0-9_]*$")
RESERVED = {"select", "order", "limit", "offset", "or", "and"}


def _split_top(s: str) -> list[str]:
    out, depth, cur, quote = [], 0, "", False
    for ch in s:
        if ch == '"':
            quote = not quote
        if not quote and ch in "({":
            depth += 1
        if not quote and ch in ")}":
            depth -= 1
        if ch == "," and depth == 0 and not quote:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur:
        out.append(cur)
    return out


def _cond(col: str, opval: str, prefix: str = "") -> tuple[sql.Composable, list]:
    if not IDENT.match(col):
        raise ValueError(f"columna no válida: {col}")
    op, _, val = opval.partition(".")
    val = val[1:-1] if len(val) >= 2 and val[0] == val[-1] == '"' else val
    ident = sql.SQL(prefix) + sql.Identifier(col)
    if op == "eq":
        return ident + sql.SQL(" = %s"), [val]
    if op in ("gte", "lte", "gt", "lt"):
        sym = {"gte": ">=", "lte": "<=", "gt": ">", "lt": "<"}[op]
        return ident + sql.SQL(f" {sym} %s"), [val]
    if op == "ilike":
        return ident + sql.SQL("::text ilike %s"), [val.replace("*", "%")]
    if op == "cs":
        return ident + sql.SQL(" @> %s::text[]"), [val]
    if op == "is":
        lit = {"true": "true", "false": "false", "null": "null"}[val]
        return ident + sql.SQL(f" is {lit}"), []
    raise ValueError(f"operador no soportado: {op}")


def query(conn, table: str, params: list[tuple[str, str]]) -> tuple[list[dict], int]:
    if table not in TABLES:
        raise ValueError("tabla no permitida")
    where, args = [], []
    select = "*"
    embeds: list[str] = []
    inner_alias = None
    order_sql = None
    emb_order = None
    limit, offset = None, 0
    for k, v in params:
        if k == "select":
            parts = _split_top(v)
            select = "*"
            for p in parts:
                m = re.match(r"^(?:(\w+):)?articles(!inner)?\((.*)\)$", p)
                if m:
                    if m.group(2):
                        inner_alias = m.group(1) or "articles"
                    else:
                        embeds.append("articles")
        elif k == "order":
            items = []
            for term in v.split(","):
                bits = term.split(".")
                if not IDENT.match(bits[0]):
                    raise ValueError("order no válido")
                d = " desc" if "desc" in bits[1:] else " asc"
                n = " nulls last" if "nullslast" in bits[1:] else (" nulls first" if "nullsfirst" in bits[1:] else "")
                items.append(sql.Identifier(bits[0]) + sql.SQL(d + n))
            order_sql = sql.SQL(", ").join(items)
        elif k == "limit":
            limit = int(v)
        elif k == "offset":
            offset = int(v)
        elif k == "or":
            conds = []
            for c in _split_top(v.strip()[1:-1]):
                col, _, opval = c.partition(".")
                s, a = _cond(col, opval)
                conds.append(s)
                args.extend(a)
            where.append(sql.SQL("(") + sql.SQL(" or ").join(conds) + sql.SQL(")"))
        elif k == "articles.order":
            emb_order = v
        elif "." in k:
            alias, col = k.split(".", 1)
            if alias == inner_alias:
                s, a = _cond(col, v, "a.")
                where.append(sql.SQL("exists (select 1 from articles a where a.story_id = stories.id and ") + s + sql.SQL(")"))
                args.extend(a)
        elif k not in RESERVED:
            s, a = _cond(k, v)
            where.append(s)
            args.extend(a)
    base = sql.SQL("from {} ").format(sql.Identifier(table))
    if where:
        base += sql.SQL("where ") + sql.SQL(" and ").join(where)
    with conn.cursor() as cur:
        cur.execute(sql.SQL("select count(*) as n ") + base, args)
        total = cur.fetchone()["n"]
        q = sql.SQL("select * ") + base
        if order_sql:
            q += sql.SQL(" order by ") + order_sql
        if limit is not None:
            q += sql.SQL(f" limit {int(limit)}")
        if offset:
            q += sql.SQL(f" offset {int(offset)}")
        cur.execute(q, args)
        rows = cur.fetchall()
        if embeds and rows and table == "stories":
            ids = [r["id"] for r in rows]
            cur.execute("select * from articles where story_id = any(%s) order by source_tier, published_at", (ids,))
            by: dict[int, list] = {}
            for a in cur.fetchall():
                by.setdefault(a["story_id"], []).append(a)
            for r in rows:
                r["articles"] = by.get(r["id"], [])
    return rows, total


def _default(o):
    if isinstance(o, (datetime, date)):
        return o.isoformat()
    if isinstance(o, Decimal):
        return float(o)
    return str(o)


def make_handler(conn, web: Path, port: int):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body: bytes, ctype: str, extra=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Expose-Headers", "Content-Range")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            u = urlsplit(self.path)
            if u.path.startswith("/rest/v1/"):
                table = u.path.split("/")[-1]
                try:
                    rows, total = query(conn, table, parse_qsl(u.query, keep_blank_values=True))
                except Exception as exc:  # noqa: BLE001
                    conn.rollback() if not conn.autocommit else None
                    return self._send(400, json.dumps({"message": str(exc)}).encode(), "application/json")
                p = dict(parse_qsl(u.query))
                off = int(p.get("offset", 0))
                rng = f"{off}-{off + max(len(rows) - 1, 0)}/{total}"
                return self._send(200, json.dumps(rows, default=_default).encode(), "application/json",
                                  {"Content-Range": rng})
            if u.path == "/js/config.js":
                cfg = {"SUPABASE_URL": f"http://localhost:{port}", "SUPABASE_KEY": "local-dev",
                       "CRON_MINUTE": 17, "TIMEZONE": os.getenv("TZ_DISPLAY", "America/Costa_Rica")}
                return self._send(200, f"window.INTEL_CONFIG = {json.dumps(cfg)};".encode(), "text/javascript")
            path = (web / u.path.lstrip("/")).resolve()
            if u.path in ("", "/"):
                path = web / "index.html"
            if not str(path).startswith(str(web.resolve())) or not path.is_file():
                return self._send(404, b"not found", "text/plain")
            ctype = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
            self._send(200, path.read_bytes(), ctype)

    return H


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    conn = psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row, autocommit=True)
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(conn, WEB, args.port))
    print(f"Dashboard local en http://localhost:{args.port}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
