# Arquitectura técnica

## 1. Análisis de alternativas (requisito: búsqueda horaria sin navegador abierto, coste 0)

| Opción de programación | ¿Corre sin navegador? | Coste | Decisión |
|---|---|---|---|
| **GitHub Actions `schedule`** | Sí (runners de GitHub) | Gratis en repos públicos | **Elegida.** Sin servidor que mantener; registros de cada ejecución en la pestaña Actions. |
| `cron` en VPS (Oracle Always Free, Raspberry Pi) | Sí | Gratis | Alternativa documentada en el README; el mismo comando `python -m intel run`. |
| Supabase Edge Functions + `pg_cron` | Sí | Gratis | Descartada: límite de tiempo por invocación demasiado corto para ~50 fuentes + NVD + IA. |
| Render/Railway/Fly cron | Sí | Planes gratuitos inestables o retirados | Descartada. |
| `setInterval` en el frontend | **No** | — | Prohibido por los requisitos. |

| Almacenamiento | Decisión |
|---|---|
| **Supabase PostgreSQL** | Elegido: 500 MB gratis, API REST automática (el frontend no necesita backend propio), RLS. |
| JSON en el repositorio | Descartado: cada hora un commit, crecimiento del repo y sin consultas/filtros. |
| SQLite | Descartado para producción: sin acceso concurrente desde la web estática. |

## 2. Flujo de una ejecución

```
run(jobs=[vulns, cyber, tech, notify])
│
├─ close_stale_runs()            marca como error ejecuciones colgadas (>45 min)
├─ vulns
│   ├─ CISA KEV (JSON completo)  inserta solo las entradas nuevas
│   ├─ NVD lastModStartDate      desde la última ejecución correcta − 2 h
│   │                            guarda CVSS ≥ VULN_MIN_CVSS, KEV o ya conocidas
│   ├─ NVD cveId                 completa CVSS/productos de KEV sin datos
│   ├─ EPSS                      probabilidad de explotación (lotes de 80)
│   ├─ priority_score            CVSS×7 + KEV 25 + EPSS 5-10 + ransomware 5
│   └─ traducción IA             descripciones de KEV/CVSS≥9 (fiel, sin añadir)
├─ cyber / tech
│   ├─ fetch_all                 8 hilos, ETag/If-Modified-Since, GDELT con 5 s entre peticiones
│   ├─ source_health             éxito/error por fuente
│   ├─ ingest
│   │   ├─ URL canónica ya vista → ¿fecha "updated" nueva? → marcar historia actualizada
│   │   ├─ validar fecha         incierta / futura / republicada / fuera de ventana
│   │   ├─ nivel de fuente       configurada / dominio fiable (↑2) / baja confianza (4)
│   │   ├─ find_cluster          similitud difusa de títulos o CVE compartido (5 días)
│   │   └─ nueva historia        categoría + puntuación heurística provisional ("sin_ia")
│   ├─ heuristic_pass            recalcula la puntuación provisional con todas las fuentes
│   └─ ai_pass                   lotes de 6; prioriza no analizadas y mayor prescore;
│                                conmutación de proveedor ante 401/403/404/429/5xx;
│                                validación + grounding; scoring determinista final
└─ notify                        reglas YAML, dedupe por (entidad, canal), digest, horario silencioso
```

Cada trabajo crea una fila en `runs` con `status` = `success | partial | error`, estadísticas y errores, y la hora prevista
de la siguiente ejecución. `partial` significa que algo falló (una fuente, la cuota de IA) pero se guardó lo demás.

## 3. Modelo de datos

- **stories** — acontecimiento consolidado. Campos comunes (títulos, resumen, categoría, etiquetas, región, puntuación,
  desglose, banderas de calidad, estado de IA) y campos de ciberseguridad (organización, país, tipo de ataque, grupo y
  quién lo atribuye, fecha del incidente, CVE, impacto, estado, verificación).
- **articles** — cada nota de cada medio, con su URL original y canónica (única), nivel de fuente, fechas y bandera de fecha.
- **vulnerabilities** — CVE con CVSS, CWE, productos (CPE), campos KEV, EPSS, estado de explotación y prioridad.
- **runs**, **source_health**, **notifications** — operación y trazabilidad.
- **Vistas**: `v_overview`, `v_last_runs`, `v_category_counts`, `v_daily_counts`, `v_facets` (valores para filtros).

Seguridad: RLS activado en todas las tablas; política `select` para `anon`/`authenticated`; sin políticas de escritura
(el recolector escribe por conexión directa con el usuario propietario). `notifications` no es legible públicamente.

## 4. Deduplicación

1. Igualdad exacta de URL canónica (restricción `unique`).
2. Similitud de títulos normalizados (minúsculas, sin acentos, sin palabras vacías, inglés y español):
   `token_sort_ratio ≥ 80`, o `token_set_ratio ≥ 88` y `token_sort ≥ 62`; títulos de < 4 palabras exigen ≥ 90.
3. CVE compartido y `token_set_ratio ≥ 55`.

Las fuentes más fiables se procesan primero para que den nombre a la historia. La comparación se hace contra
historias de los últimos 5 días y contra las creadas en la misma ejecución.

## 5. IA

- Interfaz única `chat/completions` compatible con OpenAI → cualquier proveedor sirve.
- Salida JSON estricta; si el proveedor no admite `response_format`, se reintenta sin él y se extrae el JSON.
- Las listas cerradas (categorías, tipos de ataque, estados, verificación) se validan; un valor fuera de lista se sustituye por el valor por defecto.
- *Grounding*: grupo atacante y organización deben aparecer en el texto de las fuentes; los CVE nunca vienen de la IA.
- Los factores de importancia se combinan con factores deterministas (credibilidad y nº de fuentes) que la IA no controla.
- Una historia que recibe nuevas fuentes se vuelve a analizar; las respuestas inválidas se reintentan hasta 3 veces.

## 6. Ampliaciones previstas

- **Nuevos canales de alerta** (Discord, Slack, ntfy.sh): añadir un método en `Notifier._send`.
- **Texto completo de artículos**: añadir un paso de extracción (p. ej. `trafilatura`) antes de la IA para las historias de mayor prescore.
- **Búsqueda semántica**: extensión `pgvector` de Supabase + embeddings.
- **Multiusuario**: Supabase Auth + políticas RLS por usuario para preferencias y alertas personalizadas.
