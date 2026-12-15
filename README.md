# Global Tech & Cyber Intelligence Dashboard

Centro de inteligencia tecnológica y de ciberseguridad **automatizado**. Cada hora, en servidores de
GitHub (sin necesidad de tener el navegador abierto), el sistema:

1. Consulta ~50 fuentes RSS/APIs (CISA, Microsoft, Mandiant, Talos, Unit 42, BleepingComputer, The Verge, Ars Technica…)
   más descubrimiento global vía **GDELT** y **Google News**.
2. Descarga el catálogo **CISA KEV**, las CVE nuevas o modificadas de **NIST NVD** y la probabilidad de explotación **FIRST EPSS**.
3. Elimina duplicados y **consolida** en una sola historia lo que publican varios medios sobre el mismo hecho.
4. Con IA: traduce y resume en español, clasifica, extrae organización/país/tipo de ataque/grupo atacante
   y evalúa la importancia (0-100). Lo que la IA no puede verificar en el texto de las fuentes se descarta.
5. Guarda todo en PostgreSQL (Supabase), con historial completo, registro de ejecuciones y salud de cada fuente.
6. Envía alertas configurables por **Telegram** y/o **correo**.

El dashboard (HTML/JS estático, modo oscuro estilo SOC) se publica en **GitHub Pages** y lee la base de datos
directamente por la API REST de Supabase con una clave pública de solo lectura.

**Coste: 0 €.** Todo funciona con planes gratuitos (ver [límites](#límites-de-los-planes-gratuitos)).

---

## Arquitectura

```
          ┌──────────────── GitHub Actions (cron "17 * * * *") ────────────────┐
          │  python -m intel run                                                │
 RSS/Atom ─┤   1. vulns : CISA KEV + NVD API 2.0 + EPSS                         │
 GDELT    ─┤   2. cyber : fetch → normalizar → deduplicar → IA → puntuar        │
 G. News  ─┤   3. tech  : fetch → normalizar → deduplicar → IA → puntuar        │──► Telegram / Email
 NVD/KEV  ─┤   4. notify: reglas + anti-spam                                    │
          └───────────────────────────────┬─────────────────────────────────────┘
                                          │ psycopg (conexión directa, pooler IPv4)
                                          ▼
                              Supabase PostgreSQL (500 MB gratis)
                              tablas + vistas + RLS (lectura pública)
                                          │ API REST (PostgREST) con clave publishable
                                          ▼
                        Dashboard estático en GitHub Pages (sin build)
```

| Pieza | Tecnología | Por qué |
|---|---|---|
| Programación horaria | GitHub Actions `schedule` | Corre en servidores de GitHub aunque nadie abra la web. Gratis e ilimitado en repos públicos. |
| Recolector / backend | Python 3.12 (`httpx`, `feedparser`, `rapidfuzz`, `psycopg`) | Independiente del frontend; se puede ejecutar igual con `cron` en cualquier servidor. |
| Base de datos | Supabase (PostgreSQL) | Persistente, API REST automática, RLS para lectura pública segura. Funciona con cualquier PostgreSQL. |
| IA | Cadena de proveedores compatibles con OpenAI: Mistral → Gemini → Groq → OpenRouter (u Ollama local) | Si uno agota su cuota, pasa al siguiente. Sin IA, el sistema sigue funcionando con clasificación heurística. |
| Frontend | HTML + CSS + JS (módulos ES), sin dependencias | Se despliega tal cual en GitHub Pages; responsive. |

Más detalle en [`docs/ARQUITECTURA.md`](docs/ARQUITECTURA.md).

---

## Estructura

```
.github/workflows/
  collect.yml        ← recolección cada hora (+ keepalive para que GitHub no desactive el cron)
  pages.yml          ← despliegue del dashboard en GitHub Pages
  tests.yml          ← pruebas automáticas con PostgreSQL real
collector/intel/
  fetch.py           ← RSS/Atom, GDELT, Google News (peticiones condicionales ETag)
  normalize.py       ← URL canónica, limpieza, validación de fechas, CVE
  dedupe.py          ← consolidación de noticias en historias
  heuristics.py      ← clasificación/puntuación sin IA (respaldo y priorización)
  ai.py              ← prompts, cadena de proveedores, validación anti-alucinación
  scoring.py         ← puntuación de importancia 0-100
  vulns.py           ← NVD + CISA KEV + EPSS
  notify.py          ← Telegram / SMTP con reglas, horario silencioso y resumen
  pipeline.py        ← orquestación y registro de ejecuciones
  devserver.py       ← servidor local opcional (dashboard + API de solo lectura)
config/
  sources.yaml       ← fuentes (añade/quita sin tocar código)
  notifications.yaml ← reglas de alertas
supabase/schema.sql  ← tablas, índices, vistas y políticas RLS
web/                 ← dashboard
```

---

## Despliegue paso a paso (≈ 20 minutos)

### 1. Repositorio en GitHub
Sube esta carpeta a un repositorio nuevo. **Recomendado: público** (los minutos de Actions son ilimitados en repos
públicos; en privados hay 2 000 min/mes y 24 ejecuciones diarias de 2-4 min pueden superarlo). El código no
contiene secretos: todo va en *Secrets*.

### 2. Base de datos en Supabase
1. Crea una cuenta en <https://supabase.com> y un proyecto nuevo (plan Free). Guarda la contraseña de la base de datos.
2. **Connect** (arriba) → pestaña *Connection string* → **Session pooler**. Copia la URI y añade `?sslmode=require`:
   `postgresql://postgres.<ref>:<password>@aws-0-<región>.pooler.supabase.com:5432/postgres?sslmode=require`
   > Usa el *pooler*: la conexión directa `db.<ref>.supabase.co` es solo IPv6 y los runners de GitHub no la alcanzan.
3. **Project Settings → API Keys**: copia la **Project URL** y la **Publishable key** (`sb_publishable_…`).
   Si tu proyecto solo muestra claves antiguas, la `anon` también sirve. **Nunca** uses la secreta (`sb_secret_…`/`service_role`) en la web.
4. No hace falta ejecutar SQL a mano: el workflow aplica `supabase/schema.sql` en cada ejecución (es idempotente).
   Si prefieres hacerlo tú: *SQL Editor* → pega el archivo → *Run*.

### 3. Claves de API (todas gratuitas, todas opcionales salvo la base de datos)

| Servicio | Para qué | Cómo obtenerla |
|---|---|---|
| **Mistral** (`MISTRAL_API_KEY`) | IA principal (gran volumen gratis) | <https://console.mistral.ai> → activar plan *Experiment* (gratis) → API Keys. Nota: en el plan gratuito Mistral puede usar las peticiones para entrenar; aquí solo se envían noticias públicas. |
| **Google Gemini** (`GEMINI_API_KEY`) | IA de respaldo | <https://aistudio.google.com/apikey> |
| **Groq** (`GROQ_API_KEY`) | IA de respaldo | <https://console.groq.com/keys> |
| **OpenRouter** (`OPENROUTER_API_KEY`) | IA de respaldo (modelos `:free`) | <https://openrouter.ai/keys> |
| **NVD** (`NVD_API_KEY`) | Multiplica ×10 el ritmo permitido por NVD | <https://nvd.nist.gov/developers/request-an-api-key> (llega por correo) |
| **Telegram** (`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`) | Alertas | Habla con **@BotFather** → `/newbot` → token. Escribe cualquier cosa a tu bot y abre `https://api.telegram.org/bot<TOKEN>/getUpdates`: el `chat.id` es tu `TELEGRAM_CHAT_ID`. |
| **Correo SMTP** (`SMTP_*`, `EMAIL_TO`) | Alertas | Gmail: activa verificación en 2 pasos y crea una *contraseña de aplicación* en <https://myaccount.google.com/apppasswords>. `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=465`. |

Con **una sola** clave de IA ya funciona; con varias, el sistema conmuta automáticamente cuando una agota su cuota.

### 4. Configurar el repositorio
*Settings → Secrets and variables → Actions*:

**Secrets** (privados): `DATABASE_URL` (obligatorio), `MISTRAL_API_KEY`, `GEMINI_API_KEY`, `GROQ_API_KEY`,
`OPENROUTER_API_KEY`, `NVD_API_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `SMTP_HOST`, `SMTP_PORT`,
`SMTP_USER`, `SMTP_PASSWORD`, `EMAIL_TO`.

**Variables** (públicas): `SUPABASE_URL`, `SUPABASE_KEY` (la *publishable*), `DASHBOARD_URL`
(`https://<usuario>.github.io/<repo>/`, para los enlaces de las alertas), y opcionalmente `DASHBOARD_TIMEZONE`,
`AI_PROVIDERS`, `*_MODEL`, `AI_MAX_STORIES_PER_RUN`, `VULN_MIN_CVSS`.

### 5. Activar GitHub Pages
*Settings → Pages → Build and deployment → Source: **GitHub Actions***. Después: *Actions → Deploy dashboard → Run workflow*.

### 6. Primera recolección
*Actions → Collect (cada hora) → Run workflow*. La primera ejecución tarda más (carga el catálogo KEV completo
y las últimas 48 h de noticias). A partir de ahí corre sola en el minuto 17 de cada hora.

Comprueba en el dashboard la página **Estado del sistema**: verás cada ejecución, sus estadísticas y qué fuentes fallaron.

---

## Ejecución local (opcional)

```bash
cd collector
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
cp ../.env.example ../.env   # edita los valores
set -a; source ../.env; set +a

python -m intel check-sources        # prueba todas las fuentes (no escribe nada)
python -m intel test-ai              # comprueba la IA
python -m intel init-db              # crea las tablas
python -m intel run                  # una ejecución completa
python -m intel run --jobs tech --no-ai
python -m intel test-notify          # mensaje de prueba a Telegram/correo
python -m intel export --month 2026-12   # copia del mes en JSONL.gz
```

**Sin Supabase**, con cualquier PostgreSQL (por ejemplo `docker run -p 5432:5432 -e POSTGRES_PASSWORD=pg postgres:16`):

```bash
export DATABASE_URL=postgresql://postgres:pg@localhost:5432/postgres
python -m intel init-db && python -m intel run
python -m intel.devserver --port 8765   # dashboard en http://localhost:8765
```

**En un servidor propio** en lugar de GitHub Actions: `crontab -e` →
`17 * * * * cd /ruta/collector && set -a && . ../.env && set +a && .venv/bin/python -m intel run >> /var/log/intel.log 2>&1`

---

## Cómo se garantiza la calidad de la información

| Problema | Control implementado |
|---|---|
| Duplicados | URL canónica (sin `utm_*`, `www`, AMP…) única en BD + agrupación difusa de títulos y por CVE compartida en ventana de 5 días. Varias fuentes → una historia con todas sus fuentes enlazadas. |
| Actualizaciones de noticias previas | Si llega una nueva fuente sobre una historia existente, o el feed publica una fecha `updated` posterior, la historia se marca como actualizada y la IA la vuelve a analizar (con más fuentes, sube la confirmación). |
| Fechas dudosas | Sin fecha → bandera *fecha_incierta*; fecha futura → se corrige y se marca; artículo nuevo con fecha de hace más de 72 h → *posible_republicacion* (penaliza −15); más de 14 días → se descarta. La IA además detecta hechos antiguos republicados. |
| Fecha del incidente ≠ publicación | Campos separados: `incident_date` solo si el texto la menciona. |
| Atribuciones incorrectas | El grupo atacante solo se guarda si aparece literalmente en las fuentes; si la IA lo «añade», se descarta y se marca *atribucion_descartada*. Se registra quién lo atribuye. |
| Especulación / afirmaciones de atacantes | Campo `verification`: confirmado / reportado / no_verificado. Lo no verificado se muestra con aviso rojo y su puntuación se limita a 80 (nunca «Crítica»). |
| Resúmenes inventados | La IA solo recibe el texto de las fuentes y debe devolver `null` ante lo desconocido; los CVE se extraen por expresión regular del texto (la IA no puede añadirlos); la organización afectada también se verifica. |
| Fuentes poco fiables | 4 niveles de fuente (oficial, especializada, descubrimiento, baja confianza) que pesan en la puntuación; lista configurable de dominios de baja confianza. |
| Fallos de recolección | Cada fuente registra su último éxito/error; una fuente caída no detiene el resto; el dashboard avisa si la última recolección correcta tiene más de 2,5 h o si hubo errores. |

## Puntuación de importancia (0-100)

`score = Σ factor × peso × 10`, con factores de 0 a 10:

| Factor | Origen | Peso tech | Peso cyber |
|---|---|---|---|
| Impacto global | IA | 18 % | 14 % |
| Gravedad | IA | 6 % | 20 % |
| Usuarios/organizaciones afectados | IA | 12 % | 15 % |
| Importancia de la organización | IA | 12 % | 10 % |
| Novedad | IA | 16 % | 10 % |
| Relevancia tecnológica | IA | 18 % | 7 % |
| Credibilidad de la fuente | **determinista** (nivel de la mejor fuente) | 10 % | 12 % |
| Fuentes independientes que lo confirman | **determinista** (nº de dominios) | 8 % | 12 % |

Ajustes: CVE en CISA KEV → mínimo 75; no verificado → máximo 80; posible republicación → −15.
Niveles: **Crítica ≥ 85**, **Alta ≥ 70**, **Media ≥ 45**, **Baja < 45**. El desglose se ve en el detalle de cada noticia.
Los pesos están en `collector/intel/scoring.py`.

## Notificaciones
Edita `config/notifications.yaml`: reglas (ataque crítico, filtración importante, zero-day, nueva KEV, noticia tecnológica
mundial) con umbrales propios, `max_per_run` (el exceso se agrupa en un único resumen), horario silencioso (solo «Crítica»)
y antigüedad máxima. Cada alerta se envía una sola vez (tabla `notifications`). Las alertas de noticias solo se
envían para historias ya analizadas por IA (evita falsas alarmas por clasificación heurística); las de CISA KEV no dependen de la IA.

---

## Límites de los planes gratuitos
Verificados en diciembre de 2026; los proveedores los cambian con frecuencia, revisa sus consolas.

| Servicio | Límite relevante | Consumo estimado del proyecto | Alternativa |
|---|---|---|---|
| GitHub Actions | Ilimitado en repos públicos (2 000 min/mes en privados). Cron desactivado tras 60 días sin actividad en repos públicos → resuelto con el paso *keepalive*. Las ejecuciones programadas pueden retrasarse en horas de alta carga. | 24 ejecuciones/día × 2-4 min | `cron` en un VPS (Oracle Cloud Always Free) |
| Supabase Free | 500 MB de base de datos, 5 GB de transferencia/mes, pausa tras 1 semana sin actividad (las escrituras horarias lo mantienen activo). | ~1-1,5 MB/día → 30-45 MB/mes | `intel export` mensual + Neon / PostgreSQL propio |
| Mistral (Experiment) | Unos límites por segundo y por minuto, y un tope mensual de tokens muy amplio; puede usar los datos para entrenamiento. | ~300-600 llamadas/día | Gemini / Groq / OpenRouter / Ollama |
| Gemini API Free | Límites por proyecto (RPM/RPD) que varían por modelo y se consultan en AI Studio; fueron recortados a finales de 2025. | — (respaldo) | — |
| Groq Free | Del orden de 1 000 peticiones/día en muchos modelos, con topes de tokens por minuto y día. | — (respaldo) | — |
| OpenRouter `:free` | ~50 peticiones/día sin saldo. | — (respaldo) | — |
| NVD API 2.0 | 5 peticiones/30 s sin clave, 50/30 s con clave. | 1-10 peticiones/hora | — |
| GDELT DOC API | 1 petición cada 5 s. | 2 por hora | Desactivar en `sources.yaml` |
| Telegram Bot API | Gratis. | ≤ 6 mensajes/hora | Email |

Si la IA agota todas sus cuotas, las historias quedan con clasificación heurística (marcadas «Sin análisis IA») y se
procesan en las siguientes ejecuciones, priorizando las de mayor puntuación preliminar. Ajusta
`AI_MAX_STORIES_PER_RUN` y `AI_BATCH_SIZE` según tus cuotas.

## Mantenimiento
- **Crecimiento de la base de datos**: no se borra nada automáticamente. Cuando te acerques a 500 MB (Supabase → *Database → Usage*),
  exporta meses antiguos con `python -m intel export --month AAAA-MM` y decide si moverlos fuera, o migra a otro PostgreSQL.
- **Fuentes caídas**: la página *Estado del sistema* muestra los fallos consecutivos. Corrige o desactiva (`enabled: false`) en `sources.yaml`.
- **Añadir fuentes**: una línea en `config/sources.yaml` (RSS, consulta GDELT o Google News).
- **Otro proveedor de IA**: cualquier API compatible con OpenAI vía `AI_PROVIDERS=custom` + `CUSTOM_AI_BASE_URL/KEY/MODEL`.

## Solución de problemas
| Síntoma | Causa probable |
|---|---|
| El dashboard muestra «Configuración pendiente» | Faltan las variables `SUPABASE_URL`/`SUPABASE_KEY` o no se volvió a ejecutar *Deploy dashboard*. |
| `Error 401/Invalid API key` en el dashboard | Clave equivocada; usa la *publishable* (o la `anon`). |
| `connection refused / Network is unreachable` en Actions | Usaste la conexión directa (IPv6); usa la URI del **Session pooler**. |
| Error 503/540 en el dashboard | Proyecto de Supabase en pausa: reanúdalo en el panel. |
| Todas las historias «Sin análisis IA» | No hay claves de IA o se agotaron; ver *Estado del sistema* → incidencias. `python -m intel test-ai`. |
| No llegan alertas | `python -m intel test-notify`; revisa `max_age_hours`, umbrales y horario silencioso. |

## Pruebas
`collector/tests` contiene pruebas unitarias y una prueba funcional del pipeline completo contra un PostgreSQL real
(feeds, NVD, KEV, EPSS e IA simulados **solo dentro de las pruebas**): consolidación de duplicados, detección de actualizaciones,
descarte de atribuciones y CVE inventados, caída de una fuente, agotamiento de cuota de IA, idempotencia y notificaciones.

```bash
cd collector && TEST_DATABASE_URL=postgresql://postgres:pg@localhost:5432/postgres python -m pytest -q
```

El workflow `tests.yml` las ejecuta en cada cambio.

## Seguridad
- El navegador solo tiene la clave *publishable*: las políticas RLS permiten **leer** y nada más. La tabla de notificaciones no es pública.
- El recolector escribe con `DATABASE_URL`, guardada como *Secret* de GitHub.
- Todo el texto procedente de fuentes externas se escapa antes de mostrarse (protección XSS) y solo se enlazan URLs `http(s)`.
