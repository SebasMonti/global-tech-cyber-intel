"""Configuración central: variables de entorno + archivos YAML."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

def _env(name: str, default: str = "") -> str:
    """Como os.getenv, pero una variable vacía cuenta como no definida (útil en GitHub Actions)."""
    v = os.getenv(name)
    return default if v is None or v.strip() == "" else v.strip()


def _env_bool(name: str, default: bool) -> bool:
    v = os.getenv(name)
    if v is None or v == "":
        return default
    return v.strip().lower() in {"1", "true", "yes", "si", "sí", "on"}


ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = Path(os.getenv("INTEL_CONFIG_DIR") or ROOT / "config")

USER_AGENT = _env(
    "INTEL_USER_AGENT",
    "GlobalTechCyberIntel/1.0 (+https://github.com/; RSS reader for a personal dashboard)",
)

# Cron del workflow (minuto 17 de cada hora, UTC). Se usa para calcular la próxima ejecución.
CRON_MINUTE = int(_env("INTEL_CRON_MINUTE", "17"))

TECH_CATEGORIES = [
    "Inteligencia Artificial",
    "Modelos de IA y LLM",
    "Microsoft / Windows / Azure",
    "Apple / iOS / macOS",
    "Google / Android / Cloud",
    "Amazon / AWS",
    "Procesadores (NVIDIA, AMD, Intel)",
    "Hardware y componentes",
    "Servidores, almacenamiento y centros de datos",
    "Redes y networking",
    "Linux y sistemas operativos",
    "Cloud Computing",
    "Virtualización y contenedores",
    "Software empresarial",
    "Bases de datos",
    "Programación y desarrollo",
    "Lanzamientos y productos",
    "Innovación tecnológica",
    "Otra tecnología",
]

CYBER_CATEGORIES = [
    "Cyberattacks",
    "Ransomware",
    "Data Breaches",
    "Data Leaks",
    "Zero-Day Vulnerabilities",
    "Exploited Vulnerabilities",
    "Critical CVEs",
    "Advanced Persistent Threats (APT)",
    "Phishing Campaigns",
    "Malware",
    "Spyware",
    "DDoS Attacks",
    "Supply Chain Attacks",
    "Cloud Security Incidents",
    "Network Security",
    "Identity and Access Management",
    "Credential Leaks",
    "Cyber Espionage",
    "Attacks against governments",
    "Attacks against financial institutions",
    "Attacks against healthcare organizations",
    "Attacks against technology companies",
    "Hacktivism",
    "Other security news",
]

ATTACK_TYPES = [
    "Ransomware", "Data Breach", "Data Leak", "Credential Leak", "Phishing", "Malware",
    "Spyware", "DDoS", "Supply Chain", "Vulnerability Exploitation", "Zero-Day",
    "APT / Espionage", "Hacktivism", "Insider", "Account Takeover", "Misconfiguration",
    "Fraud / BEC", "Other", "Not an attack",
]

STATUSES = ["En investigación", "Confirmado", "Mitigado", "Sin información suficiente"]
VERIFICATIONS = ["confirmado", "reportado", "no_verificado"]


@dataclass
class AIProvider:
    name: str
    base_url: str
    api_key: str
    model: str
    json_mode: bool = True
    min_interval: float = 0.0   # segundos entre llamadas, para respetar los límites por minuto


@dataclass
class Settings:
    database_url: str = ""
    ai_enabled: bool = True
    ai_providers: list[AIProvider] = field(default_factory=list)
    ai_batch_size: int = 6
    ai_max_stories_per_run: int = 36
    ai_min_prescore: int = 20
    ai_max_attempts: int = 3
    ai_translate_vulns: int = 8
    nvd_api_key: str = ""
    vuln_min_cvss: float = 7.0
    lookback_hours_first_run: int = 48
    overlap_hours: int = 3
    max_item_age_hours: int = 72
    cluster_window_days: int = 5
    fetch_workers: int = 8
    http_timeout: float = 20.0
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    smtp_host: str = ""
    smtp_port: int = 465
    smtp_user: str = ""
    smtp_password: str = ""
    email_from: str = ""
    email_to: str = ""
    dashboard_url: str = ""


def _providers_from_env() -> list[AIProvider]:
    """Construye la cadena de proveedores de IA en el orden indicado por AI_PROVIDERS.

    Todos usan la API compatible con OpenAI (chat/completions), así que añadir otro
    proveedor gratuito es solo cuestión de configurar su URL, clave y modelo.
    """
    order = [p.strip().lower() for p in _env("AI_PROVIDERS", "mistral,gemini,groq,openrouter").split(",") if p.strip()]
    catalog = {
        "mistral": AIProvider(
            "mistral",
            "https://api.mistral.ai/v1",
            _env("MISTRAL_API_KEY", ""),
            _env("MISTRAL_MODEL", "mistral-small-latest"),
        ),
        "gemini": AIProvider(
            "gemini",
            "https://generativelanguage.googleapis.com/v1beta/openai",
            _env("GEMINI_API_KEY", ""),
            _env("GEMINI_MODEL", "gemini-3.5-flash-lite"),
            min_interval=7.0,
        ),
        "gemini-lite": AIProvider(
            "gemini-lite",
            "https://generativelanguage.googleapis.com/v1beta/openai",
            _env("GEMINI_API_KEY", ""),
            _env("GEMINI_LITE_MODEL", "gemini-3.1-flash-lite"),
            min_interval=5.0,
        ),
        "gemini-flash": AIProvider(
            "gemini-flash",
            "https://generativelanguage.googleapis.com/v1beta/openai",
            _env("GEMINI_API_KEY", ""),
            _env("GEMINI_FLASH_MODEL", "gemini-flash-latest"),
            min_interval=7.0,
        ),
        "groq": AIProvider(
            "groq",
            "https://api.groq.com/openai/v1",
            _env("GROQ_API_KEY", ""),
            _env("GROQ_MODEL", "llama-3.3-70b-versatile"),
        ),
        "openrouter": AIProvider(
            "openrouter",
            "https://openrouter.ai/api/v1",
            _env("OPENROUTER_API_KEY", ""),
            _env("OPENROUTER_MODEL", "meta-llama/llama-3.3-70b-instruct:free"),
        ),
        "ollama": AIProvider(
            "ollama",
            _env("OLLAMA_BASE_URL", "http://localhost:11434/v1"),
            "ollama",
            _env("OLLAMA_MODEL", "qwen2.5:7b-instruct"),
        ),
        "custom": AIProvider(
            "custom",
            _env("CUSTOM_AI_BASE_URL", ""),
            _env("CUSTOM_AI_API_KEY", ""),
            _env("CUSTOM_AI_MODEL", ""),
        ),
    }
    out = []
    for name in order:
        p = catalog.get(name)
        if p and p.api_key and p.base_url and p.model:
            out.append(p)
    return out


def load_settings() -> Settings:
    s = Settings(
        database_url=_env("DATABASE_URL", ""),
        ai_enabled=_env_bool("AI_ENABLED", True),
        ai_providers=_providers_from_env(),
        ai_batch_size=int(_env("AI_BATCH_SIZE", "6")),
        ai_max_stories_per_run=int(_env("AI_MAX_STORIES_PER_RUN", "36")),
        ai_min_prescore=int(_env("AI_MIN_PRESCORE", "20")),
        ai_max_attempts=int(_env("AI_MAX_ATTEMPTS", "3")),
        ai_translate_vulns=int(_env("AI_TRANSLATE_VULNS", "8")),
        nvd_api_key=_env("NVD_API_KEY", ""),
        vuln_min_cvss=float(_env("VULN_MIN_CVSS", "7.0")),
        lookback_hours_first_run=int(_env("LOOKBACK_HOURS_FIRST_RUN", "48")),
        telegram_bot_token=_env("TELEGRAM_BOT_TOKEN", ""),
        telegram_chat_id=_env("TELEGRAM_CHAT_ID", ""),
        smtp_host=_env("SMTP_HOST", ""),
        smtp_port=int(_env("SMTP_PORT", "465")),
        smtp_user=_env("SMTP_USER", ""),
        smtp_password=_env("SMTP_PASSWORD", ""),
        email_from=_env("EMAIL_FROM", _env("SMTP_USER", "")),
        email_to=_env("EMAIL_TO", ""),
        dashboard_url=_env("DASHBOARD_URL", ""),
    )
    if not s.ai_enabled:
        s.ai_providers = []
    return s


def load_yaml(name: str) -> dict:
    path = CONFIG_DIR / name
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def load_sources() -> dict:
    data = load_yaml("sources.yaml")
    for module in ("tech", "cyber"):
        for src in data.get(module, []) or []:
            src.setdefault("enabled", True)
            src.setdefault("tier", 2)
            src["module"] = module
    data.setdefault("low_trust_domains", [])
    data.setdefault("trusted_domains", [])
    return data
