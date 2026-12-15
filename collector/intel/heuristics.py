"""Clasificación y puntuación heurística (sin IA).

Se usa para: (1) decidir qué historias merecen gastar cuota de IA primero y
(2) dar una clasificación básica cuando no hay IA disponible. Todo lo que
sale de aquí se marca con la bandera 'sin_ia' hasta que la IA lo revise.
"""
from __future__ import annotations

import re

TECH_RULES: list[tuple[str, list[str]]] = [
    ("Modelos de IA y LLM", ["llm", "gpt-", "gpt ", "gemini", "claude", "llama", "mistral", "deepseek", "qwen",
                             "language model", "foundation model", "open-weight", "open weights", "reasoning model"]),
    ("Inteligencia Artificial", [" ai ", "a.i.", "artificial intelligence", "machine learning", "openai", "anthropic",
                                 "generative", "chatbot", "agentic", "ai agent", "copilot", "inteligencia artificial"]),
    ("Procesadores (NVIDIA, AMD, Intel)", ["nvidia", "amd", "intel", "cpu", "gpu", "processor", "chip", "semiconductor",
                                          "tsmc", "arm ", "qualcomm", "snapdragon", "ryzen", "xeon", "epyc", "blackwell"]),
    ("Servidores, almacenamiento y centros de datos", ["data center", "datacenter", "data centre", "server", "storage",
                                                       "hyperscale", "nas ", "ssd", "hpc", "supercomputer"]),
    ("Redes y networking", ["network", "router", "switch", "wi-fi", "wifi", "5g", "6g", "ethernet", "bgp", "sd-wan",
                            "cisco", "juniper", "arista", "fiber", "subsea cable"]),
    ("Microsoft / Windows / Azure", ["microsoft", "windows", "azure", "office 365", "microsoft 365", "xbox", "teams"]),
    ("Apple / iOS / macOS", ["apple", "iphone", "ipad", "macos", "ios ", "mac ", "macbook", "vision pro", "watchos"]),
    ("Google / Android / Cloud", ["google", "android", "pixel", "chrome", "alphabet", "youtube", "waymo", "gcp"]),
    ("Amazon / AWS", ["amazon", "aws", "alexa", "kindle", "bedrock", "graviton"]),
    ("Linux y sistemas operativos", ["linux", "kernel", "ubuntu", "debian", "fedora", "red hat", "rhel", "freebsd",
                                     "operating system", "distro", "systemd"]),
    ("Virtualización y contenedores", ["kubernetes", "docker", "container", "vmware", "hypervisor", "virtual machine",
                                       "proxmox", "openshift", "podman", "broadcom vmware"]),
    ("Cloud Computing", ["cloud", "saas", "iaas", "paas", "serverless", "oracle cloud"]),
    ("Bases de datos", ["database", "postgres", "mysql", "mongodb", "sql server", "oracle database", "redis",
                        "snowflake", "databricks", "vector database"]),
    ("Programación y desarrollo", ["programming", "developer", "python", "javascript", "typescript", "rust ", "golang",
                                   "java ", "github", "compiler", "framework", "open source", "open-source", "sdk", "api "]),
    ("Software empresarial", ["sap", "salesforce", "servicenow", "oracle", "erp", "crm", "workday", "enterprise software"]),
    ("Hardware y componentes", ["hardware", "motherboard", "ram", "ddr5", "monitor", "laptop", "pc ", "keyboard",
                                "graphics card", "component"]),
    ("Lanzamientos y productos", ["launch", "launches", "unveil", "announces", "release", "released", "available now",
                                  "lanza", "presenta"]),
]

CYBER_RULES: list[tuple[str, list[str]]] = [
    ("Ransomware", ["ransomware", "lockbit", "blackcat", "alphv", "akira", "clop", "cl0p", "black basta", "qilin",
                    "play ransomware", "rhysida", "medusa", "extortion"]),
    ("Zero-Day Vulnerabilities", ["zero-day", "zero day", "0-day", "0day"]),
    ("Exploited Vulnerabilities", ["actively exploited", "exploited in the wild", "under active exploitation",
                                   "kev catalog", "known exploited", "exploitation"]),
    ("Data Breaches", ["data breach", "breach", "breached", "stolen data", "customer data", "personal information exposed"]),
    ("Data Leaks", ["data leak", "leaked", "exposed database", "misconfigured", "unsecured database", "leak site"]),
    ("Credential Leaks", ["credentials", "passwords leaked", "infostealer", "stealer logs", "combolist"]),
    ("Supply Chain Attacks", ["supply chain", "supply-chain", "malicious package", "npm package", "pypi", "dependency",
                              "compromised update", "typosquat"]),
    ("Advanced Persistent Threats (APT)", ["apt", "state-sponsored", "nation-state", "lazarus", "volt typhoon",
                                           "salt typhoon", "fancy bear", "apt28", "apt29", "sandworm", "kimsuky"]),
    ("Cyber Espionage", ["espionage", "spying", "cyberespionage"]),
    ("Phishing Campaigns", ["phishing", "smishing", "vishing", "lure", "credential harvesting", "bec ",
                            "business email compromise"]),
    ("Spyware", ["spyware", "pegasus", "stalkerware", "predator spyware"]),
    ("DDoS Attacks", ["ddos", "denial of service", "denial-of-service", "botnet"]),
    ("Malware", ["malware", "trojan", "backdoor", "rat ", "loader", "botnet", "worm", "wiper", "rootkit", "bootkit"]),
    ("Critical CVEs", ["cve-", "critical vulnerability", "critical flaw", "cvss", "patch", "security update",
                       "remote code execution", "rce"]),
    ("Cloud Security Incidents", ["aws", "azure", "google cloud", "s3 bucket", "cloud account", "saas", "snowflake",
                                  "okta", "entra"]),
    ("Identity and Access Management", ["identity", "mfa", "authentication bypass", "sso", "oauth", "privilege",
                                        "active directory"]),
    ("Hacktivism", ["hacktivist", "hacktivism", "anonymous", "defacement", "noname057"]),
    ("Network Security", ["firewall", "vpn", "router", "fortinet", "fortigate", "palo alto", "ivanti", "citrix",
                          "netscaler", "sonicwall", "cisco asa", "edge device"]),
]

TARGET_RULES = [
    ("Attacks against governments", ["government", "ministry", "federal agency", "municipal", "city of", "county",
                                     "state agency", "parliament", "military", "defense", "gobierno"]),
    ("Attacks against healthcare organizations", ["hospital", "healthcare", "health system", "clinic", "medical",
                                                  "pharmacy", "patient"]),
    ("Attacks against financial institutions", ["bank", "financial", "fintech", "crypto exchange", "insurance",
                                                "payment", "credit union", "brokerage"]),
]

ATTACK_TYPE_HINTS = [
    ("Ransomware", ["ransomware"]),
    ("Zero-Day", ["zero-day", "zero day", "0-day"]),
    ("Data Breach", ["data breach", "breach"]),
    ("Data Leak", ["leak"]),
    ("Credential Leak", ["credential", "infostealer"]),
    ("Supply Chain", ["supply chain", "malicious package", "npm", "pypi"]),
    ("DDoS", ["ddos", "denial of service"]),
    ("Phishing", ["phishing"]),
    ("Spyware", ["spyware"]),
    ("Vulnerability Exploitation", ["exploited", "exploit", "vulnerability", "flaw", "cve-"]),
    ("APT / Espionage", ["espionage", "apt", "nation-state", "state-sponsored"]),
    ("Malware", ["malware", "trojan", "backdoor", "botnet"]),
    ("Hacktivism", ["hacktivist"]),
]

BIG_ORGS = [
    "microsoft", "google", "apple", "amazon", "aws", "meta", "nvidia", "intel", "amd", "openai", "anthropic",
    "cisco", "oracle", "ibm", "samsung", "tesla", "tsmc", "broadcom", "vmware", "salesforce", "fortinet",
    "palo alto", "ivanti", "citrix", "crowdstrike", "okta", "cloudflare", "github", "linux", "android", "windows",
    "chrome", "iphone", "azure", "sap", "qualcomm", "huawei", "x.com", "twitter", "facebook", "whatsapp",
]

SEVERITY_TERMS = {
    "actively exploited": 14, "exploited in the wild": 14, "zero-day": 14, "zero day": 12, "0-day": 12,
    "emergency directive": 16, "emergency patch": 12, "critical": 8, "ransomware": 10, "breach": 8,
    "millions": 8, "million": 6, "billion": 6, "nation-state": 8, "state-sponsored": 8, "wiper": 10,
    "remote code execution": 8, "unauthenticated": 6, "outage": 6, "kev": 10, "supply chain": 8,
    "hospital": 6, "government": 5, "bank": 4, "data leak": 6,
}

TECH_TERMS = {
    "launch": 4, "launches": 4, "unveils": 5, "announces": 3, "acquire": 8, "acquisition": 8, "billion": 7,
    "antitrust": 6, "ban": 5, "export controls": 8, "outage": 7, "layoffs": 5, "record": 3, "breakthrough": 6,
    "new model": 6, "open-source": 4, "open source": 4, "release": 3, "general availability": 4,
}


def _hay(text: str) -> str:
    return " " + re.sub(r"\s+", " ", text.lower()) + " "


def _match(hay: str, kws: list[str]) -> int:
    return sum(1 for k in kws if k in hay)


def classify(module: str, title: str, excerpt: str) -> tuple[str, list[str]]:
    hay = _hay(f"{title} {title} {excerpt}")  # el título pesa doble
    rules = CYBER_RULES if module == "cyber" else TECH_RULES
    scored = [(cat, _match(hay, kws)) for cat, kws in rules]
    scored = [s for s in scored if s[1] > 0]
    scored.sort(key=lambda s: -s[1])
    tags = [c for c, _ in scored[:4]]
    if module == "cyber":
        for cat, kws in TARGET_RULES:
            if _match(hay, kws):
                tags.append(cat)
        category = scored[0][0] if scored else "Other security news"
    else:
        category = scored[0][0] if scored else "Otra tecnología"
    return category, list(dict.fromkeys(tags))


def guess_attack_type(title: str, excerpt: str) -> str | None:
    hay = _hay(f"{title} {excerpt}")
    for t, kws in ATTACK_TYPE_HINTS:
        if _match(hay, kws):
            return t
    return None


def prescore(module: str, title: str, excerpt: str, best_tier: int, n_domains: int, has_kev: bool = False) -> int:
    """Puntuación 0-100 aproximada, solo para priorizar (no se muestra como definitiva)."""
    hay = _hay(f"{title} {excerpt}")
    score = 20
    terms = SEVERITY_TERMS if module == "cyber" else TECH_TERMS
    score += min(30, sum(w for k, w in terms.items() if k in hay))
    score += min(14, 7 * _match(hay, [" " + o for o in BIG_ORGS]))
    score += {1: 12, 2: 8}.get(best_tier, 3)
    score += min(16, (n_domains - 1) * 6)
    if has_kev:
        score += 15
    return max(0, min(100, score))
