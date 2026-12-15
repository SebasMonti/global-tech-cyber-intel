from datetime import datetime, timedelta, timezone

from intel import heuristics, scoring
from intel.ai import StoryInput, validate_item
from intel.dedupe import ClusterRef, find_cluster
from intel.normalize import canonical_url, extract_cves, next_run_at, validate_date


def test_canonical_url_strips_tracking():
    a = canonical_url("https://www.example.com/news/story/?utm_source=rss&utm_medium=feed&id=5#top")
    b = canonical_url("http://example.com/news/story?id=5&fbclid=XYZ")
    assert a == b == "https://example.com/news/story?id=5"


def test_extract_cves_dedup_and_case():
    assert extract_cves("cve-2026-1234 and CVE-2026-1234, CVE-2025-123456") == ["CVE-2026-1234", "CVE-2025-123456"]


def test_validate_date_flags():
    now = datetime(2026, 12, 14, 12, tzinfo=timezone.utc)
    assert validate_date(None, now)[1] == "fecha_incierta"
    assert validate_date(now + timedelta(days=2), now) == (now, "fecha_futura")
    assert validate_date(now - timedelta(days=10), now)[1] == "posible_republicacion"
    assert validate_date(now - timedelta(hours=3), now)[1] is None


def test_next_run():
    t = datetime(2026, 12, 14, 10, 30, tzinfo=timezone.utc)
    assert next_run_at(t, 17) == datetime(2026, 12, 14, 11, 17, tzinfo=timezone.utc)
    assert next_run_at(datetime(2026, 12, 14, 10, 5, tzinfo=timezone.utc), 17).hour == 10


def test_cluster_same_event_different_outlets():
    refs = [ClusterRef(1, "Acme Corp confirms ransomware attack disrupted operations")]
    assert find_cluster("Acme Corp Confirms Ransomware Attack That Disrupted Operations", [], refs).story_id == 1
    assert find_cluster("Nvidia unveils new GPU for data centers", [], refs) is None


def test_cluster_shared_cve():
    refs = [ClusterRef(7, "Critical Fortinet flaw CVE-2026-11111 actively exploited in attacks", ["CVE-2026-11111"])]
    m = find_cluster("Hackers exploit Fortinet FortiOS bug (CVE-2026-11111) to breach networks", ["CVE-2026-11111"], refs)
    assert m and m.story_id == 7


def test_short_titles_need_near_exact_match():
    refs = [ClusterRef(1, "Windows update")]
    assert find_cluster("Linux update", [], refs) is None


def test_heuristic_classification():
    cat, tags = heuristics.classify("cyber", "Hospital hit by ransomware", "LockBit claimed the attack")
    assert cat == "Ransomware" and "Attacks against healthcare organizations" in tags
    cat, _ = heuristics.classify("tech", "Nvidia unveils Blackwell GPU", "")
    assert cat == "Procesadores (NVIDIA, AMD, Intel)"


def test_scoring_levels_and_guards():
    f = {k: 9 for k in scoring.AI_FACTORS}
    s, lvl, b = scoring.compute("cyber", f, [1], 5)
    assert s >= 85 and lvl == "Crítica"
    s2, _, _ = scoring.compute("cyber", f, [3], 1, verification="no_verificado")
    assert s2 <= 80
    s3, _, b3 = scoring.compute("cyber", {k: 1 for k in scoring.AI_FACTORS}, [2], 1, has_kev=True)
    assert s3 == 75 and "piso_kev_75" in b3["adjustments"]
    s4, _, _ = scoring.compute("tech", f, [1], 5, republished=True)
    assert s4 < s


def test_ai_grounding_drops_invented_data():
    story = StoryInput(1, "cyber", ["Acme confirms breach"], ["Acme Corp said data was stolen."],
                       [("X", 2)], None, [])
    raw = {"title_es": "Acme confirma filtración", "summary_es": "Resumen.", "category": "Data Breaches",
           "threat_actor": "Lazarus Group", "affected_org": "Acme Corp", "cves": ["CVE-2026-0001"],
           "incident_date": "2999-01-01", "status": "cualquier cosa", "verification": "no_verificado",
           "attack_type": "Data Breach"}
    out, flags = validate_item("cyber", raw, story)
    assert out["threat_actor"] is None and "atribucion_descartada" in flags
    assert out["affected_org"] == "Acme Corp"
    assert out["cves"] == []                      # la IA no puede añadir CVE
    assert out["incident_date"] is None           # fecha futura descartada
    assert out["status"] == "Sin información suficiente"
    assert "afirmacion_no_verificada" in flags
