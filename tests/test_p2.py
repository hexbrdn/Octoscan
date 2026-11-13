#!/usr/bin/env python3
# Octoscan — P2 (Validation & Correlation) testleri
# Çalıştır:  python tests/test_p2.py   (veya)  python -m pytest tests/ -q
import sys
import json
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pro_core import Finding, FindingStore
from pro_validation import (finding_signature, correlate, apply_confidence_and_fp,
                            apply_retest, load_baseline, validate,
                            find_previous_baseline)


# ── Korelasyon: aynı sorun iki araçtan → tek bulgu, kaynaklar birleşir ────────
def test_correlate_merges_same_issue():
    a = Finding(title="[nuclei] Missing HSTS", severity="medium", category="hsts",
                target="https://x.com/", tool="nuclei", evidence="nuclei kanıt")
    b = Finding(title="HSTS başlığı eksik", severity="low", category="hsts",
                target="https://x.com/", tool="header-scan", evidence="header kanıt")
    merged, n = correlate([a, b])
    assert len(merged) == 1 and n == 1
    m = merged[0]
    assert set(m.sources) == {"nuclei", "header-scan"}
    assert "nuclei kanıt" in m.evidence and "header kanıt" in m.evidence
    assert m.severity == "medium"        # en yüksek severity korunur


def test_correlate_cve_across_tools():
    a = Finding(title="CVE-2021-1234", cve="CVE-2021-1234", severity="high",
                target="10.0.0.1:443", tool="nmap-nse")
    b = Finding(title="[nuclei] some cve", cve="CVE-2021-1234", severity="high",
                target="10.0.0.1:443", tool="nuclei")
    merged, n = correlate([a, b])
    assert len(merged) == 1 and set(merged[0].sources) == {"nmap-nse", "nuclei"}


def test_correlate_keeps_distinct():
    a = Finding(title="HSTS eksik", category="hsts", target="https://a.com/")
    b = Finding(title="HSTS eksik", category="hsts", target="https://b.com/")
    merged, n = correlate([a, b])
    assert len(merged) == 2 and n == 0   # farklı host → birleşmez


def test_coverage_not_merged():
    # İki farklı eksik araç NOT_TESTED → ayrı kalmalı
    a = Finding(title="[NOT_TESTED] x — 'nuclei' kurulu değil", category="coverage",
                target="x", step_state="NOT_TESTED", tool="nuclei")
    b = Finding(title="[NOT_TESTED] x — 'arjun' kurulu değil", category="coverage",
                target="x", step_state="NOT_TESTED", tool="arjun")
    merged, n = correlate([a, b])
    assert len(merged) == 2


# ── Confidence / FP ───────────────────────────────────────────────────────────
def test_confidence_corroborated_confirms():
    f = Finding(title="Missing HSTS", category="hsts", target="x",
                status="POTENTIAL", tool="nuclei")
    f.sources = ["nuclei", "zap"]
    apply_confidence_and_fp(f)
    assert f.status == "CONFIRMED" and f.confidence == "high"


def test_confidence_single_signal_stays_potential():
    f = Finding(title="GraphQL introspection etkin", category="graphql introspection",
                target="x", status="POTENTIAL", tool="api-scan")
    f.sources = ["api-scan"]
    apply_confidence_and_fp(f)
    assert f.status == "POTENTIAL" and f.confidence == "low"


def test_confidence_authz_never_confirmed():
    f = Finding(title="IDOR olası", category="authorization", target="x",
                status="POTENTIAL", manual_review_required=True)
    f.sources = ["authz-compare", "zap"]     # korele olsa bile
    apply_confidence_and_fp(f)
    assert f.status != "CONFIRMED"
    assert f.manual_review_required is True


def test_confidence_factual_single_confirmed():
    f = Finding(title="SPF kaydı yok", category="spf", target="x",
                status="POTENTIAL", tool="dig")
    f.sources = ["dig"]
    apply_confidence_and_fp(f)
    assert f.status == "CONFIRMED"


def test_not_tested_left_inconclusive():
    f = Finding(title="[NOT_TESTED] ...", category="coverage", target="x",
                step_state="NOT_TESTED", status="INCONCLUSIVE")
    apply_confidence_and_fp(f)
    assert f.status == "INCONCLUSIVE"


# ── Retest ────────────────────────────────────────────────────────────────────
def test_retest_new_persistent_remediated():
    baseline = [
        {"title": "Eski bulgu", "target": "x", "cve": "", "status": "CONFIRMED",
         "step_state": "COMPLETED", "phase": "web", "category": "hsts"},
        {"title": "Giderilen", "target": "x", "cve": "", "status": "CONFIRMED",
         "step_state": "COMPLETED", "phase": "web", "category": "cors"},
    ]
    cur = [
        Finding(title="Eski bulgu", target="x", category="hsts"),   # PERSISTENT
        Finding(title="Yeni bulgu", target="x", category="csp"),    # NEW
    ]
    remediated = apply_retest(cur, baseline)
    statuses = {f.title: f.retest_status for f in cur}
    assert statuses["Eski bulgu"] == "PERSISTENT"
    assert statuses["Yeni bulgu"] == "NEW"
    assert len(remediated) == 1 and remediated[0].title == "Giderilen"
    assert remediated[0].status == "REMEDIATED"


# ── validate() uçtan uca + baseline dosyası ───────────────────────────────────
def test_validate_end_to_end_and_baseline_file():
    store = FindingStore()
    store.add(Finding(title="[nuclei] Missing HSTS", category="hsts",
                      target="https://x/", tool="nuclei", severity="medium"))
    store.add(Finding(title="HSTS başlığı eksik", category="hsts",
                      target="https://x/", tool="header-scan", severity="low"))
    store.add(Finding(title="IDOR olası", category="authorization",
                      target="https://x/u/1", tool="authz-compare",
                      manual_review_required=True))
    # baseline dosyası
    d = Path(tempfile.mkdtemp())
    (d / "findings.json").write_text(json.dumps({"findings": [
        {"title": "Eskiden vardı", "target": "https://x/", "cve": "",
         "status": "CONFIRMED", "step_state": "COMPLETED", "phase": "web",
         "category": "cors"}]}), encoding="utf-8")
    summary = validate(store, baseline_path=str(d / "findings.json"))
    assert summary["correlated_groups"] == 1          # HSTS birleşti
    assert summary["confirmed"] >= 1                   # HSTS CONFIRMED
    assert summary["manual_review"] == 1               # IDOR kuyrukta
    assert summary["remediated"] == 1                  # 'Eskiden vardı' giderildi
    titles = [f.title for f in store.items]
    assert "Eskiden vardı" in titles


def test_find_previous_baseline(tmp=None):
    root = Path(tempfile.mkdtemp())
    old = root / "web_example.com_20260101_000000"
    old.mkdir()
    (old / "findings.json").write_text('{"findings":[]}', encoding="utf-8")
    cur = root / "web_example.com_20260102_000000"
    cur.mkdir()
    bp = find_previous_baseline(root, "web", "example.com", cur)
    assert bp and bp.endswith("findings.json") and "20260101" in bp


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items())
           if k.startswith("test_") and callable(v)]
    passed = failed = 0
    for fn in fns:
        try:
            fn(); print(f"  PASS  {fn.__name__}"); passed += 1
        except Exception as e:
            print(f"  FAIL  {fn.__name__}: {e}"); failed += 1
    print(f"\n{passed} passed, {failed} failed / {len(fns)} total")
    sys.exit(1 if failed else 0)
