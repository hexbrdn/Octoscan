#!/usr/bin/env python3
# Octoscan — P4 (Rapor & Operasyon: doctor, history, pdf) testleri
import sys
import json
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pro_doctor import doctor_report, TOOLS_BY_SEGMENT
from pro_history import collect_runs, build_history_html
from pro_report import build_all
from pro_core import FindingStore, Finding


# ── Doctor ────────────────────────────────────────────────────────────────────
def test_doctor_report_structure():
    rows = doctor_report()
    assert len(rows) > 10
    for r in rows:
        assert set(r) >= {"segment", "tool", "available", "version", "path"}
    # her segment temsil edilmeli
    segs = {r["segment"] for r in rows}
    assert "web" in segs and "external" in segs and "internal" in segs


def test_doctor_missing_tool_is_false():
    rows = doctor_report()
    # nmap gibi gerçek araçlar yoksa available False olmalı (çökme değil)
    assert all(isinstance(r["available"], bool) for r in rows)


# ── History ───────────────────────────────────────────────────────────────────
def _mk_run(root, name, counts, risk, total, confirmed=0, new=0, remediated=0,
            findings=None):
    d = root / name
    d.mkdir(parents=True)
    data = {
        "summary": {"counts": counts, "risk_score": risk, "total": total},
        "meta": {"validation": {"confirmed": confirmed, "remediated": remediated}},
        "findings": findings or [],
    }
    (d / "findings.json").write_text(json.dumps(data), encoding="utf-8")
    return d


def test_collect_runs_sorted_and_filtered():
    root = Path(tempfile.mkdtemp())
    _mk_run(root, "web_example.com_20260102_000000",
            {"high": 2, "critical": 0}, 30, 5)
    _mk_run(root, "web_example.com_20260101_000000",
            {"high": 1, "critical": 1}, 55, 3)
    _mk_run(root, "external_example.com_20260101_000000",
            {"high": 0}, 0, 1)   # farklı tür
    runs = collect_runs(root, type_key="web", target="example.com")
    assert len(runs) == 2
    assert runs[0]["ts"] < runs[1]["ts"]           # zaman sıralı (eskiden yeniye)
    assert runs[0]["risk"] == 55 and runs[1]["total"] == 5


def test_collect_runs_all_types():
    root = Path(tempfile.mkdtemp())
    _mk_run(root, "web_x.com_20260101_000000", {"high": 1}, 15, 1)
    _mk_run(root, "api_x.com_20260101_000000", {"low": 1}, 1, 1)
    assert len(collect_runs(root)) == 2            # filtre yok → hepsi


def test_build_history_html():
    root = Path(tempfile.mkdtemp())
    _mk_run(root, "web_x.com_20260101_000000", {"critical": 1, "high": 2}, 55, 3,
            confirmed=2, new=3)
    _mk_run(root, "web_x.com_20260102_000000", {"critical": 0, "high": 1}, 15, 1,
            confirmed=1, remediated=2)
    runs = collect_runs(root, "web", "x.com")
    hp = build_history_html(root, runs, "test")
    html = Path(hp).read_text(encoding="utf-8")
    assert "Geçmiş" in html and "<svg" in html     # trend grafiği var
    assert "Remed" in html


def test_build_history_empty():
    root = Path(tempfile.mkdtemp())
    hp = build_history_html(root, [], "bos")
    assert Path(hp).exists()                        # boşta bile çökmemeli


# ── PDF (graceful) ────────────────────────────────────────────────────────────
def test_build_all_with_pdf_graceful():
    store = FindingStore()
    store.add(Finding(title="Test bulgusu", severity="high", target="x"))
    d = Path(tempfile.mkdtemp())
    meta = {"target": "x", "timestamp": "t", "phases": ["Web"], "mode": "auto",
            "profile": "safe-active", "duration": "1dk", "validation": {}}
    paths = build_all(d, meta, store, ctx=None, formats=["html", "json", "pdf"])
    # HTML/JSON her zaman üretilmeli; PDF converter yoksa sessizce atlanır (anahtar yok)
    assert "html" in paths and "json" in paths
    assert Path(paths["html"]).exists()
    # pdf varsa dosya gerçekten oluşmuş olmalı
    if "pdf" in paths:
        assert Path(paths["pdf"]).exists()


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
