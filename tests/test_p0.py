#!/usr/bin/env python3
# Octoscan — P0 birim + entegrasyon testleri
# Çalıştır:  python -m pytest tests/ -q      (veya)  python tests/test_p0.py
import os
import sys
import json
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pro_core as core
from pro_core import (
    Finding, FindingStore, StepState, FindingStatus, RunProfile,
    mask_secrets, cvss_to_severity,
)
from pro_scope import ScopeManager
from pro_adapter import not_tested_finding, register_coverage_gaps, NmapAdapter
import pro_report


# ── Scope Manager ─────────────────────────────────────────────────────────────
def test_scope_domain_in_and_sub():
    s = ScopeManager({"scope": {}}, ["example.com"])
    assert s.in_scope_host("example.com")
    assert s.in_scope_host("api.example.com")        # subdomain da kapsam içi
    assert s.in_scope_host("deep.sub.example.com")
    assert not s.in_scope_host("evil.com")           # kapsam dışı
    assert not s.in_scope_host("notexample.com")


def test_scope_out_of_scope_ip():
    s = ScopeManager({"scope": {"out_of_scope_ips": ["10.0.0.5"]}},
                     ["10.0.0.0/24"])
    assert s.in_scope_ip("10.0.0.9")
    assert not s.in_scope_ip("10.0.0.5")             # açıkça kapsam dışı
    assert not s.in_scope_ip("192.168.1.1")          # ağ dışı


def test_scope_url_and_port_policy():
    s = ScopeManager({"scope": {"exclude_ports": [3389],
                                "allowed_ports": [80, 443]}}, ["example.com"])
    assert s.in_scope_url("https://example.com/")           # 443 izinli
    assert s.in_scope_url("http://example.com/")            # 80 izinli
    assert not s.in_scope_url("https://example.com:8080/")  # allowed_ports dışı
    assert not s.in_scope_url("https://evil.com/")          # host dışı


def test_scope_request_budget():
    s = ScopeManager({"scope": {"request_budget": 2}}, ["example.com"])
    assert s.in_scope_url("https://example.com/a")   # 1
    assert s.in_scope_url("https://example.com/b")   # 2
    assert not s.in_scope_url("https://example.com/c")  # bütçe bitti
    assert not s.has_budget()


def test_scope_active_hook_blocks_http(monkeypatch=None):
    # http_fetch, aktif scope dışı URL'e İSTEK ATMAMALI
    s = ScopeManager({"scope": {}}, ["example.com"])
    core.set_active_scope(s)
    try:
        r = core.http_fetch("https://evil.com/", {"settings": {}}, timeout=2)
        assert r.get("ok") is False and r.get("out_of_scope") is True
    finally:
        core.set_active_scope(None)


# ── Durum makineleri & maskeleme ──────────────────────────────────────────────
def test_profile_allows():
    assert RunProfile.allows("safe-active", "safe-active")
    assert RunProfile.allows("intrusive-opt-in", "safe-active")
    assert not RunProfile.allows("passive", "safe-active")


def test_mask_secrets():
    assert "***" in mask_secrets("api_key=SECRET123VALUE")
    assert "SECRET123VALUE" not in mask_secrets("api_key=SECRET123VALUE")
    assert "***" in mask_secrets("--password hunter2")
    assert "AKIA" not in mask_secrets("AKIAIOSFODNN7EXAMPLE")
    jwt = "eyJhbGciOi.eyJzdWIiOiI.abc123"
    assert "***JWT***" in mask_secrets(jwt)


def test_cvss_to_severity():
    assert cvss_to_severity(9.9) == "critical"
    assert cvss_to_severity(7.0) == "high"
    assert cvss_to_severity(4.0) == "medium"
    assert cvss_to_severity(0.1) == "low"
    assert cvss_to_severity(0) == "info"


# ── NOT_TESTED: araç yok → zafiyet değil, sonuçsuz ───────────────────────────
def test_not_tested_finding():
    f = not_tested_finding("nmap", "network", "port taraması", "1.2.3.4")
    assert f.step_state == StepState.NOT_TESTED
    assert f.status == "INCONCLUSIVE"          # ASLA NOT_VULNERABLE değil
    assert f.severity == "info"
    assert "NOT_TESTED" in f.title


def test_register_coverage_gaps_marks_missing_tool():
    store = FindingStore()
    # Kesinlikle var olmayan bir araç adı → NOT_TESTED üretmeli
    n = register_coverage_gaps(store, {"definitely_not_a_tool_xyz": "test kontrolü"},
                               "web", "example.com")
    assert n == 1
    items = store.items
    assert any(i.step_state == "NOT_TESTED" for i in items)


# ── Finding modeli & dedup ────────────────────────────────────────────────────
def test_finding_dedup_and_enrich():
    store = FindingStore()
    store.add(Finding(title="SPF kaydı yok", severity="medium", category="spf",
                      target="example.com"))
    store.add(Finding(title="SPF kaydı yok", severity="medium", category="spf",
                      target="example.com"))   # dedup
    assert len(store) == 1
    assert store.items[0].remediation            # enrichment doldurdu


def test_finding_manual_review_for_authz():
    store = FindingStore()
    store.add(Finding(title="IDOR benzeri", category="authorization",
                      target="x", severity="high"))
    assert store.items[0].manual_review_required is True


def test_adapter_health_check_shape():
    hc = NmapAdapter().health_check()
    assert set(hc) >= {"tool", "binary", "available", "version", "risk_level"}


# ── Rapor üretimi (fixture) ───────────────────────────────────────────────────
def test_report_build_with_new_fields():
    store = FindingStore()
    store.add(Finding(title="CVE-2017-0144 EternalBlue", severity="critical",
                      cve="CVE-2017-0144", cvss=9.8, target="10.0.0.5:445",
                      status="POTENTIAL", confidence="medium",
                      evidence="api_key=LEAKED_SECRET_TOKEN_123"))
    store.add(not_tested_finding("nuclei", "web", "zafiyet taraması", "example.com"))
    d = Path(tempfile.mkdtemp())
    meta = {"target": "x", "timestamp": "t", "phases": ["Web"], "mode": "hybrid",
            "profile": "safe-active", "duration": "1dk"}
    paths = pro_report.build_all(d, meta, store, ctx=None,
                                 formats=["html", "markdown", "json"])
    h = Path(paths["html"]).read_text(encoding="utf-8")
    assert "CVE-2017-0144" in h
    assert "NOT_TESTED" in h
    assert "LEAKED_SECRET_TOKEN_123" not in h      # kanıtta maskeleme
    j = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    assert j["summary"]["total"] == 2
    assert any(x["step_state"] == "NOT_TESTED" for x in j["findings"])


# ── Basit runner (pytest yoksa) ───────────────────────────────────────────────
if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items())
           if k.startswith("test_") and callable(v)]
    passed = failed = 0
    for fn in fns:
        try:
            fn()
            print(f"  PASS  {fn.__name__}")
            passed += 1
        except Exception as e:
            print(f"  FAIL  {fn.__name__}: {e}")
            failed += 1
    print(f"\n{passed} passed, {failed} failed / {len(fns)} total")
    sys.exit(1 if failed else 0)
