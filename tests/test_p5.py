#!/usr/bin/env python3
# Octoscan — P5 (Orchestration: step-state, izolasyon, completeness, budget) testleri
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import json
import time
from pro_orchestrator import RunTracker, is_target_completed
from pro_core import StepState, FindingStore, _throttle
from pro_scope import ScopeManager
from pro_phases import ScanContext


# ── RunTracker ────────────────────────────────────────────────────────────────
def test_tracker_states_and_completeness():
    t = RunTracker()
    r1 = t.start("a"); t.complete(r1)
    r2 = t.start("b"); t.fail(r2, "patladı")
    t.skip("c")
    assert t.is_complete() is False            # bir FAILED var
    assert "b" in t.failed_steps()
    c = t.counts()
    assert c[StepState.COMPLETED] == 1 and c[StepState.FAILED] == 1
    assert c[StepState.SKIPPED] == 1
    s = t.summary()
    assert s["complete"] is False and len(s["steps"]) == 3


def test_tracker_all_complete():
    t = RunTracker()
    t.complete(t.start("x")); t.complete(t.start("y"))
    assert t.is_complete() is True
    assert t.summary()["complete"] is True


# ── ctx.step izolasyonu: çöken adım sonrakini durdurmaz ──────────────────────
def _ctx(mode="auto", profile="safe-active"):
    d = Path(tempfile.mkdtemp())
    # IP hedefi → DNS yok
    return ScanContext("127.0.0.1", {"settings": {}}, d, FindingStore(), None,
                       mode=mode, profile=profile)


def test_step_failure_is_isolated():
    ctx = _ctx()
    order = []
    ctx.step("adim1", lambda: order.append("1"))
    ctx.step("patlayan", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    ctx.step("adim3", lambda: order.append("3"))   # çalışmalı (izolasyon)
    assert order == ["1", "3"]                      # patlayan sonrasını durdurmadı
    assert "patlayan" in ctx.tracker.failed_steps()
    assert ctx.tracker.is_complete() is False


def test_step_returns_value_and_records_completed():
    ctx = _ctx()
    out = ctx.step("hesapla", lambda: 42)
    assert out == 42
    assert ctx.tracker.counts()[StepState.COMPLETED] == 1


def test_step_gated_out_by_passive_profile():
    ctx = _ctx(profile="passive")
    ran = []
    # aggressive adım pasif profilde ATLANMALI
    ctx.step("gürültülü", lambda: ran.append(1), aggressive=True)
    assert ran == []
    assert ctx.tracker.counts().get(StepState.SKIPPED) == 1


# ── Hedef-başı taze bütçe (çoklu hedefte paylaşılmaz) ────────────────────────
def test_per_target_fresh_budget():
    cfg = {"scope": {"request_budget": 2}}
    # Her hedef için AYRI ScopeManager → her biri taze 2 bütçe
    s1 = ScopeManager(cfg, ["a.com"])
    assert s1.in_scope_url("https://a.com/1")
    assert s1.in_scope_url("https://a.com/2")
    assert not s1.in_scope_url("https://a.com/3")   # s1 bütçesi bitti
    assert s1.budget_hit is True
    s2 = ScopeManager(cfg, ["b.com"])               # yeni hedef → taze bütçe
    assert s2.in_scope_url("https://b.com/1")        # s1'in tükenişi s2'yi etkilemez
    assert s2.budget_hit is False


def test_budget_hit_in_summary():
    s = ScopeManager({"scope": {"request_budget": 1}}, ["x.com"])
    s.in_scope_url("https://x.com/a")
    s.in_scope_url("https://x.com/b")   # bütçeyi aşar
    assert s.summary()["budget_hit"] is True


# ── HTTP hız sınırı (throttle) ───────────────────────────────────────────────
def test_throttle_enforces_delay():
    cfg = {"settings": {"http_rate": 50, "http_jitter_ms": 0}}  # 50/sn → 20ms ara
    _throttle(cfg)                      # ilk çağrı: zamanlayıcıyı ayarlar
    t0 = time.time()
    _throttle(cfg); _throttle(cfg); _throttle(cfg)   # 3 çağrı ≈ 3×20ms
    elapsed = time.time() - t0
    assert elapsed >= 0.04              # en az ~40ms beklemeli


def test_throttle_disabled_is_instant():
    cfg = {"settings": {"http_rate": 0}}
    t0 = time.time()
    for _ in range(50):
        _throttle(cfg)
    assert (time.time() - t0) < 0.2     # sınırsız → neredeyse anında


# ── Resume: tamamlanmış hedef tespiti ────────────────────────────────────────
def test_is_target_completed():
    root = Path(tempfile.mkdtemp())
    d = root / "web_example.com_20260101_000000"
    d.mkdir()
    (d / "run_meta.json").write_text(json.dumps(
        {"completeness": {"complete": True}, "dry_run": False}), encoding="utf-8")
    assert is_target_completed(root, "web", "example.com") is True
    assert is_target_completed(root, "api", "example.com") is False   # farklı tür
    assert is_target_completed(root, "web", "other.com") is False     # farklı hedef


def test_is_target_not_completed_when_incomplete():
    root = Path(tempfile.mkdtemp())
    d = root / "web_x.com_20260101_000000"
    d.mkdir()
    (d / "run_meta.json").write_text(json.dumps(
        {"completeness": {"complete": False}, "dry_run": False}), encoding="utf-8")
    assert is_target_completed(root, "web", "x.com") is False   # eksik → sürdürülmeli


def test_is_target_dry_run_not_counted():
    root = Path(tempfile.mkdtemp())
    d = root / "web_x.com_20260101_000000"
    d.mkdir()
    (d / "run_meta.json").write_text(json.dumps(
        {"completeness": {"complete": True}, "dry_run": True}), encoding="utf-8")
    assert is_target_completed(root, "web", "x.com") is False   # dry-run sayılmaz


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
