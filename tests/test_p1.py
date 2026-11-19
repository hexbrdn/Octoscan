#!/usr/bin/env python3
# Octoscan — P1 (Web + API) testleri
# Çalıştır:  python tests/test_p1.py   (veya)  python -m pytest tests/ -q
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pro_authz import (classify_access, select_idor_candidates, _similar, _denied,
                       _accessible)
from pro_auth import AuthManager, Session
from pro_adapter import (ZapAdapter, SchemathesisAdapter, ArjunAdapter,
                         SqlmapAdapter, DalfoxAdapter)
from pro_core import RunProfile
from pro_phases import _resp_similar


# ── Yetki karar mantığı (IDOR/BOLA/anon) ─────────────────────────────────────
def _r(status, body="", length=None):
    return {"status": status, "body": body, "len": length if length is not None else len(body)}


def test_classify_idor_detected():
    # A ve B aynı 200 + benzer içerik → IDOR/BOLA
    ra = _r(200, "Fatura #123 — Ahmet — tutar 500TL " * 20)
    rb = _r(200, "Fatura #123 — Ahmet — tutar 500TL " * 20)
    ran = _r(403, "Forbidden")
    out = classify_access(ra, rb, ran)
    cats = [f["category"] for f in out]
    assert "authorization" in cats
    assert "auth" not in cats          # anon erişemedi


def test_classify_broken_auth_anon():
    ra = _r(200, "gizli panel içerik " * 30)
    rb = _r(403, "Forbidden")
    ran = _r(200, "gizli panel içerik " * 30)   # anon da görüyor
    out = classify_access(ra, rb, ran)
    assert any(f["category"] == "auth" for f in out)


def test_classify_public_resource_no_idor_fp():
    # A, B ve anon hepsi 200 + benzer → PUBLIC kaynak. IDOR DEĞİL, yalnız 'missing auth'.
    ra = _r(200, "public ürün sayfası " * 40)
    rb = _r(200, "public ürün sayfası " * 40)
    ran = _r(200, "public ürün sayfası " * 40)
    out = classify_access(ra, rb, ran)
    cats = [f["category"] for f in out]
    assert "auth" in cats            # anon erişiyor → kimlik doğrulama eksik
    assert "authorization" not in cats   # ama IDOR DEĞİL (FP elendi)


def test_classify_idor_only_when_protected():
    # Kaynak anon'a KAPALI (403) ama B erişebiliyor → gerçek IDOR
    ra = _r(200, "A'nın özel faturası " * 40)
    rb = _r(200, "A'nın özel faturası " * 40)
    ran = _r(403, "Forbidden")
    out = classify_access(ra, rb, ran)
    assert any(f["category"] == "authorization" for f in out)


def test_classify_properly_protected_no_finding():
    # B ve anon reddediliyor → bulgu YOK (doğru yetkilendirme)
    ra = _r(200, "veri " * 50)
    rb = _r(403, "Access Denied")
    ran = _r(401, "Unauthorized")
    assert classify_access(ra, rb, ran) == []


def test_classify_no_baseline_when_a_denied():
    # A bile erişemiyorsa baseline yok → bulgu YOK
    ra = _r(403, "Forbidden")
    rb = _r(200, "veri")
    assert classify_access(ra, rb, None) == []


def test_denied_and_accessible():
    assert _denied(_r(403, "x"))
    assert _denied(_r(200, "Access Denied"))
    assert _accessible(_r(200, "normal içerik"))
    assert not _accessible(_r(200, "Please log in to continue"))


def test_similar_threshold():
    a = _r(200, "aynı içerik buraya " * 50)
    b = _r(200, "aynı içerik buraya " * 50)
    c = _r(200, "tamamen farklı bir sayfa " * 50)
    assert _similar(a, b)
    assert not _similar(a, c)


# ── IDOR aday seçimi ──────────────────────────────────────────────────────────
def test_select_idor_candidates():
    urls = [
        "https://x/user/123",
        "https://x/api/v1/orders/4567",
        "https://x/profile?id=9",
        "https://x/doc/550e8400-e29b-41d4-a716-446655440000",
        "https://x/about",                 # aday değil
        "https://x/static/app.js",         # aday değil
    ]
    cand = select_idor_candidates(urls)
    assert "https://x/user/123" in cand
    assert "https://x/profile?id=9" in cand
    assert any("orders/4567" in c for c in cand)
    assert "https://x/about" not in cand
    assert "https://x/static/app.js" not in cand


# ── soft-404 / SPA fallback ───────────────────────────────────────────────────
def test_resp_similar_soft404():
    spa = "<html><body>App shell</body></html>" * 10
    assert _resp_similar(spa, spa)                       # aynı → fallback
    assert not _resp_similar(spa, "DB_PASSWORD=secret\nAPI_KEY=abc")  # farklı → gerçek


# ── Auth manager (ağsız: bearer/basic/header) ────────────────────────────────
def test_auth_bearer_sets_header():
    cfg = {"auth": {"accounts": [
        {"name": "u1", "type": "bearer", "token": "TOKEN123", "role": "user"}]}}
    am = AuthManager(cfg)
    assert am.available()
    s = am._login(cfg["auth"]["accounts"][0])
    assert s is not None and s.authenticated
    assert s.headers.get("Authorization") == "Bearer TOKEN123"


def test_auth_basic_sets_header():
    acc = {"name": "u", "type": "basic", "username": "a", "password": "b"}
    s = AuthManager({})._login(acc)
    assert s and s.headers.get("Authorization", "").startswith("Basic ")


def test_auth_no_accounts():
    assert AuthManager({"auth": {"accounts": []}}).available() is False


# ── Adapter argv (shell YOK — liste) + risk seviyeleri ───────────────────────
def test_zap_argv_is_list():
    argv = ZapAdapter().build_argv(target="https://x", out_file="/tmp/z.json")
    assert isinstance(argv, list)
    assert "-t" in argv and "https://x" in argv and "-J" in argv


def test_schemathesis_argv():
    argv = SchemathesisAdapter().build_argv(schema="https://x/openapi.json",
                                            base_url="https://x")
    assert argv[0] == "schemathesis" and "run" in argv and "--checks" in argv


def test_arjun_argv():
    argv = ArjunAdapter().build_argv(target="https://x", out_file="/tmp/a.json")
    assert "-u" in argv and "https://x" in argv


def test_sqlmap_is_detection_only_and_intrusive():
    argv = SqlmapAdapter().build_argv(target="https://x?id=1")
    assert "--batch" in argv
    assert "--dump" not in argv and "--os-shell" not in argv   # sömürü YOK
    assert SqlmapAdapter().risk_level == RunProfile.INTRUSIVE
    assert DalfoxAdapter().risk_level == RunProfile.INTRUSIVE
    # safe-active profil, intrusive araca izin VERMEMELİ
    assert not RunProfile.allows("safe-active", SqlmapAdapter().risk_level)


def test_safe_tools_are_safe_active():
    assert ZapAdapter().risk_level == RunProfile.SAFE_ACTIVE
    assert SchemathesisAdapter().risk_level == RunProfile.SAFE_ACTIVE
    assert ArjunAdapter().risk_level == RunProfile.SAFE_ACTIVE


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
