#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  Octoscan — Yetki Karşılaştırma Motoru (pro_authz)                    ║
# ║  İki hesap + anonim ile IDOR/BOLA/BFLA tespiti (PRD §3.3/§3.4, P1).        ║
# ╚══════════════════════════════════════════════════════════════════════════╝
"""
Mantık: Bir kaynağa (URL/endpoint) sahip kullanıcı A erişebiliyorsa, BAŞKA bir
kullanıcı B ya da ANONİM aynı kaynağa erişebiliyor + içerik benziyorsa bu olası
bir yetkilendirme ihlalidir:
  * B erişebiliyor            → yatay yetki ihlali (IDOR / BOLA)
  * Anonim erişebiliyor       → kimlik doğrulama eksik (broken authentication)
  * Düşük rol admin yolu alır → fonksiyon-seviyesi yetki ihlali (BFLA)

ÖNEMLİ (PRD): Yetkilendirme otomatik KESİN doğrulanamaz. Tüm bulgular POTENTIAL +
manuel_review_required=True olarak işaretlenir. İçerik benzerliği sezgiseldir.
"""

import re
import difflib
from urllib.parse import urlparse

from pro_core import sub, info, ok

# Nesne-referanslı (IDOR aday) URL kalıpları
_ID_IN_PATH = re.compile(r"/(\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                         r"[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24,32})(/|$)", re.I)
_ID_IN_QUERY = re.compile(r"[?&](id|uid|user|user_id|account|order|invoice|doc|"
                          r"file|object|pid|gid|num|no)=[^&]+", re.I)
_ADMIN_PATH = re.compile(r"/(admin|administrator|manage|management|internal|backend|"
                         r"console|dashboard|config|settings|users?|roles?|audit)(/|$|\?)",
                         re.I)
_DENIED = re.compile(r"(access denied|forbidden|unauthorized|not authori[sz]ed|"
                     r"permission denied|login required|please log in|sign in to|"
                     r"403 forbidden|401 unauthorized)", re.I)


def select_idor_candidates(urls, limit=150) -> list:
    """Nesne referansı içeren (IDOR/BOLA adayı) URL'leri süzer."""
    out = []
    for u in urls:
        if not u.startswith("http"):
            continue
        if _ID_IN_PATH.search(urlparse(u).path) or _ID_IN_QUERY.search(u):
            out.append(u)
    # tekilleştir, sıra koru
    seen, uniq = set(), []
    for u in out:
        if u not in seen:
            seen.add(u); uniq.append(u)
    return uniq[:limit]


def _denied(resp: dict) -> bool:
    st = resp.get("status", 0)
    if st in (401, 403):
        return True
    return bool(_DENIED.search(resp.get("body", "") or ""))


def _accessible(resp: dict) -> bool:
    return resp.get("status", 0) == 200 and not _denied(resp)


def _similar(a: dict, b: dict, thr: float = 0.85) -> bool:
    """İki yanıt 'aynı kaynağı' döndürüyor mu? (sezgisel içerik benzerliği)"""
    ba, bb = (a.get("body") or ""), (b.get("body") or "")
    if ba and bb:
        return difflib.SequenceMatcher(None, ba[:4000], bb[:4000]).quick_ratio() >= thr
    la, lb = a.get("len", len(ba)), b.get("len", len(bb))
    if la == 0 and lb == 0:
        return True
    return abs(la - lb) / max(la, lb, 1) < 0.15


def classify_access(ra: dict, rb: dict, ran: dict) -> list:
    """Saf karar fonksiyonu (test edilebilir): sahip A, diğer B, anonim yanıtlarından
    olası yetki bulgularını döndürür. [{category,severity,title,why}]

    FP azaltma (düzeltildi): Kaynak zaten ANONİM erişilebiliyorsa bu PUBLIC/paylaşılan
    bir kaynaktır → B'nin erişmesi IDOR DEĞİLDİR (yalnız 'kimlik doğrulama eksik' olarak
    raporlanır). IDOR yalnızca kaynak gerçekten KORUNUYORKEN (anon reddedilmiş) başka bir
    kullanıcı erişebiliyorsa işaretlenir."""
    findings = []
    if not _accessible(ra):
        return findings  # A erişemiyorsa baseline yok → sonuçsuz

    anon_ok = ran is not None and _accessible(ran) and _similar(ra, ran)
    if anon_ok:
        findings.append({
            "category": "auth", "severity": "high",
            "title": "Kimlik doğrulama eksik — kaynak anonim erişilebilir",
            "why": "Kimlikli kullanıcının gördüğü kaynağa anonim istek de 200 + "
                   "benzer içerik döndürdü (kaynak public/paylaşılan)."})

    if rb is not None and _accessible(rb) and _similar(ra, rb):
        if anon_ok:
            # Kaynak zaten herkese açık → B'nin erişmesi IDOR değil; tekrar bulgu üretme
            pass
        else:
            # Kaynak KORUNUYOR (anon reddedildi) ama BAŞKA kullanıcı erişebildi → gerçek IDOR sinyali
            findings.append({
                "category": "authorization", "severity": "high",
                "title": "Yatay yetki ihlali olası (IDOR/BOLA)",
                "why": "Kaynak anonim erişime KAPALI, fakat farklı kullanıcı (B) 200 + "
                       "benzer içerikle erişti — erişim denetimi atlanmış olabilir."})
    return findings


def run_authz_tests(ctx, urls, sessions, anon, max_urls=120) -> int:
    """İki+ oturum ile IDOR/BOLA/BFLA karşılaştırması yapar, bulgu ekler.
    sessions: en az 2 kimlikli Session (A baseline, diğerleri 'other')."""
    authed = [s for s in sessions if getattr(s, "authenticated", False)]
    if len(authed) < 2:
        sub("Yetki karşılaştırması için en az 2 test hesabı gerekir — atlandı "
            "(config auth.accounts)")
        return 0
    cand = select_idor_candidates(urls, limit=max_urls)
    if not cand:
        sub("IDOR/BOLA adayı URL (nesne referanslı) bulunamadı")
        return 0
    a = authed[0]
    others = authed[1:]
    info(f"Yetki karşılaştırması: {len(cand)} aday URL · A={a.name} · "
         f"diğer={', '.join(o.name for o in others)}")
    added = 0
    for url in cand:
        ra = a.fetch(url)
        ran = anon.fetch(url) if anon else None
        for b in others:
            rb = b.fetch(url)
            for f in classify_access(ra, rb, ran):
                ctx.finding(
                    title=f["title"], severity=f["severity"], phase=ctx_phase(ctx),
                    category=f["category"], target=url,
                    description=f["why"] + f"  (A={a.name}, B={b.name})",
                    evidence=f"A:{ra.get('status')}({ra.get('len')}b) "
                             f"B:{rb.get('status')}({rb.get('len')}b) "
                             f"anon:{(ran or {}).get('status','-')}",
                    tool="authz-compare", status="POTENTIAL", confidence="low",
                    manual_review_required=True)
                added += 1
            # NOT: ran'ı sıfırlamıyoruz — IDOR FP elemesi (anon-kapalı şartı) her
            # kullanıcı için gerekli. Tekrarlı anon bulguları store'da dedup olur.

    # ── BFLA: düşük rollü kullanıcı admin yolu alabiliyor mu? ────────────────
    admin_urls = [u for u in urls if _ADMIN_PATH.search(u)][:max_urls]
    for url in admin_urls:
        for s in authed:
            if (getattr(s, "role", "") or "").lower() in ("admin", "administrator"):
                continue
            r = s.fetch(url)
            if _accessible(r):
                ctx.finding(
                    title="Fonksiyon-seviyesi yetki ihlali olası (BFLA)",
                    severity="high", phase=ctx_phase(ctx), category="bfla",
                    target=url,
                    description=f"'{s.name}' ({s.role}) yönetim görünümlü bir yola "
                                f"erişebildi.",
                    evidence=f"{s.name}:{r.get('status')}({r.get('len')}b)",
                    tool="authz-compare", status="POTENTIAL", confidence="low",
                    manual_review_required=True)
                added += 1
    if added:
        ok(f"Yetki karşılaştırması: {added} olası bulgu (hepsi manuel doğrulama ister)")
    return added


def ctx_phase(ctx) -> str:
    """ScanContext'ten faz adı (web/api) — basit sezgi."""
    return getattr(ctx, "_authz_phase", "web")
