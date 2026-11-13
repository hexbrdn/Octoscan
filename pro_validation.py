#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  Octoscan — Validation & Correlation Engine (pro_validation)          ║
# ║  Kanıta dayalı birleştirme · confidence · FP ayıklama · retest (PRD §2.5). ║
# ╚══════════════════════════════════════════════════════════════════════════╝
"""
Bu motor ham bulguları "doğrulanmış/korele edilmiş" hâle getirir:
  1) Korelasyon : aynı sorunu birden çok araç bulduysa TEK bulguda birleştir,
                  kaynakları (tool'ları) ve kanıtları topla.
  2) Confidence : 2+ bağımsız araç doğruluyorsa yüksek + CONFIRMED;
                  tek-sinyal (sürüm/200/introspection) → düşük + POTENTIAL.
  3) FP ayıklama: deterministik gözlemler (eksik header, SPF/DMARC, zayıf TLS)
                  CONFIRMED; otomatik doğrulanamayanlar (authz/business) POTENTIAL +
                  manuel kuyruğa.
  4) Retest     : önceki çalışma varsa NEW / PERSISTENT / REMEDIATED işaretle.

PRD kuralı: güvenli olmayan doğrulama OTOMATİK yapılmaz; manuel gerektirenler asla
'CONFIRMED/başarılı' sayılmaz.
"""

import re
import json
from pathlib import Path
from urllib.parse import urlparse

from pro_core import Finding, SEVERITY_WEIGHT, info, ok, sub

# Deterministik (tek gözlemle doğrulanabilen) kategoriler → CONFIRMED olabilir
_FACTUAL_CATS = {
    "hsts", "content-security-policy", "x-frame-options", "x-content-type-options",
    "referrer-policy", "permissions-policy", "headers", "spf", "dmarc", "dkim",
    "self-signed", "expired cert", "weak cipher", "sslv", "tls 1.0", "cors",
    "zone transfer",
}
# Tek başına zafiyet İLAN EDİLMEMESİ gereken sinyaller (PRD)
_SINGLE_SIGNAL_CATS = {"swagger", "graphql introspection", "exploit"}
# Otomatik doğrulanamayan (insan gerektiren) kategoriler
_MANUAL_CATS = {"authorization", "business-logic", "auth", "idor", "bola", "bfla",
                "mass-assignment"}


def _host(target: str) -> str:
    t = (target or "").strip()
    if "://" in t:
        try:
            u = urlparse(t)
            return (u.hostname or "") + (f":{u.port}" if u.port else "")
        except Exception:
            return t
    return t.split("/")[0]


def finding_signature(f: Finding):
    """Aynı sorunu farklı araçlar arası eşleştirmek için kanonik imza."""
    host = _host(f.target).lower()
    if f.cve:
        return ("cve", f.cve.upper(), host)
    cat = (f.category or "").lower().split(",")[0].strip()
    if cat and cat not in ("nuclei", "api", "coverage", "discovery", "info", "zap"):
        return ("cat", cat, host)
    # başlıktan araç önekini at, normalize et
    t = re.sub(r"^\[[^\]]+\]\s*", "", f.title or "").lower()
    t = re.sub(r"[^a-z0-9ğüşıöç ]+", "", t).strip()
    return ("title", t[:48], host)


def correlate(findings):
    """Aynı imzalı bulguları birleştirir. (merged_list, birleştirilen_grup_sayısı)."""
    groups = {}
    order = []
    for f in findings:
        sig = finding_signature(f)
        if sig not in groups:
            groups[sig] = []
            order.append(sig)
        groups[sig].append(f)
    merged, n_merged = [], 0
    for sig in order:
        grp = groups[sig]
        if len(grp) == 1:
            g = grp[0]
            if not g.sources and g.tool:
                g.sources = [g.tool]
            merged.append(g)
        else:
            n_merged += 1
            merged.append(_merge_group(grp))
    return merged, n_merged


def _merge_group(grp):
    base = max(grp, key=lambda f: (SEVERITY_WEIGHT.get(f.severity, 0), f.cvss))
    tools, refs, ev = [], [], []
    for f in grp:
        if f.tool and f.tool not in tools:
            tools.append(f.tool)
        for r in (f.references or []):
            if r not in refs:
                refs.append(r)
        if f.evidence and f.evidence.strip():
            ev.append(f"[{f.tool or '?'}] {f.evidence.strip()[:400]}")
    base.sources = tools
    base.references = refs
    base.cvss = max((f.cvss for f in grp), default=base.cvss)
    base.evidence = "\n".join(dict.fromkeys(ev)) or base.evidence
    base.provenance = "korelasyon: " + ", ".join(tools)
    return base


def apply_confidence_and_fp(f: Finding):
    """Confidence + status'u kanıt sayısına ve kategoriye göre ayarlar."""
    if f.step_state == "NOT_TESTED":
        return  # kapsam boşluğu — sonuçsuz kalır
    cat = (f.category or "").lower().split(",")[0].strip()
    n = len(f.sources) if f.sources else (1 if f.tool else 0)

    # 1) Otomatik doğrulanamayan → asla CONFIRMED, manuel kuyruğa
    if cat in _MANUAL_CATS or f.manual_review_required:
        f.manual_review_required = True
        if f.status == "CONFIRMED":
            f.status = "POTENTIAL"
        if not f.confidence or f.confidence == "medium":
            f.confidence = "low"
        return

    # 2) Çok-araç doğrulaması → yüksek güven + CONFIRMED
    if n >= 2:
        f.confidence = "high"
        if f.status in ("POTENTIAL", "", None):
            f.status = "CONFIRMED"
        return

    # 3) Deterministik gözlem → CONFIRMED (tek araç yeterli)
    if cat in _FACTUAL_CATS:
        f.status = "CONFIRMED" if f.status != "FALSE_POSITIVE" else f.status
        if not f.confidence or f.confidence == "low":
            f.confidence = "high"
        return

    # 4) Tek-sinyal (sürüm/200/introspection) → düşük güven, POTENTIAL
    low_sig = (cat in _SINGLE_SIGNAL_CATS or
               "sürüm ifşa" in f.title.lower() or
               "introspection" in f.title.lower() or
               "dokümantasyonu ifşa" in f.title.lower())
    if low_sig:
        f.confidence = "low"
        if f.status == "CONFIRMED":
            f.status = "POTENTIAL"


def load_baseline(path) -> list:
    """Önceki çalışmanın findings.json'ını yükler → bulgu dict listesi."""
    try:
        d = json.loads(Path(path).read_text(encoding="utf-8"))
        return d.get("findings", []) if isinstance(d, dict) else []
    except Exception:
        return []


def _bkey(d: dict):
    return ((d.get("title", "") or "").lower().strip(),
            (d.get("target", "") or "").lower().strip(),
            (d.get("cve", "") or "").upper().strip())


def apply_retest(findings, baseline):
    """findings'e retest_status (NEW/PERSISTENT) işler; REMEDIATED bulguları döndürür."""
    base_map = {_bkey(b): b for b in baseline}
    cur_keys = set()
    for f in findings:
        k = (f.title.lower().strip(), f.target.lower().strip(), f.cve.upper().strip())
        cur_keys.add(k)
        if f.step_state == "NOT_TESTED":
            continue
        f.retest_status = "PERSISTENT" if k in base_map else "NEW"

    remediated = []
    for k, b in base_map.items():
        if k in cur_keys:
            continue
        # Yalnız gerçek (NOT_TESTED olmayan) bulgular 'REMEDIATED' sayılır
        if b.get("step_state") == "NOT_TESTED" or b.get("status") == "REMEDIATED":
            continue
        remediated.append(Finding(
            title=b.get("title", "?"), severity="info",
            phase=b.get("phase", "network"), category=b.get("category", ""),
            target=b.get("target", ""),
            description="Önceki çalışmada vardı, bu çalışmada tespit edilmedi — "
                        "giderilmiş olabilir (doğrulayın).",
            tool=b.get("tool", ""), status="REMEDIATED", confidence="low",
            retest_status="REMEDIATED"))
    return remediated


def find_previous_baseline(out_root, meth_key, target_safe, current_dir):
    """Aynı tür+hedef için en son önceki findings.json yolunu döndürür (retest için)."""
    root = Path(out_root)
    if not root.is_dir():
        return None
    prefix = f"{meth_key}_{target_safe}_"
    cands = []
    for p in root.iterdir():
        if p.is_dir() and p.name.startswith(prefix) and p != Path(current_dir):
            fj = p / "findings.json"
            if fj.exists():
                cands.append((p.name, fj))
    if not cands:
        return None
    cands.sort(reverse=True)  # en yeni timestamp
    return str(cands[0][1])


def validate(store, baseline_path=None, log=None) -> dict:
    """Ana giriş: store'u korele + doğrular (yerinde değiştirir), özet döndürür."""
    items = store.items
    merged, n_groups = correlate(items)
    for f in merged:
        apply_confidence_and_fp(f)
    remediated = []
    if baseline_path:
        base = load_baseline(baseline_path)
        if base:
            remediated = apply_retest(merged, base)
            merged = merged + remediated
    store.set_items(merged)

    manual_q = [f for f in merged
                if f.manual_review_required and f.step_state != "NOT_TESTED"]
    confirmed = [f for f in merged if f.status == "CONFIRMED"]
    not_tested = [f for f in merged if f.step_state == "NOT_TESTED"]
    summary = {
        "total": len(merged),
        "correlated_groups": n_groups,
        "confirmed": len(confirmed),
        "manual_review": len(manual_q),
        "not_tested": len(not_tested),
        "remediated": len(remediated),
        "retested_against": baseline_path or "",
    }
    if log:
        log.info(f"VALIDATION: {summary}")
    msg = (f"Doğrulama: {n_groups} korelasyon birleştirme · "
           f"{len(confirmed)} CONFIRMED · {len(manual_q)} manuel kuyruk")
    if remediated:
        msg += f" · {len(remediated)} REMEDIATED (retest)"
    ok(msg)
    return summary


def manual_review_queue(store) -> list:
    return [f for f in store.items
            if f.manual_review_required and f.step_state != "NOT_TESTED"]
