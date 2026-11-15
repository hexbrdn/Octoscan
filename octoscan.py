#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║   Octoscan — Metodoloji Odaklı Pentest Orkestratörü                   ║
# ║   Menü → tür seç → hedef → mod (oto/manuel/hibrit) → yol haritası → çalış  ║
# ╚══════════════════════════════════════════════════════════════════════════╝
"""
Octoscan — "Ne tür pentest?" diye sorar, seçilen metodolojinin yol haritasını
çıkarır ve adımları seçtiğin çalışma modunda (otomatik / manuel / hibrit) yürütür.
Çıktı: HTML dashboard + Markdown + JSON (output_pro/<hedef>_<zaman>/).

⚠ Yalnızca açık YAZILI izniniz olan sistemlerde kullanın. Sorumluluk kullanıcıdadır.

Etkileşimli:   python3 octoscan.py
Doğrudan:      python3 octoscan.py -t example.com --type external --mode hybrid
Dış IP:        python3 octoscan.py -t 203.0.113.10 --type external
İç ağ:         python3 octoscan.py -t 10.0.0.0/24 --type internal
Simülasyon:    python3 octoscan.py -t 203.0.113.10 --type full --dry-run
"""

import sys
import time
import argparse
from pathlib import Path
from datetime import datetime

import pro_core as core
from pro_core import (
    C, info, ok, warn, err, sub, stage,
    load_config, setup_logger, set_dry_run, set_verbose, set_active_scope,
    expand_targets, expand_cidr_live, ip_in_exclusions, is_ip_target,
    cfg_get, safe_name, tool_exists, FindingStore, RunProfile,
    ask_choice, ask_text, ask_yes_no,
)
from pro_phases import ScanContext
from pro_scope import ScopeManager
from pro_adapter import register_coverage_gaps
from pro_validation import validate, find_previous_baseline
from pro_orchestrator import is_target_completed
from pro_nessus import import_nessus
from pro_doctor import print_doctor
from pro_history import collect_runs, build_history_html
import pro_methodologies as M
import pro_report

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG = BASE_DIR / "pro_config.yaml"

BANNER = f"""{C.CYAN}{C.BOLD}
   ██████╗  ██████╗████████╗ ██████╗ ███████╗ ██████╗ █████╗ ███╗   ██╗
  ██╔═══██╗██╔════╝╚══██╔══╝██╔═══██╗██╔════╝██╔════╝██╔══██╗████╗  ██║
  ██║   ██║██║        ██║   ██║   ██║███████╗██║     ███████║██╔██╗ ██║
  ██║   ██║██║        ██║   ██║   ██║╚════██║██║     ██╔══██║██║╚██╗██║
  ╚██████╔╝╚██████╗   ██║   ╚██████╔╝███████║╚██████╗██║  ██║██║ ╚████║
   ╚═════╝  ╚═════╝   ╚═╝    ╚═════╝ ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
  ╔════════════════════════════════════════════════════════════════╗
  ║  Metodoloji Odaklı Pentest · 8 Vektör · Menü → Tür → Mod        ║
  ║  Güvenli Tespit + Doğrulama · Bulgu-Güdümlü Raporlama           ║
  ╚════════════════════════════════════════════════════════════════╝{C.RESET}"""

MODES = [
    ("hybrid", "Hibrit — pasif adımlar otomatik, agresif adımlar onay sorar (önerilen)"),
    ("manual", "Manuel — her adımdan önce onay sorar (tam kontrol)"),
    ("auto",   "Otomatik — hiç sormadan tüm adımları çalıştırır (hızlı, gürültülü)"),
]
MODE_KEYS = [m[0] for m in MODES]

PROFILES = [
    ("safe-active", "Güvenli-aktif — kontrollü, düşük etkili istekler (önerilen)"),
    ("passive",     "Pasif — hedefe aktif istek yok (yalnız pasif kaynaklar)"),
    ("authenticated", "Kimlikli — sağlanan test hesaplarıyla (config'den)"),
    ("intrusive-opt-in", "Girişken — üretim etkisi olası; AYRI açık izin gerekir"),
]
PROFILE_KEYS = [p[0] for p in PROFILES]

# Metodoloji → kritik araç listesi (ön-kontrol için)
TOOL_NEEDS = {
    "external": ["nmap", "naabu", "searchsploit", "enum4linux-ng", "smbmap",
                 "snmpwalk", "ssh-audit", "sslscan", "whois", "dig", "amass", "dnsx"],
    "internal": ["nmap", "netexec", "crackmapexec", "enum4linux-ng", "responder",
                 "kerbrute", "ldapdomaindump", "bloodhound-python", "arp-scan",
                 "certipy", "ldapsearch"],
    "web": ["httpx", "subfinder", "nuclei", "feroxbuster", "ffuf", "katana",
            "gau", "wafw00f", "gowitness", "wpscan", "subzy", "arjun",
            "zap-baseline.py"],
    "api": ["httpx", "nuclei", "ffuf", "schemathesis"],
    "segment": ["nmap"],
    "osint": ["theHarvester", "dnstwist", "dig", "amass"],
    "dos": ["nmap", "wafw00f"],
    "full": ["nmap", "naabu", "httpx", "nuclei", "searchsploit"],
}


def legal_gate(skip: bool):
    if skip:
        return
    print(f"""{C.YELLOW}{C.BOLD}
  ⚠  YASAL UYARI
  {'─'*58}
  Bu araç yalnızca AÇIK YAZILI İZNİNİZ olan sistemlerde ve
  yetkili sızma testi / bug bounty kapsamında kullanılabilir.
  İzinsiz tarama birçok ülkede suçtur. Sorumluluk size aittir.
  {'─'*58}{C.RESET}""")
    if not sys.stdin.isatty():
        warn("Etkileşimsiz oturum — yetki onayı varsayıldı (--no-legal ile gizleyin)")
        return
    try:
        ans = input(f"  {C.BOLD}Yetkim olduğunu onaylıyorum (evet/hayır): {C.RESET}").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\nİptal edildi."); sys.exit(0)
    if ans not in ("evet", "e", "yes", "y"):
        print("İptal edildi."); sys.exit(0)


def notify(cfg, message):
    try:
        import urllib.request, json as _j
        slack = cfg_get(cfg, "notifications", "slack_webhook", default="")
        disc = cfg_get(cfg, "notifications", "discord_webhook", default="")
        tgt = cfg_get(cfg, "notifications", "telegram_bot_token", default="")
        tgc = cfg_get(cfg, "notifications", "telegram_chat_id", default="")
        for url, payload in [(slack, {"text": message}), (disc, {"content": message})]:
            if not url:
                continue
            try:
                req = urllib.request.Request(url, data=_j.dumps(payload).encode(),
                                             headers={"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=10)
            except Exception:
                pass
        if tgt and tgc:
            try:
                u = f"https://api.telegram.org/bot{tgt}/sendMessage"
                req = urllib.request.Request(u, data=_j.dumps(
                    {"chat_id": tgc, "text": message}).encode(),
                    headers={"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=10)
            except Exception:
                pass
    except Exception:
        pass


def _fmt_dur(sec):
    sec = int(sec); h, r = divmod(sec, 3600); m, s = divmod(r, 60)
    return f"{h}sa {m}dk {s}sn" if h else (f"{m}dk {s}sn" if m else f"{s}sn")


def scan_target(target, cfg, methodology, mode, out_root, profile="safe-active",
                all_targets=None, baseline=None, nessus=None):
    """Tek hedefte seçilen metodolojiyi çalıştırır ve rapor üretir."""
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    outdir = out_root / f"{methodology.key}_{safe_name(target)}_{ts}"
    outdir.mkdir(parents=True, exist_ok=True)
    log = setup_logger(outdir / "pro.log")
    store = FindingStore()
    # HEDEF-BAŞI scope: taze istek bütçesi (çoklu hedefte bütçe paylaşılmaz).
    # Tüm yetkili hedefleri bilir (çapraz in-scope), ama sayaç her hedefte sıfırlanır.
    scope = ScopeManager(cfg, all_targets or [target])
    set_active_scope(scope)
    ctx = ScanContext(target, cfg, outdir, store, log, mode=mode,
                      profile=profile, scope=scope)

    stage(f"HEDEF: {target}  ·  TÜR: {methodology.name}  ·  "
          f"MOD: {mode.upper()}  ·  PROFİL: {profile}")
    if ctx.target_ip and not ctx.is_ip:
        info(f"Çözülen IP: {ctx.target_ip}")
    info(f"Çıktı dizini: {outdir}")

    # Kapsam boşlukları: eksik araçlar NOT_TESTED olarak rapora işlensin (PRD kabul)
    needed = {t: f"{methodology.name} kontrolü" for t in TOOL_NEEDS.get(methodology.key, [])}
    n_nt = register_coverage_gaps(store, needed, methodology.key, target)
    if n_nt:
        sub(f"{n_nt} araç eksik → NOT_TESTED olarak işaretlendi")

    t0 = time.time()
    interrupted = False
    try:
        methodology.run(ctx)
    except KeyboardInterrupt:
        warn("Kullanıcı tarafından durduruldu — rapora geçiliyor")
        interrupted = True
    except Exception as e:
        err(f"Metodoloji hatası: {e}")
        log.exception("Metodoloji fatal")
    core.INT.reset()
    duration = _fmt_dur(time.time() - t0)

    # ── Tarama bütünlüğü (completeness) + bütçe tükenişi (görünür) ──────────
    track = ctx.tracker.summary()
    complete = track["complete"] and not interrupted
    if not complete:
        reason = ("kullanıcı durdurdu" if interrupted
                  else f"başarısız adım(lar): {', '.join(track['failed_steps'])}")
        warn(f"⚠ Tarama EKSİK tamamlandı — {reason}")
    if scope.summary().get("budget_hit"):
        warn(f"⚠ İstek bütçesi ({scope.request_budget}) tükendi — bazı kontroller "
             f"eksik kalmış olabilir (config scope.request_budget).")
        store.add(core.Finding(
            title="İstek bütçesi tükendi — tarama kapsamı sınırlandı", severity="info",
            phase=methodology.key, category="coverage", target=target,
            step_state="NOT_TESTED", status="INCONCLUSIVE",
            description=f"scope.request_budget={scope.request_budget} aşıldı; "
            "bütçe tükendikten sonraki HTTP kontrolleri çalıştırılmadı.",
            tool="scope-manager"))

    # ── Nessus import (P3): dış araç bulgularını korelasyona kat ────────────
    if nessus:
        store.add_many(import_nessus(nessus))

    # ── Validation & Correlation (P2): korele + confidence + FP + retest ────
    stage("DOĞRULAMA & KORELASYON")
    base = baseline or find_previous_baseline(out_root, methodology.key,
                                              safe_name(target), outdir)
    if base:
        info(f"Retest bazı (önceki çalışma): {base}")
    vsum = validate(store, baseline_path=base, log=log)

    stage("RAPOR ÜRETİLİYOR")
    meta = {
        "target": target, "target_ip": ctx.target_ip,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "phases": [methodology.name], "mode": mode, "profile": profile,
        "duration": duration, "tool": "Octoscan",
        "scope": (scope.summary() if scope else {}),
        "validation": vsum,
        "inventory": ctx.inventory.summary(),
        "completeness": {"complete": complete, "interrupted": interrupted,
                         "failed_steps": track["failed_steps"]},
    }
    # Asset inventory'yi ayrı dosyaya da yaz (P3)
    try:
        (outdir / "inventory.json").write_text(
            __import__("json").dumps(ctx.inventory.to_dict(), indent=2,
                                     ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass
    fmts = cfg_get(cfg, "output", "formats", default=["html", "markdown", "json"])
    paths = pro_report.build_all(outdir, meta, store, ctx, formats=fmts)
    for fmt, p in paths.items():
        ok(f"Rapor ({fmt}): {p}")

    # ── Audit / çalışma metadata (PRD §5/§6: run meta) ──────────────────────
    try:
        import json as _json
        run_meta = {
            "target": target, "type": methodology.key, "mode": mode,
            "profile": profile, "duration": duration,
            "started": datetime.fromtimestamp(t0).isoformat(timespec="seconds"),
            "finished": datetime.now().isoformat(timespec="seconds"),
            "scope": (scope.summary() if scope else {}),
            "validation": vsum, "counts": store.counts(),
            "risk_score": store.risk_score(),
            "inventory": ctx.inventory.summary(),
            "reports": {k: str(v) for k, v in paths.items()},
            "nessus_imported": bool(nessus), "retest_baseline": base or "",
            "dry_run": core.DRY_RUN,
            "completeness": {"complete": complete, "interrupted": interrupted},
            "steps": track["steps"],
        }
        (outdir / "run_meta.json").write_text(
            _json.dumps(run_meta, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass

    c = store.counts()
    print(f"\n{C.CYAN}{C.BOLD}{'═'*60}")
    print(f"  TAMAMLANDI — {target}  ({methodology.name}, {duration})")
    print(f"{'═'*60}{C.RESET}")
    print(f"  {C.RED}Critical:{c['critical']}{C.RESET}  {C.RED}High:{c['high']}{C.RESET}  "
          f"{C.YELLOW}Medium:{c['medium']}{C.RESET}  {C.BLUE}Low:{c['low']}{C.RESET}  "
          f"{C.DIM}Info:{c['info']}{C.RESET}")
    print(f"  Risk Puanı: {C.BOLD}{store.risk_score()}/100{C.RESET}  · Toplam: {len(store)}")
    print(f"  Doğrulama: {C.GREEN}CONFIRMED:{vsum['confirmed']}{C.RESET} · "
          f"{C.YELLOW}manuel kuyruk:{vsum['manual_review']}{C.RESET} · "
          f"{C.DIM}NOT_TESTED:{vsum.get('not_tested',0)}{C.RESET} · "
          f"korelasyon:{vsum['correlated_groups']}"
          + (f" · {C.BLUE}REMEDIATED:{vsum['remediated']}{C.RESET}"
             if vsum['remediated'] else ""))
    comp_txt = (f"{C.GREEN}TAM{C.RESET}" if complete
                else f"{C.RED}EKSİK ({', '.join(track['failed_steps']) or 'kesildi'}){C.RESET}")
    print(f"  Bütünlük: {comp_txt}")
    print(f"  HTML: {paths.get('html','-')}\n")

    notify(cfg, f"[Octoscan] {target} · {methodology.name} tamamlandı — "
                f"C:{c['critical']} H:{c['high']} M:{c['medium']} (risk {store.risk_score()}/100)")
    try:
        import webbrowser
        if paths.get("html"):
            webbrowser.open(f"file://{paths['html']}")
    except Exception:
        pass
    return store


def interactive_select(args):
    """Menü akışı: tür → hedef → mod. Argümanla verilenler atlanır."""
    # 1) Pentest türü
    if args.type and args.type in M.BY_KEY:
        meth = M.BY_KEY[args.type]
    else:
        opts = [(m.name, m.desc) for m in M.REGISTRY]
        idx = ask_choice("NE TÜR PENTEST YAPMAK İSTİYORSUN?", opts, default=1)
        meth = M.REGISTRY[idx - 1]
        ok(f"Seçildi: {meth.name}")

    # 2) Hedef
    targets = _collect_targets(args)
    if not targets:
        t = ask_text("Hedef gir (domain / IP / CIDR)")
        if not t:
            err("Hedef gerekli."); sys.exit(1)
        targets = expand_targets([t])

    # 3) Mod
    if args.mode and args.mode in MODE_KEYS:
        mode = args.mode
    else:
        midx = ask_choice("ÇALIŞMA MODU", [(m[0].upper(), m[1]) for m in MODES], default=1)
        mode = MODE_KEYS[midx - 1]
        ok(f"Mod: {mode.upper()}")

    # 4) Risk profili
    if args.profile and args.profile in PROFILE_KEYS:
        profile = args.profile
    else:
        pidx = ask_choice("RİSK PROFİLİ", [(p[0], p[1]) for p in PROFILES], default=1)
        profile = PROFILE_KEYS[pidx - 1]
        ok(f"Profil: {profile}")
    if profile == "intrusive-opt-in":
        warn("GİRİŞKEN profil seçildi — üretim etkisi olası.")
        if not ask_yes_no("Ayrı açık izniniz + bakım pencereniz var mı?", default=False):
            profile = "safe-active"
            sub("Güvenliğe alındı: safe-active")
    return meth, targets, mode, profile


def _collect_targets(args):
    raw = []
    if args.domain:
        raw.append(args.domain)
    if args.targets:
        raw.extend(args.targets)
    return expand_targets(raw, target_file=args.target_list)


def show_roadmap(meth, targets, mode, profile, cfg):
    """Seçilen metodolojinin yol haritasını gösterir, onay ister."""
    # Temsili bir ctx ile roadmap üret (hedefe bağlı olmayan genel liste)
    dummy = ScanContext(targets[0], cfg, BASE_DIR / "output_pro" / "_tmp",
                        FindingStore(), None, mode=mode, profile=profile)
    steps = meth.roadmap(dummy)
    print(f"\n{C.MAGENTA}{C.BOLD}  ▐ YOL HARİTASI — {meth.name}{C.RESET}")
    print(f"  {C.DIM}Hedef(ler): {', '.join(targets)}   ·   Mod: {mode.upper()}"
          f"   ·   Profil: {profile}{C.RESET}")
    print(f"  {C.MAGENTA}{'─'*60}{C.RESET}")
    for i, s in enumerate(steps, 1):
        if s.startswith("—"):
            print(f"  {C.CYAN}{C.BOLD}{s}{C.RESET}")
        else:
            print(f"   {C.GREEN}{i:>2}.{C.RESET} {s}")
    print(f"  {C.MAGENTA}{'─'*60}{C.RESET}")
    if mode == "manual":
        sub("Manuel mod: her adımdan önce onay sorulacak.")
    elif mode == "hybrid":
        sub("Hibrit mod: agresif adımlar için onay sorulacak.")
    return ask_yes_no("Bu yol haritasıyla başlayalım mı?", default=True)


def _tool_precheck(meth):
    needs = TOOL_NEEDS.get(meth.key, [])
    missing = [t for t in needs if not tool_exists(t)]
    if missing:
        warn(f"Eksik araçlar (ilgili adımlar atlanacak): {', '.join(missing)}")
        sub("Kurmak için: sudo bash install.sh")
    else:
        ok("Gerekli araçlar mevcut")


def main():
    print(BANNER)
    p = argparse.ArgumentParser(description="Octoscan — metodoloji odaklı pentest",
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-t", "--targets", nargs="+", metavar="HEDEF",
                   help="Bir/çok hedef (domain / IP / CIDR)")
    p.add_argument("-d", "--domain", metavar="HEDEF", help="Tek hedef kısayolu")
    p.add_argument("-iL", "--target-list", metavar="DOSYA", help="Hedef listesi dosyası")
    p.add_argument("--type", choices=list(M.BY_KEY.keys()),
                   help="Pentest türü (verilmezse menü açılır): " + ", ".join(M.BY_KEY))
    p.add_argument("--mode", choices=MODE_KEYS, help="Çalışma modu (verilmezse sorulur)")
    p.add_argument("--profile", choices=PROFILE_KEYS,
                   help="Risk profili (verilmezse sorulur): " + ", ".join(PROFILE_KEYS))
    p.add_argument("--config", default=str(DEFAULT_CONFIG))
    p.add_argument("--output", default=None)
    p.add_argument("--baseline", default=None,
                   help="Retest için önceki findings.json yolu (verilmezse otomatik bulunur)")
    p.add_argument("--import-nessus", dest="import_nessus", default=None,
                   help="Nessus .nessus/.csv dosyasını içe aktar (korelasyona katılır)")
    p.add_argument("--dry-run", action="store_true", help="Simülasyon — komutları gösterir")
    p.add_argument("--no-host-discovery", action="store_true",
                   help="CIDR'leri canlı host'lara genişletme")
    p.add_argument("--no-legal", action="store_true")
    p.add_argument("--yes", action="store_true", help="Yol haritası onayını atla")
    p.add_argument("--resume", action="store_true",
                   help="Önceki çalışmada TAM tamamlanan hedefleri atla (çoklu hedef sürdürme)")
    p.add_argument("--doctor", action="store_true",
                   help="Araç varlık/sürüm sağlık kontrolü yapıp çıkar")
    p.add_argument("--history", action="store_true",
                   help="Geçmiş çalışmaları karşılaştır (history.html üret) ve çık")
    p.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args()

    set_dry_run(args.dry_run)
    set_verbose(args.verbose)

    # ── Doctor: araç sağlık kontrolü (tarama yapmaz) ────────────────────────
    if args.doctor:
        print_doctor()
        return

    cfg = load_config(args.config)
    out_root = Path(args.output) if args.output else \
        BASE_DIR / cfg_get(cfg, "output", "directory", default="output_pro")

    # ── History: geçmiş çalışma trendi (tarama yapmaz) ──────────────────────
    if args.history:
        tgts = _collect_targets(args)
        runs = collect_runs(out_root, type_key=args.type,
                            target=(tgts[0] if tgts else None))
        if not runs:
            err("Karşılaştırılacak çalışma bulunamadı (output_pro boş mu?)"); return
        hp = build_history_html(out_root, runs, title="Geçmiş karşılaştırma")
        ok(f"Geçmiş raporu: {hp}  ({len(runs)} çalışma)")
        try:
            import webbrowser
            webbrowser.open(f"file://{hp}")
        except Exception:
            pass
        return
    if args.dry_run:
        print(f"{C.YELLOW}{C.BOLD}  ⚙  DRY-RUN — hiçbir tarama gerçekten çalışmayacak.{C.RESET}")

    # Menü / seçim akışı
    meth, targets, mode, profile = interactive_select(args)

    # Scope: out_of_scope_ips
    oos = cfg_get(cfg, "scope", "out_of_scope_ips", default=[]) or []
    if oos:
        kept = []
        for t in targets:
            if is_ip_target(t) and ip_in_exclusions(t, oos):
                warn(f"KAPSAM DIŞI — atlanıyor: {t}")
            else:
                kept.append(t)
        targets = kept
        if not targets:
            err("Tüm hedefler kapsam dışı — çıkılıyor"); sys.exit(1)

    # Host discovery: CIDR → canlı IP (segment/internal/dos türleri CIDR'i kendi işler)
    if not args.no_host_discovery and meth.key in ("external", "web", "api", "full") \
            and any("/" in t for t in targets):
        targets = expand_cidr_live(targets, cfg)
        if oos:
            targets = [t for t in targets
                       if not (is_ip_target(t) and ip_in_exclusions(t, oos))]
        if not targets:
            err("Host discovery sonrası hedef kalmadı"); sys.exit(1)

    out_root.mkdir(parents=True, exist_ok=True)

    # ── Scope özeti (zorlama hedef-başı scan_target içinde taze bütçeyle kurulur) ──
    sc = ScopeManager(cfg, targets).summary()
    info(f"Kapsam: {len(sc['authorized_domains'])} domain, "
         f"{len(sc['authorized_networks'])} ağ · bütçe/hedef: "
         f"{sc['request_budget'] or 'sınırsız'}")

    _tool_precheck(meth)
    legal_gate(args.no_legal)

    # Yol haritası + onay
    if not args.yes and not args.dry_run:
        if not show_roadmap(meth, targets, mode, profile, cfg):
            print("İptal edildi."); sys.exit(0)
    else:
        show_roadmap(meth, targets, mode, profile, cfg)

    info(f"{len(targets)} hedef · {meth.name} · {mode.upper()} mod · {profile} profil")
    skipped_resume = 0
    for i, tgt in enumerate(targets, 1):
        if core.INT.hard():
            break
        # Resume: önceki çalışmada TAM tamamlanan hedefi atla
        if args.resume and is_target_completed(out_root, meth.key, tgt):
            info(f"[{i}/{len(targets)}] {tgt} — resume: zaten tamamlanmış, atlanıyor")
            skipped_resume += 1
            continue
        if len(targets) > 1:
            print(f"\n{C.MAGENTA}{C.BOLD}[{i}/{len(targets)}] {tgt}{C.RESET}")
        try:
            scan_target(tgt, cfg, meth, mode, out_root, profile=profile,
                        all_targets=targets, baseline=args.baseline,
                        nessus=args.import_nessus)
        except SystemExit:
            raise
        except Exception as e:
            err(f"Hedef başarısız ({tgt}): {e}")
            if len(targets) == 1:
                raise

    if len(targets) > 1:
        done = len(targets) - skipped_resume
        ok(f"Tüm hedefler tamamlandı ({done} tarandı"
           + (f", {skipped_resume} resume-atlandı" if skipped_resume else "") + ")")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{C.YELLOW}Kullanıcı tarafından durduruldu.{C.RESET}")
        sys.exit(130)
