#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  Octoscan — Metodolojiler (pro_methodologies)                         ║
# ║  Pentest TÜRÜ odaklı mimari: her tür bir yol haritası + çalıştırıcı.       ║
# ╚══════════════════════════════════════════════════════════════════════════╝
"""
Kullanıcı başta "ne tür pentest?" seçer; seçilen metodoloji kendi yol haritasını
(roadmap) gösterir ve adımları çalışma moduna (auto/manual/hybrid) göre yürütür.

Metodolojiler:
  1 external   Dış Ağ Pentesti        → NetworkPhase
  2 internal   İç Ağ / AD Pentesti    → InternalNetworkPhase (yeni)
  3 web        Web Uygulama Testi     → WebPhase
  4 api        API Testi              → ApiPhase (+ hızlı canlı tespit)
  5 segment    Segmentasyon Testi     → SegmentationPhase (yeni)
  6 osint      Sosyal Müh. / OSINT    → OsintPhase (yeni, kit YOK)
  7 dos        DoS/DDoS Dayanıklılık  → DosResiliencePhase (yeni, saldırı YOK)
  8 full       Tam Kapsamlı           → external+web+api

Güvenlik sınırı: hiçbir metodoloji sömürü/flood/credential-harvest yapmaz.
"""

import re
import time
import subprocess
from pathlib import Path

import pro_core
from pro_core import (
    C, info, ok, warn, err, sub, phase_banner,
    run, tool_exists, is_root, cfg_get, has_provider_key,
    read_text, write_lines, strip_ansi, http_fetch, safe_name,
    is_cidr, as_network, resolve_ip, extract_host, Finding,
)
from pro_phases import (
    ScanContext, NetworkPhase, WebPhase, ApiPhase, _grep,
)


# ════════════════════════════════════════════════════════════════════════════
# Yardımcılar
# ════════════════════════════════════════════════════════════════════════════
def _ensure_alive(ctx) -> list:
    """API/tekil web modülleri için canlı web URL listesi garanti eder.
    Boşsa hızlı bir httpx ile doldurur."""
    alive = ctx.state.get("alive_urls", [])
    if alive:
        return alive
    hosts = [ctx.host]
    wp = WebPhase(ctx)
    alive = wp._httpx(hosts)
    if not alive:
        alive = [f"https://{ctx.host}", f"http://{ctx.host}"]
    ctx.state["alive_urls"] = alive
    return alive


def _default_iface() -> str:
    try:
        r = subprocess.run("ip route get 1.1.1.1", shell=True,
                           capture_output=True, text=True, timeout=5)
        m = re.search(r"dev (\S+)", r.stdout or "")
        return m.group(1) if m else ""
    except Exception:
        return ""


def _live_hosts(ctx, target) -> list:
    """nmap -sn (veya arp-scan) ile canlı host listesi döndürür."""
    if pro_core.DRY_RUN:
        sub("[DRY-RUN] örnek canlı hostlar: 2 adet")
        net = as_network(target)
        base = str(net.network_address) if net else target
        return [base]
    hosts = []
    if is_cidr(target) and tool_exists("arp-scan"):
        _, o = run(f"arp-scan --localnet --quiet 2>/dev/null || arp-scan {as_network(target)}",
                   timeout=300, log=ctx.log, label="arp-scan", silent=True)
        hosts = re.findall(r"(\d+\.\d+\.\d+\.\d+)\s", o or "")
    if not hosts and tool_exists("nmap"):
        _, o = run(f"nmap -sn -n -T4 {as_network(target) or target} -oG -",
                   timeout=1800, log=ctx.log, label="host-discovery", silent=True)
        for ln in (o or "").splitlines():
            m = re.search(r"Host:\s+(\S+).*Status:\s+Up", ln)
            if m:
                hosts.append(m.group(1))
    return list(dict.fromkeys(hosts)) or [target]


# ════════════════════════════════════════════════════════════════════════════
# Metodoloji temel sınıfı + kayıt
# ════════════════════════════════════════════════════════════════════════════
class Methodology:
    key = ""
    name = ""
    desc = ""

    def roadmap(self, ctx) -> list:
        return []

    def run(self, ctx):
        raise NotImplementedError


# ── 1) Dış Ağ ────────────────────────────────────────────────────────────────
class ExternalNetwork(Methodology):
    key, name = "external", "Dış Ağ Pentesti"
    desc = "İnternete açık IP/servislerde port, servis, CVE ve servis-özel kontroller"

    def roadmap(self, ctx):
        return [
            "Pasif recon: whois, ASN/BGP, DNS kayıtları, SPF/DMARC, zone transfer",
            "Tam TCP port taraması (naabu/masscan → nmap)",
            "Derin nmap: servis/sürüm/OS + NSE vulners (CVE/CVSS)",
            "UDP top-port taraması (SNMP/DNS/NTP/IKE)",
            "searchsploit ile Exploit-DB eşleme",
            "Servise özel kontroller: SMB, SNMP, SSH, FTP, NFS, TLS, IKE, RDP, "
            "VNC, Redis, Mongo, MySQL/MSSQL, SMTP, NTP, LDAP, Docker…",
        ]

    def run(self, ctx):
        NetworkPhase(ctx).run()


# ── 2) İç Ağ / Active Directory ──────────────────────────────────────────────
class InternalNetwork(Methodology):
    key, name = "internal", "İç Ağ / AD Pentesti"
    desc = ("İç ağ keşfi + Active Directory enumeration "
            "(SMB/LDAP/Kerberos, LLMNR analizi) — sömürü yok")

    def roadmap(self, ctx):
        return [
            "Canlı host keşfi (arp-scan / nmap -sn)",
            "Her canlı hostta port + servis + NSE vuln taraması",
            "SMB toplu enum: null session, imzalama, paylaşımlar, MS17-010 "
            "(netexec/crackmapexec + enum4linux-ng)",
            "LLMNR/NBT-NS/mDNS pasif analizi (responder -A — zehirleme YOK)",
            "LDAP/AD enum: domain bilgisi, kullanıcılar (netexec ldap / ldapdomaindump)",
            "Kerberos kullanıcı enum (kerbrute — userlist verilmişse)",
            "BloodHound toplama (bloodhound-python — domain+kimlik verilmişse)",
        ]

    def run(self, ctx):
        phase_banner("İÇ AĞ / AD PENTESTİ",
                     "host keşfi · SMB/LDAP/Kerberos enum · LLMNR analizi (zehirleme yok)")
        target = ctx.target
        d = ctx.d("internal", "_.txt").parent

        # 1) Canlı host keşfi
        hosts = _live_hosts(ctx, target) if ctx.gate("Canlı host keşfi") else [target]
        write_lines(ctx.d("internal", "live_hosts.txt"), hosts)
        ctx.artifact("internal", "Canlı hostlar", ctx.d("internal", "live_hosts.txt"), target)
        ok(f"Canlı host: {len(hosts)}")

        # 2) Her host için ağ taraması (port/servis/SMB/MS17-010)
        if ctx.gate("Her hostta port + servis + NSE vuln", aggressive=True):
            max_h = int(cfg_get(ctx.cfg, "settings", "max_live_hosts", default=256))
            for h in hosts[:max_h]:
                if pro_core.INT.hard():
                    break
                sub(f"İç host taranıyor: {h}")
                # alt host: onaysız akış ama scope/profil MİRAS alınır (tutarlılık)
                sub_ctx = ScanContext(h, ctx.cfg, ctx.outdir, ctx.store, ctx.log,
                                      mode="auto", profile=ctx.profile, scope=ctx.scope)
                NetworkPhase(sub_ctx).run()
                # alt host adım durumlarını ana tracker'a taşı (completeness)
                ctx.tracker.steps.extend(sub_ctx.tracker.steps)

        # 3) SMB toplu enum (netexec/crackmapexec)
        nxc = ("nxc" if tool_exists("nxc") else
               "netexec" if tool_exists("netexec") else
               "crackmapexec" if tool_exists("crackmapexec") else "")
        if nxc and ctx.gate(f"SMB toplu enum ({nxc})", aggressive=True):
            of = ctx.d("internal", "nxc_smb.txt")
            tgt = str(as_network(target)) if is_cidr(target) else target
            run(f"{nxc} smb {tgt} --shares", out_file=of, timeout=1200,
                log=ctx.log, label=f"{nxc}-smb", retries=0)
            ctx.artifact("internal", f"{nxc} SMB enum", of, target)
            txt = read_text(of)
            if re.search(r"signing:False", txt, re.I):
                ctx.finding(title="SMB imzalama kapalı (çoklu host) — NTLM relay riski",
                            severity="medium", phase="internal", category="smb signing",
                            target=target, evidence=_grep(txt, "signing:False", limit=15),
                            tool=nxc)
            if re.search(r"\[\+\].*\\:", txt) or "STATUS_SUCCESS" in txt:
                ctx.finding(title="SMB null/guest erişimi olası", severity="high",
                            phase="internal", category="null session", target=target,
                            evidence=_grep(txt, "[+]", limit=15), tool=nxc)

        # 4) LLMNR/NBT-NS pasif analizi (responder -A)
        if tool_exists("responder") and ctx.gate("LLMNR/NBT-NS pasif analizi (responder -A)"):
            iface = _default_iface()
            if iface:
                of = ctx.d("internal", "responder_analyze.txt")
                dur = int(cfg_get(ctx.cfg, "internal", "responder_seconds", default=45))
                info(f"responder -A ({iface}) — {dur}s pasif dinleme (zehirleme YOK)")
                run(f"timeout {dur} responder -I {iface} -A", out_file=of,
                    timeout=dur + 20, log=ctx.log, label="responder-analyze", retries=0)
                ctx.artifact("internal", "responder analiz", of, iface)
                txt = read_text(of)
                if re.search(r"(LLMNR|NBT-NS|MDNS).*(request|poisoned)", txt, re.I):
                    ctx.finding(title="LLMNR/NBT-NS yayını var (poisoning/relay riski)",
                                severity="high", phase="internal", category="null session",
                                target=iface, evidence=txt[:800],
                                description="Ağda LLMNR/NBT-NS isim çözümleme yayını "
                                "gözlendi — Responder ile kimlik bilgisi yakalanabilir. "
                                "DNS dışı isim çözümlemeyi kapatın.", tool="responder")
            else:
                sub("Ağ arayüzü tespit edilemedi — responder atlandı")

        # 5) LDAP / AD enum (domain + kimlik varsa daha derin)
        dom = str(cfg_get(ctx.cfg, "internal", "domain", default="") or "").strip()
        user = str(cfg_get(ctx.cfg, "internal", "username", default="") or "").strip()
        pw = str(cfg_get(ctx.cfg, "internal", "password", default="") or "").strip()
        if nxc and ctx.gate("LDAP/AD enum (netexec ldap)"):
            of = ctx.d("internal", "nxc_ldap.txt")
            auth = f"-u '{user}' -p '{pw}'" if (user and pw) else "-u '' -p ''"
            tgt = str(as_network(target)) if is_cidr(target) else target
            run(f"{nxc} ldap {tgt} {auth}", out_file=of, timeout=600,
                log=ctx.log, label=f"{nxc}-ldap", retries=0)
            ctx.artifact("internal", f"{nxc} LDAP enum", of, target)

        # 6) Kerberos kullanıcı enum (kerbrute) — userlist verilmişse
        userlist = str(cfg_get(ctx.cfg, "internal", "userlist", default="") or "").strip()
        if tool_exists("kerbrute") and dom and userlist and Path(userlist).exists() \
                and ctx.gate("Kerberos kullanıcı enum (kerbrute)", aggressive=True):
            of = ctx.d("internal", "kerbrute_users.txt")
            dc = user and resolve_ip(target) or target
            run(f"kerbrute userenum -d {dom} --dc {target} {userlist} -o {of}",
                timeout=900, log=ctx.log, label="kerbrute", retries=0)
            ctx.artifact("internal", "kerbrute kullanıcı enum", of, dom)

        # 7) BloodHound toplama (domain + kimlik gerekir)
        if tool_exists("bloodhound-python") and dom and user and pw \
                and ctx.gate("BloodHound toplama (bloodhound-python)", aggressive=True):
            info("bloodhound-python ile AD grafiği toplanıyor")
            run(f"bloodhound-python -d {dom} -u '{user}' -p '{pw}' -c All "
                f"-ns {resolve_ip(target) or target} --zip",
                timeout=1800, log=ctx.log, label="bloodhound", retries=0)
            for z in Path.cwd().glob("*bloodhound*.zip"):
                try:
                    dest = ctx.d("internal", z.name)
                    z.replace(dest)
                    ctx.artifact("internal", "BloodHound zip", dest, dom)
                except Exception:
                    pass
        elif dom and not (user and pw):
            sub("BloodHound/LDAP için domain var ama kimlik yok "
                "(config internal.username/password) — kimliksiz adımlar sınırlı")

        # 8) AD CS yanlış yapılandırma (Certipy) — domain+kimlik gerekir
        if tool_exists("certipy") or tool_exists("certipy-ad"):
            if dom and user and pw and ctx.gate("AD CS incelemesi (Certipy)", aggressive=True):
                cp = "certipy" if tool_exists("certipy") else "certipy-ad"
                of = ctx.d("internal", "certipy_adcs.txt")
                run(f"{cp} find -dc-ip {resolve_ip(target) or target} "
                    f"-u '{user}@{dom}' -p '{pw}' -vulnerable -stdout",
                    out_file=of, timeout=600, log=ctx.log, label="certipy", retries=0)
                ctx.artifact("internal", "Certipy AD CS", of, dom)
                txt = read_text(of)
                if re.search(r"ESC\d+|vulnerab", txt, re.I):
                    esc = ", ".join(sorted(set(re.findall(r"ESC\d+", txt))))
                    ctx.finding(title=f"AD CS yanlış yapılandırması ({esc or 'vulnerable'})",
                                severity="high", phase="internal", category="adcs",
                                target=dom, evidence=_grep_m(txt, r"ESC\d+", 15),
                                description="Active Directory Certificate Services'te "
                                "istismar edilebilir şablon/yapılandırma tespit edildi.",
                                tool=cp, status="POTENTIAL", confidence="medium",
                                manual_review_required=True)
        elif dom:
            from pro_adapter import not_tested_finding
            ctx.store.add(not_tested_finding("certipy", "internal",
                          "AD CS yanlış yapılandırma incelemesi", dom))

        # 9) ldapsearch — anonim rootDSE / naming context (düşük riskli enum)
        if tool_exists("ldapsearch") and ctx.gate("ldapsearch rootDSE (anonim)"):
            of = ctx.d("internal", "ldapsearch_rootdse.txt")
            run(f"ldapsearch -x -H ldap://{target} -s base -b '' "
                f"namingContexts defaultNamingContext",
                out_file=of, timeout=120, log=ctx.log, label="ldapsearch", retries=0)
            ctx.artifact("internal", "ldapsearch rootDSE", of, target)


def _grep_m(text, pattern, limit=10):
    out = []
    for ln in (text or "").splitlines():
        if re.search(pattern, ln):
            out.append(ln.strip())
            if len(out) >= limit:
                break
    return "\n".join(out)


# ── 3) Web Uygulama ──────────────────────────────────────────────────────────
class WebApp(Methodology):
    key, name = "web", "Web Uygulama Testi"
    desc = "Subdomain, httpx, nuclei, içerik keşfi, header/CORS, JS secret, takeover"

    def roadmap(self, ctx):
        return [
            "Subdomain enumeration (subfinder/assetfinder)",
            "Canlı host + teknoloji tespiti (httpx)",
            "Güvenlik başlıkları + CORS + cookie analizi",
            "Hassas dosya ifşası (.git/.env/yedek)",
            "nuclei zafiyet taraması (CVE/misconfig/exposure)",
            "İçerik/dizin keşfi (feroxbuster/ffuf)",
            "Crawl + geçmiş URL (katana/gau/wayback)",
            "JS secret analizi · subdomain takeover · WordPress · ekran görüntüsü",
        ]

    def run(self, ctx):
        WebPhase(ctx).run()


# ── 4) API ───────────────────────────────────────────────────────────────────
class Api(Methodology):
    key, name = "api", "API Testi"
    desc = "Swagger/OpenAPI ifşası, GraphQL introspection, JWT analizi, API keşfi"

    def roadmap(self, ctx):
        return [
            "Canlı host tespiti (httpx)",
            "Swagger/OpenAPI doküman ifşası (19 bilinen yol)",
            "GraphQL introspection kontrolü",
            "JWT analizi (alg:none / zayıf imzalama — pasif)",
            "API endpoint fuzzing (ffuf)",
            "nuclei exposure/token/api şablonları",
        ]

    def run(self, ctx):
        _ensure_alive(ctx)
        ApiPhase(ctx).run()


# ── 5) Segmentasyon ──────────────────────────────────────────────────────────
class Segmentation(Methodology):
    key, name = "segment", "Segmentasyon Testi"
    desc = "Ağ segment/VLAN izolasyonu: 'buradan oraya ulaşılabiliyor mu?' matrisi"

    SENSITIVE = {
        "22": "SSH", "23": "Telnet", "445": "SMB", "3389": "RDP", "5985": "WinRM",
        "1433": "MSSQL", "3306": "MySQL", "5432": "PostgreSQL", "6379": "Redis",
        "27017": "MongoDB", "9200": "Elasticsearch", "161": "SNMP", "80": "HTTP",
        "443": "HTTPS", "8080": "HTTP-alt",
    }

    def roadmap(self, ctx):
        return [
            "Hedef segment(ler)de canlı host keşfi (nmap -sn)",
            "Her segmentte hassas port erişilebilirliği (SMB/RDP/DB/SSH…)",
            "Erişilebilirlik matrisi oluşturma",
            "Segment sınırını aşan erişimler için bulgu üretimi",
        ]

    def run(self, ctx):
        phase_banner("SEGMENTASYON TESTİ",
                     "kaynak × hedef × servis × beklenen politika × sonuç matrisi")
        if not tool_exists("nmap"):
            warn("nmap yok — segmentasyon testi yapılamaz")
            return
        segments = [ctx.target]
        extra = cfg_get(ctx.cfg, "segmentation", "segments", default=[]) or []
        for s in extra:
            if s and s not in segments:
                segments.append(str(s))
        # Beklenen politika: {segment: "denied"|"allowed"}  (varsayılan: beklenti yok)
        expected = cfg_get(ctx.cfg, "segmentation", "expected", default={}) or {}
        src = cfg_get(ctx.cfg, "segmentation", "source", default="tarama noktası")
        ports = ",".join(self.SENSITIVE.keys())
        matrix = []
        for seg in segments:
            if pro_core.INT.hard():
                break
            if not ctx.gate(f"Segment erişilebilirlik: {seg}", aggressive=True):
                continue
            tgt = str(as_network(seg)) if is_cidr(seg) else seg
            exp = str(expected.get(seg, "")).lower()
            info(f"Segment taranıyor: {tgt}  (beklenen: {exp or 'belirtilmemiş'})")
            of = ctx.d("segmentation", f"seg_{safe_name(seg)}.txt")
            # --open YOK: filtered durumunu da yakala (belirsizlik için)
            run(f"nmap -Pn -n -p {ports} -T4 {tgt} -oN {of}",
                timeout=1800, log=ctx.log, label=f"seg-{safe_name(seg)}", retries=0)
            ctx.artifact("segment", f"Segment {seg}", of, seg)
            states = self._parse_states(read_text(of))
            matrix.append((seg, exp, states))
            for host, pmap in states.items():
                for port, state in pmap.items():
                    verdict, sev = classify_segment(state, exp)
                    if verdict == "OK":
                        continue
                    svc = self.SENSITIVE.get(port, "?")
                    title = ("Segment izolasyon İHLALİ" if verdict == "VIOLATION"
                             else "Segment erişimi BELİRSİZ (ACL/firewall?)")
                    ctx.finding(
                        title=f"{title}: {host}:{port}/{svc}",
                        severity=sev, phase="segment", category="segmentation",
                        target=f"{src} → {seg} → {host}:{port}",
                        evidence=f"port {port}/{svc} durumu: {state}; beklenen: {exp or '—'}",
                        description="Kaynak segmentten hedef servise erişim gözlendi. "
                        "open/filtered sonucu ağ kuralının kesin durumunu vermez "
                        "(ACL/firewall/WAF farkları) — doğrulayın.",
                        tool="nmap",
                        status=("CONFIRMED" if verdict == "VIOLATION" and state == "open"
                                else "POTENTIAL"),
                        confidence=("high" if state == "open" else "low"),
                        manual_review_required=(verdict != "VIOLATION"))
        # Matris özeti
        lines = ["SEGMENT ERİŞİLEBİLİRLİK MATRİSİ",
                 f"Kaynak: {src}", "=" * 50]
        for seg, exp, states in matrix:
            lines.append(f"\n[{seg}] beklenen={exp or '—'} — {len(states)} host")
            for h, pmap in states.items():
                lines.append(f"  {h}: " + ", ".join(f"{p}={s}" for p, s in pmap.items()))
        ctx.d("segmentation", "matrix.txt").write_text("\n".join(lines), encoding="utf-8")
        ctx.artifact("segment", "Erişilebilirlik matrisi",
                     ctx.d("segmentation", "matrix.txt"), ctx.target)

    @staticmethod
    def _parse_states(txt) -> dict:
        """Host → {port: state} (open / filtered / open|filtered / closed)."""
        out, cur = {}, None
        for ln in (txt or "").splitlines():
            m = re.match(r"Nmap scan report for (\S+)", ln)
            if m:
                cur = m.group(1)
                continue
            pm = re.match(r"\s*(\d{1,5})/tcp\s+(\S+)", ln)
            if pm and cur:
                state = pm.group(2).lower()
                if state == "closed":
                    continue
                out.setdefault(cur, {})[pm.group(1)] = state
        return out


def classify_segment(state: str, expected: str):
    """(verdict, severity) — segment erişim sonucunu beklenen politikaya göre sınıflar.
    verdict: VIOLATION / UNCERTAIN / OK."""
    state = (state or "").lower()
    expected = (expected or "").lower()
    is_open = state == "open"
    is_uncertain = "filtered" in state  # filtered veya open|filtered
    if expected == "denied":
        if is_open:
            return "VIOLATION", "high"
        if is_uncertain:
            return "UNCERTAIN", "info"
        return "OK", "info"
    if expected == "allowed":
        return "OK", "info"
    # Beklenti belirtilmemiş: açık erişim 'belirsiz/incele', filtered 'belirsiz'
    if is_open:
        return "UNCERTAIN", "medium"
    if is_uncertain:
        return "UNCERTAIN", "info"
    return "OK", "info"


# ── 6) Sosyal Mühendislik / OSINT ────────────────────────────────────────────
class Osint(Methodology):
    key, name = "osint", "Sosyal Mühendislik / OSINT"
    desc = ("E-posta/isim toplama, typosquat domain, e-posta spoofability — "
            "kimlik-çalan phishing kiti ÜRETİLMEZ")

    def roadmap(self, ctx):
        return [
            "theHarvester: e-posta, isim, host toplama (pasif OSINT)",
            "dnstwist: yanıltıcı/typosquat domain tespiti (phishing riski)",
            "E-posta spoofability: SPF / DMARC / DKIM politikası",
            "Özet: kuruma karşı sosyal mühendislik yüzeyi",
            "(Yetkili kampanya için GoPhish önerisi — kit üretilmez)",
        ]

    def run(self, ctx):
        phase_banner("SOSYAL MÜHENDİSLİK / OSINT",
                     "pasif istihbarat + spoofability — saldırı/kit yok")
        host = ctx.host
        if ctx.is_ip:
            warn("OSINT için domain gerekir (IP verildi) — sınırlı çalışır")

        # theHarvester
        if tool_exists("theHarvester") and not ctx.is_ip and ctx.gate("theHarvester OSINT"):
            of = ctx.d("osint", "theharvester.txt")
            run(f"theHarvester -d {host} -b bing,duckduckgo,crtsh,hackertarget,otx "
                f"-f {ctx.d('osint','theharvester')}", out_file=of, timeout=900,
                log=ctx.log, label="theHarvester", retries=0)
            ctx.artifact("osint", "theHarvester", of, host)
            emails = set(re.findall(r"[A-Za-z0-9._%+\-]+@" + re.escape(host), read_text(of)))
            if emails:
                # PRD §3.6: kişisel veriyi rapora dökme — sayı + küçük örnek + maskeleme
                sample = []
                for e in sorted(emails)[:5]:
                    local, _, dom = e.partition("@")
                    masked = (local[:2] + "***") if len(local) > 2 else "***"
                    sample.append(f"{masked}@{dom}")
                ctx.finding(title=f"{len(emails)} kurumsal e-posta adresi ifşa",
                            severity="low", phase="osint", category="exposure",
                            target=host,
                            evidence="Örnek (maskeli): " + ", ".join(sample)
                                     + f"  (+{max(0,len(emails)-5)} daha)",
                            description="Açık kaynaklardan toplanan e-postalar phishing "
                            "hedefi olabilir. Tam liste 06_osint ham çıktısında; "
                            "rapora kişisel veri maskeli yazıldı.",
                            tool="theHarvester", status="CONFIRMED", confidence="high")

        # dnstwist — typosquat
        if tool_exists("dnstwist") and not ctx.is_ip and ctx.gate("dnstwist typosquat taraması"):
            of = ctx.d("osint", "dnstwist.txt")
            run(f"dnstwist --registered {host}", out_file=of, timeout=600,
                log=ctx.log, label="dnstwist", retries=0)
            ctx.artifact("osint", "dnstwist typosquat", of, host)
            reg = [l for l in read_text(of).splitlines()
                   if l.strip() and not l.lower().startswith(("fuzzer", "original"))]
            if len(reg) > 1:
                ctx.finding(title=f"{len(reg)-1} kayıtlı benzer (typosquat) domain",
                            severity="medium", phase="osint", category="open redirect",
                            target=host, evidence="\n".join(reg[:25]),
                            description="Kuruma benzeyen kayıtlı domainler phishing için "
                            "kullanılabilir — izleyin/sahiplenmeyi değerlendirin.",
                            tool="dnstwist")

        # Spoofability — SPF/DMARC HİZALAMA analizi (sadece varlık değil, politika)
        if not ctx.is_ip and tool_exists("dig") and ctx.gate("E-posta spoofability (SPF/DMARC hizalama)"):
            _, txt = run(f"dig +short {host} TXT", timeout=20, log=ctx.log,
                         label="dig-txt", silent=True)
            _, dm = run(f"dig +short _dmarc.{host} TXT", timeout=20, log=ctx.log,
                        label="dig-dmarc", silent=True)
            for f in email_spoofability(txt or "", dm or "", host):
                ctx.store.add(f)

        sub("Yetkili phishing kampanyası için: GoPhish (açık kaynak) kurup "
            "bu OSINT çıktısını hedef listesi olarak kullanabilirsiniz. "
            "Kimlik-çalan sayfa/kit bu araç tarafından üretilmez.")


def email_spoofability(spf_txt: str, dmarc_txt: str, host: str) -> list:
    """SPF/DMARC politikasını HİZALAMA düzeyinde değerlendirir (saf, test edilebilir).
    Sadece kaydın varlığına değil, politikanın gücüne bakar (PRD §3.6)."""
    out = []
    spf_txt = spf_txt or ""
    dmarc_txt = dmarc_txt or ""

    def _f(title, sev, cat, desc, ev=""):
        out.append(Finding(title=title, severity=sev, phase="osint", category=cat,
                           target=host, description=desc, evidence=ev, tool="dig",
                           status="CONFIRMED", confidence="high"))

    # SPF
    if not re.search(r"v=spf1", spf_txt, re.I):
        _f("SPF kaydı yok — e-posta spoofing mümkün", "high", "spf",
           "Alan adı için SPF kaydı yok; yetkisiz göndericiler engellenmiyor.")
    else:
        m = re.search(r"([-~?+])all\b", spf_txt, re.I)
        qual = m.group(1) if m else ""
        if qual in ("~", "?", "+"):
            label = {"~": "softfail (~all)", "?": "neutral (?all)",
                     "+": "pass (+all — çok zayıf)"}[qual]
            sev = "high" if qual == "+" else "medium"
            _f(f"SPF zayıf politika: {label}", sev, "spf",
               "SPF 'all' niteleyicisi zayıf — spoofing tamamen engellenmez.",
               ev=spf_txt[:200])

    # DMARC
    dm = re.search(r"p=(\w+)", dmarc_txt, re.I)
    if not re.search(r"v=DMARC1", dmarc_txt, re.I) or not dm:
        _f("DMARC kaydı yok — spoofing zorlanamıyor", "high", "dmarc",
           "_dmarc kaydı yok; SPF/DKIM uygulama politikası yok.")
    else:
        pol = dm.group(1).lower()
        if pol == "none":
            _f("DMARC gözlem modu (p=none) — uygulanmıyor", "medium", "dmarc",
               "DMARC var ama p=none; sahte e-postalar reddedilmez/karantinaya alınmaz.",
               ev=dmarc_txt[:200])
        pm = re.search(r"pct=(\d+)", dmarc_txt, re.I)
        if pm and int(pm.group(1)) < 100 and pol in ("quarantine", "reject"):
            _f(f"DMARC kısmi uygulama (pct={pm.group(1)})", "low", "dmarc",
               "Politika mesajların yalnızca bir kısmına uygulanıyor.",
               ev=dmarc_txt[:200])
    return out


# ── 7) DoS / DDoS Dayanıklılık ───────────────────────────────────────────────
class DosResilience(Methodology):
    key, name = "dos", "DoS/DDoS Dayanıklılık Kontrolü"
    desc = ("Amplifikasyon vektörü, rate-limit ve WAF/CDN koruması KONTROLÜ — "
            "gerçek flood/saldırı YAPILMAZ")

    def roadmap(self, ctx):
        return [
            "Amplifikasyon vektörleri: açık DNS resolver, NTP monlist, "
            "memcached, SSDP, SNMP (nmap NSE)",
            "Rate-limit testi: sınırlı sayıda hızlı istek → 429/throttle var mı",
            "WAF/CDN koruması tespiti (wafw00f + başlıklar)",
            "DoS'a açık yapılandırma özeti (saldırı YOK)",
        ]

    def run(self, ctx):
        phase_banner("DoS/DDoS DAYANIKLILIK KONTROLÜ",
                     "amplifikasyon + rate-limit + WAF kontrolü — flood YOK")
        ip = ctx.target_ip or ctx.target
        if is_cidr(ctx.target):
            ip = str(as_network(ctx.target))

        # 1) Amplifikasyon vektörleri (UDP NSE — izleme/okuma, flood değil)
        if tool_exists("nmap") and ctx.gate("Amplifikasyon vektörü taraması (nmap NSE)"):
            of = ctx.d("dos", "amplification.txt")
            run(f"nmap -sU -Pn -p 53,123,161,1900,11211 "
                f"--script dns-recursion,ntp-monlist,snmp-info,memcached-info "
                f"{ip} -oN {of}", timeout=900, log=ctx.log, label="amp-scan", retries=0)
            ctx.artifact("dos", "Amplifikasyon taraması", of, ip)
            txt = read_text(of)
            checks = [
                (r"ntp-monlist", "NTP monlist açık (çok yüksek amplifikasyon)",
                 "critical", "123/udp"),
                (r"dns-recursion:\s*Recursion appears to be enabled|open resolver",
                 "Açık DNS resolver (amplifikasyon)", "high", "53/udp"),
                (r"memcached", "Memcached dışa açık (devasa amplifikasyon)",
                 "critical", "11211/udp"),
                (r"1900/udp\s+open", "SSDP açık (amplifikasyon)", "medium", "1900/udp"),
            ]
            for pat, title, sev, port in checks:
                if re.search(pat, txt, re.I):
                    ctx.finding(title=title, severity=sev, phase="dos",
                                category="exposure", target=f"{ip}:{port}",
                                evidence=_grep(txt, port.split('/')[0], limit=6),
                                description="Bu servis spoofed-kaynaklı DDoS "
                                "amplifikasyonuna kötüye kullanılabilir.", tool="nmap-nse")

        # 2) Rate-limit testi (sınırlı — flood değil)
        alive = _ensure_alive(ctx)
        base = alive[0] if alive else f"https://{ctx.host}"
        if ctx.gate(f"Rate-limit testi (~25 istek) → {base}", aggressive=True):
            self._rate_limit_test(ctx, base)

        # 3) WAF/CDN tespiti
        if ctx.gate("WAF/CDN koruması tespiti"):
            self._waf_cdn(ctx, base)

    def _rate_limit_test(self, ctx, base):
        if pro_core.DRY_RUN:
            print(f"  {C.YELLOW}[DRY-RUN]{C.RESET} rate-limit: {base} (25 istek)")
            return
        n, limited, codes = 25, False, {}
        t0 = time.time()
        for i in range(n):
            if pro_core.INT.hard():
                break
            r = http_fetch(base, ctx.cfg, timeout=8)
            st = r.get("status", 0)
            codes[st] = codes.get(st, 0) + 1
            if st in (429, 503) or "retry-after" in r.get("headers", {}):
                limited = True
                break
        elapsed = round(time.time() - t0, 1)
        of = ctx.d("dos", "rate_limit.txt")
        of.write_text(f"{n} istek / {elapsed}s\nDurum kodları: {codes}\n"
                      f"Rate-limit: {'VAR' if limited else 'YOK'}\n", encoding="utf-8")
        ctx.artifact("dos", "Rate-limit testi", of, base)
        if not limited:
            ctx.finding(title="Uygulama katmanı rate-limit tespit edilmedi",
                        severity="medium", phase="dos", category="exposure",
                        target=base, evidence=f"{n} hızlı istek, kodlar: {codes}",
                        description="Kısa sürede çok sayıda istek 429/throttle "
                        "üretmedi — uygulama katmanı DoS'a daha açık olabilir. "
                        "Rate-limiting / WAF önerilir.", tool="rate-test")
        else:
            ok(f"Rate-limit mevcut (kodlar: {codes})")

    def _waf_cdn(self, ctx, base):
        r = http_fetch(base, ctx.cfg, timeout=10)
        h = r.get("headers", {})
        waf = []
        if "cf-ray" in h or "cloudflare" in h.get("server", "").lower():
            waf.append("Cloudflare")
        if "x-akamai" in " ".join(h.keys()).lower() or "akamai" in h.get("server", "").lower():
            waf.append("Akamai")
        if "x-amz-cf-id" in h or "cloudfront" in h.get("via", "").lower():
            waf.append("CloudFront")
        if tool_exists("wafw00f"):
            of = ctx.d("dos", "wafw00f.txt")
            run(f"wafw00f {base} -a", out_file=of, timeout=120, log=ctx.log,
                label="wafw00f", retries=0)
            ctx.artifact("dos", "wafw00f", of, base)
            wt = read_text(of)
            m = re.search(r"is behind (.+?) ", wt)
            if m:
                waf.append(m.group(1))
        waf = list(dict.fromkeys([w for w in waf if w]))
        if waf:
            ctx.finding(title=f"DDoS/WAF koruması mevcut: {', '.join(waf)}",
                        severity="info", phase="dos", category="info", target=base,
                        description="Önde bir CDN/WAF var — hacimsel DDoS'a karşı "
                        "bir miktar koruma sağlar.", tool="waf-detect")
        else:
            ctx.finding(title="Önde CDN/WAF tespit edilmedi", severity="low",
                        phase="dos", category="exposure", target=base,
                        description="Origin doğrudan açık olabilir — hacimsel DDoS'a "
                        "karşı CDN/WAF (Cloudflare vb.) önerilir.", tool="waf-detect")


# ── 8) Tam Kapsamlı ──────────────────────────────────────────────────────────
class Full(Methodology):
    key, name = "full", "Tam Kapsamlı (Dış Ağ + Web + API)"
    desc = "Dış ağ, web ve API fazlarının tamamı sırayla"

    def roadmap(self, ctx):
        r = ["— DIŞ AĞ —"] + ExternalNetwork().roadmap(ctx)
        r += ["— WEB —"] + WebApp().roadmap(ctx)
        r += ["— API —"] + Api().roadmap(ctx)
        return r

    def run(self, ctx):
        NetworkPhase(ctx).run()
        if pro_core.INT.hard():
            return
        WebPhase(ctx).run()
        if pro_core.INT.hard():
            return
        _ensure_alive(ctx)
        ApiPhase(ctx).run()


# ════════════════════════════════════════════════════════════════════════════
# Kayıt defteri (menü sırası)
# ════════════════════════════════════════════════════════════════════════════
REGISTRY = [
    ExternalNetwork(), InternalNetwork(), WebApp(), Api(),
    Segmentation(), Osint(), DosResilience(), Full(),
]
BY_KEY = {m.key: m for m in REGISTRY}
