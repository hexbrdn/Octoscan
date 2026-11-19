#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  Octoscan — Tarama Fazları (pro_phases)                               ║
# ║  Faz 1: Dış Ağ  ·  Faz 2: Web Uygulaması  ·  Faz 3: API                   ║
# ║  Hepsi "güvenli tespit" modunda: sömürü ve brute-force YOK.               ║
# ╚══════════════════════════════════════════════════════════════════════════╝
"""
Her faz bir sınıftır ve ortak bir ScanContext alır. Fazlar:
  * Kali araçlarını koşullu çalıştırır (yoksa zarifçe atlar),
  * ham çıktıyı outdir altına yazar (artifact),
  * yüksek-sinyalli regex/parsing ile Finding üretip store'a ekler,
  * bir sonraki faza veri taşır (ör. web -> api URL'leri) ctx.state üzerinden.
"""

import re
import json
from pathlib import Path
from urllib.parse import urlparse

import pro_core
from pro_core import (
    C, info, ok, warn, err, sub, stage, phase_banner,
    run, tool_exists, is_root, cfg_get, has_provider_key,
    read_text, write_lines, strip_ansi, tool_help,
    is_ip_target, is_cidr, resolve_ip, extract_host, as_network,
    exclude_ports_arg, safe_name, http_fetch,
    Finding, cvss_to_severity, INT, ask_yes_no,
)
from pro_auth import AuthManager
from pro_authz import run_authz_tests
from pro_adapter import (ZapAdapter, ArjunAdapter, SchemathesisAdapter, SqlmapAdapter,
                         DalfoxAdapter)
from pro_inventory import AssetInventory
from pro_orchestrator import RunTracker


# ════════════════════════════════════════════════════════════════════════════
# Paylaşılan tarama bağlamı
# ════════════════════════════════════════════════════════════════════════════
class ScanContext:
    def __init__(self, target, cfg, outdir, store, log, mode="hybrid",
                 profile="safe-active", scope=None):
        self.target = target.strip()
        self.cfg = cfg
        self.outdir = Path(outdir)
        self.store = store
        self.log = log
        self.mode = mode          # auto / manual / hybrid (yürütme onayı)
        self.profile = profile    # passive / safe-active / authenticated / intrusive-opt-in
        self.scope = scope        # ScopeManager (opsiyonel)
        self.is_ip = is_ip_target(self.target)
        self.is_cidr = is_cidr(self.target)
        self.target_ip = resolve_ip(self.target) or ""
        self.host = extract_host(self.target) or self.target
        self.inventory = AssetInventory()   # birleşik varlık envanteri (P3)
        self.tracker = RunTracker()         # adım durum takibi + izolasyon (P5)
        # Fazlar arası paylaşılan durum
        self.state = {
            "open_ports": [],        # [{port,proto,service,version}]
            "web_bases": [],         # ["https://host:443", ...]
            "alive_urls": [],        # httpx canlı URL'ler
            "discovered_urls": [],   # crawl + wayback + gau
            "subdomains": [],
            "artifacts": [],         # [{phase,label,file,target}]
        }

    # Ortak yardımcılar ────────────────────────────────────────────────────
    def d(self, *parts) -> Path:
        p = self.outdir.joinpath(*parts)
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    def artifact(self, phase, label, file, target=""):
        f = Path(file)
        if f.exists() and f.stat().st_size > 0:
            self.state["artifacts"].append(
                {"phase": phase, "label": label, "file": str(f), "target": target})

    def finding(self, **kw):
        self.store.add(Finding(**kw))

    def gate(self, title: str, aggressive: bool = False) -> bool:
        """Bir adımın çalışıp çalışmayacağına PROFİL + MOD'a göre karar verir.
          Profil (risk tavanı):
            passive          → hedefe aktif istek atan (aggressive) adımları ATLAR
            safe-active+     → aggressive adımlara izin verir
          Mod (onay):
            auto    → sormaz · manual → her adımda sorar · hybrid → aggressive'de sorar
        """
        # Profil tavanı: pasif profilde aktif/gürültülü adım çalışmaz (SKIPPED)
        if aggressive and self.profile == "passive":
            sub(f"{C.DIM}Profil 'passive' — atlanıyor: {title}{C.RESET}")
            return False
        if pro_core.DRY_RUN or self.mode == "auto":
            return True
        if self.mode == "manual" or (self.mode == "hybrid" and aggressive):
            tag = f"{C.YELLOW}[agresif]{C.RESET} " if aggressive else ""
            return ask_yes_no(f"{tag}Adımı çalıştır → {title}?", default=not aggressive)
        return True

    def step(self, title: str, fn, aggressive: bool = False):
        """Bir adımı gate (mod/profil) + izolasyon + durum takibiyle çalıştırır.
        Çöken adım SONRAKİLERİ DURDURMAZ; FAILED olarak kaydedilir (completeness)."""
        if not self.gate(title, aggressive):
            self.tracker.skip(title)
            return None
        rec = self.tracker.start(title)
        try:
            result = fn()
            self.tracker.complete(rec)
            return result
        except KeyboardInterrupt:
            self.tracker.fail(rec, "kullanıcı durdurdu")
            raise
        except Exception as e:
            self.tracker.fail(rec, str(e))
            err(f"Adım başarısız [{title}]: {e}")
            if self.log:
                self.log.exception(f"step '{title}'")
            return None


# ════════════════════════════════════════════════════════════════════════════
# FAZ 1 — DIŞ AĞ (External Network)
# ════════════════════════════════════════════════════════════════════════════
WELL_KNOWN = {
    "21": "ftp", "22": "ssh", "23": "telnet", "25": "smtp", "53": "domain",
    "80": "http", "110": "pop3", "111": "rpcbind", "135": "msrpc",
    "139": "netbios-ssn", "143": "imap", "161": "snmp", "389": "ldap",
    "443": "https", "445": "microsoft-ds", "465": "smtps", "514": "syslog",
    "587": "submission", "636": "ldaps", "993": "imaps", "995": "pop3s",
    "1433": "ms-sql-s", "1521": "oracle", "2049": "nfs", "2375": "docker",
    "3000": "http", "3306": "mysql", "3389": "ms-wbt-server", "5000": "http",
    "5432": "postgresql", "5601": "kibana", "5900": "vnc", "5985": "winrm",
    "6379": "redis", "8000": "http", "8080": "http-proxy", "8443": "https-alt",
    "8888": "http", "9000": "http", "9090": "http", "9200": "elasticsearch",
    "11211": "memcached", "27017": "mongodb",
}


class NetworkPhase:
    """Dış ağ taraması: port keşfi → derin nmap/NSE → CVE → servise özel kontroller."""

    def __init__(self, ctx: ScanContext):
        self.ctx = ctx
        self.cfg = ctx.cfg
        self.log = ctx.log

    def run(self):
        ctx = self.ctx
        phase_banner("FAZ 1 — DIŞ AĞ TARAMASI",
                     "port keşfi · servis/sürüm · NSE vuln/CVE · servise özel kontroller")
        ip = ctx.target_ip or ctx.target
        if ctx.is_cidr:
            ip = str(as_network(ctx.target))

        # 1) DNS & e-posta güvenliği (domain hedefleri) + ASN/whois (her ikisi)
        ctx.step("Pasif DNS / whois / ASN recon", lambda: self._recon_dns_whois(ip))

        # 2) Port keşfi
        if not tool_exists("nmap") and not tool_exists("naabu") and not tool_exists("masscan"):
            warn("nmap/naabu/masscan yok — port keşfi atlanıyor")
            return
        ports = ctx.step("Tam port taraması (naabu/masscan)",
                         lambda: self._discover_ports(ip), aggressive=True)
        if ports is None:
            sub("Port taraması yapılmadı — Dış Ağ fazı sonlanıyor")
            return
        if not ports:
            warn("Açık port bulunamadı")
            ctx.finding(title="Açık TCP portu bulunamadı", severity="info",
                        phase="network", category="ports", target=ip,
                        description="Tam port taraması açık TCP portu döndürmedi.",
                        tool="naabu/nmap")
            return
        ok(f"Açık port: {len(ports)} → {', '.join(ports[:25])}"
           f"{' …' if len(ports) > 25 else ''}")

        # 3) Derin nmap (servis/sürüm/OS + NSE vuln)
        deep = ctx.step("Derin nmap servis/sürüm + NSE vuln/CVE",
                        lambda: self._nmap_deep(ip, ports), aggressive=True)
        if deep:
            services, cves = deep
        else:
            services = [{"port": p, "proto": "tcp",
                         "service": WELL_KNOWN.get(p, "unknown"), "version": "", "uncertain": True}
                        for p in ports]
            cves = []
        ctx.state["open_ports"] = services

        # Açık port bulgusu (envanter) — bilgi amaçlı tek özet
        n_uncertain = sum(1 for s in services if s.get("uncertain"))
        unc_note = (f"  [{n_uncertain} portun servis/sürümü BELİRSİZ "
                    f"(tcpwrapped/unknown/sürümsüz) — CVE eşlemesi güvenilmez]"
                    if n_uncertain else "")
        ctx.finding(title=f"{len(ports)} açık TCP portu tespit edildi", severity="info",
                    phase="network", category="ports", target=ip,
                    description="Açık portlar: " + ", ".join(
                        f"{s['port']}/{s['proto']} {s['service']}"
                        + ("(?)" if s.get("uncertain") else "")
                        for s in services[:40]) + unc_note,
                    tool="nmap/naabu")

        # NSE CVE bulguları
        for cv in cves:
            ctx.finding(
                title=f"{cv['cve']} — {cv['service']}".strip(" —"),
                severity=cvss_to_severity(cv["cvss"]) if cv["cvss"] else "medium",
                phase="network", category="cve", target=f"{ip}:{cv['port']}",
                description=f"nmap NSE bir bilinen zafiyet gösterdi (port {cv['port']}).",
                evidence=cv["detail"], tool="nmap-nse", cve=cv["cve"], cvss=cv["cvss"])

        # 4) UDP taraması
        udp = ctx.step("UDP taraması (top portlar)",
                       lambda: self._udp_scan(ip), aggressive=True) or []
        services_all = services + udp

        # 5) searchsploit eşleme (pasif)
        ctx.step("searchsploit CVE/exploit eşleme", lambda: self._searchsploit(ip))

        # 6) Servise özel kontroller
        ctx.step("Servise özel kontroller (SMB/SNMP/SSH/TLS/…)",
                 lambda: self._service_modules(ip, services_all), aggressive=True)

        # 7) Asset inventory + pasif TLS sertifika/SAN envanteri (P3)
        self._inventory_network(ip, services_all)
        ctx.step("Pasif TLS sertifika/SAN envanteri",
                 lambda: self._tls_cert_passive(ip, services_all))

        # Web portlarını Faz 2 için hazırla
        self._collect_web_bases(ip, services_all)

    # ── DNS / whois / ASN ──────────────────────────────────────────────────
    def _recon_dns_whois(self, ip):
        ctx = self.ctx
        d = ctx.d("01_network", "recon.txt")
        host = ctx.host

        # whois + ASN (Team Cymru)
        if tool_exists("whois"):
            run(f"whois {host}", out_file=ctx.d("01_network", "whois.txt"),
                timeout=60, log=self.log, label="whois", silent=True)
            ctx.artifact("network", "whois", ctx.d("01_network", "whois.txt"), host)
            ip_for_asn = ctx.target_ip or (ip if is_ip_target(ip) else "")
            if ip_for_asn:
                _, out = run(f'whois -h whois.cymru.com " -v {ip_for_asn}"',
                             timeout=30, log=self.log, label="asn", silent=True)
                if out.strip():
                    ctx.d("01_network", "asn.txt").write_text(out, encoding="utf-8")
                    ctx.artifact("network", "ASN/BGP (Team Cymru)",
                                 ctx.d("01_network", "asn.txt"), ip_for_asn)

        if ctx.is_ip:
            return
        if not tool_exists("dig"):
            sub("dig yok — DNS/e-posta recon atlandı")
            return

        info("DNS & e-posta güvenliği (SPF/DMARC/DKIM) + zone transfer kontrolü")
        records = {}
        for label, q in [("A", "A"), ("AAAA", "AAAA"), ("NS", "NS"), ("MX", "MX"),
                         ("SOA", "SOA"), ("TXT", "TXT")]:
            _, o = run(f"dig +short {host} {q}", timeout=20, log=self.log,
                       label=f"dig-{label}", silent=True)
            records[label] = (o or "").strip()
        _, dmarc = run(f"dig +short _dmarc.{host} TXT", timeout=20, log=self.log,
                       label="dig-dmarc", silent=True)
        records["DMARC"] = (dmarc or "").strip()

        lines = [f"=== {k} ===\n{v or '(kayıt yok)'}\n" for k, v in records.items()]
        d.write_text("\n".join(lines), encoding="utf-8")
        ctx.artifact("network", "DNS kayıtları", d, host)

        # DNS wildcard tespiti: rastgele subdomain çözülüyorsa wildcard var
        import random as _rnd
        rand = f"octoscan-wc-{_rnd.randint(100000,999999)}.{host}"
        _, wc = run(f"dig +short {rand} A", timeout=15, log=self.log,
                    label="dig-wildcard", silent=True)
        if (wc or "").strip() and re.search(r"\d+\.\d+\.\d+\.\d+", wc):
            ctx.finding(title="DNS wildcard kaydı var", severity="info",
                        phase="network", category="dns", target=host,
                        description="Rastgele alt alan adı çözümleniyor (wildcard) — "
                        "subdomain enumeration'da yanıltıcı sonuç verebilir; brute "
                        "force sonuçları filtrelenmeli.",
                        evidence=f"{rand} → {wc.strip()[:60]}", tool="dig",
                        status="CONFIRMED", confidence="high")
            ctx.state["dns_wildcard"] = True

        # E-posta güvenliği bulguları
        txt = records.get("TXT", "")
        if not re.search(r"v=spf1", txt, re.I):
            ctx.finding(title="SPF kaydı yok (e-posta spoofing riski)", severity="medium",
                        phase="network", category="spf", target=host,
                        description="Alan adı için SPF TXT kaydı bulunamadı; "
                        "saldırgan alan adından sahte e-posta gönderebilir.",
                        tool="dig")
        if not re.search(r"v=DMARC1", records.get("DMARC", ""), re.I):
            ctx.finding(title="DMARC kaydı yok (e-posta spoofing riski)", severity="medium",
                        phase="network", category="dmarc", target=host,
                        description="_dmarc kaydı yok; SPF/DKIM uygulama politikası "
                        "zorlanamaz.", tool="dig")

        # Zone transfer (AXFR) — her NS'e dene
        ns_list = [l.strip().rstrip(".") for l in records.get("NS", "").splitlines() if l.strip()]
        for ns in ns_list[:6]:
            _, axfr = run(f"dig AXFR {host} @{ns}", timeout=30, log=self.log,
                          label=f"axfr-{ns}", silent=True)
            if axfr and ("XFR size" in axfr or re.search(r"\bIN\s+(A|CNAME|MX|NS)\b", axfr)):
                of = ctx.d("01_network", f"axfr_{safe_name(ns)}.txt")
                of.write_text(axfr, encoding="utf-8")
                ctx.finding(title="DNS Zone Transfer (AXFR) açık", severity="high",
                            phase="network", category="zone transfer", target=f"{host} @{ns}",
                            description="Tüm DNS zone'u yetkisiz çekilebiliyor — iç ağ "
                            "haritası sızar.", evidence=axfr[:1500], tool="dig")
                ctx.artifact("network", f"AXFR @{ns}", of, host)

    # ── Port keşfi ─────────────────────────────────────────────────────────
    def _discover_ports(self, ip) -> list:
        ctx = self.ctx
        full = bool(cfg_get(self.cfg, "settings", "full_port_scan", default=True))
        rate = int(cfg_get(self.cfg, "settings", "rate_limit", default=500))
        ports_file = ctx.d("01_network", "ports.txt")

        if pro_core.DRY_RUN:
            # Simülasyonda temsili açık portlar → downstream komutlar görünsün
            sub("[DRY-RUN] örnek açık portlar: 21,22,80,443,445,161,3306,3389,8080")
            # yine de araç komutları gösterilsin
            if tool_exists("naabu"):
                run(f"naabu -host {ip} -p - -rate 10000 -silent -o {ports_file}",
                    timeout=1800, log=self.log, label="naabu")
            return ["21", "22", "80", "443", "445", "161", "3306", "3389", "8080"]

        if tool_exists("naabu"):
            prange = "-p -" if full else "-top-ports 1000"
            excl = exclude_ports_arg(self.cfg, "naabu")
            r = min(max(rate * 10, 1000), 10000)
            info(f"naabu port taraması ({'65535' if full else 'top-1000'}, rate={r})")
            run(f"naabu -host {ip} {prange} -rate {r} -silent{excl} -o {ports_file}",
                timeout=1800, log=self.log, label="naabu", retries=1)
            ports = self._parse_naabu(ports_file)
            if ports:
                return ports

        if tool_exists("masscan") and is_ip_target(ip):
            info(f"masscan port taraması (rate={rate})")
            excl = exclude_ports_arg(self.cfg, "masscan")
            mf = ctx.d("01_network", "masscan.txt")
            prange = "1-65535" if full else "1-1024"
            run(f"masscan {ip} -p{prange} --rate {min(rate*20, 20000)}{excl} -oL {mf}",
                timeout=1800, log=self.log, label="masscan", retries=0)
            ports = self._parse_masscan(mf)
            if ports:
                write_lines(ports_file, [f"{ip}:{p}" for p in ports])
                return ports

        if tool_exists("nmap"):
            info("nmap hızlı port taraması (fallback)")
            excl = exclude_ports_arg(self.cfg, "nmap")
            prange = "-p-" if full else "--top-ports 1000"
            _, out = run(f"nmap {prange} --min-rate 1500 -T4 -Pn --open{excl} {ip} -oG -",
                         timeout=1800, log=self.log, label="nmap-fast", retries=0)
            found = sorted({m.group(1) for m in re.finditer(r"(\d{1,5})/open/", out or "")},
                           key=int)
            if found:
                write_lines(ports_file, [f"{ip}:{p}" for p in found])
            return found
        return []

    @staticmethod
    def _parse_naabu(f) -> list:
        ports = []
        for ln in read_text(f).splitlines():
            m = re.search(r":(\d{1,5})\s*$", ln.strip())
            if m:
                ports.append(m.group(1))
        return sorted(set(ports), key=int)

    @staticmethod
    def _parse_masscan(f) -> list:
        ports = []
        for ln in read_text(f).splitlines():
            m = re.search(r"open\s+tcp\s+(\d{1,5})", ln)
            if m:
                ports.append(m.group(1))
        return sorted(set(ports), key=int)

    # ── Derin nmap ─────────────────────────────────────────────────────────
    def _nmap_deep(self, ip, ports):
        ctx = self.ctx
        if not tool_exists("nmap") or not ports:
            # nmap yoksa port numarasından servis tahmini
            return ([{"port": p, "proto": "tcp",
                      "service": WELL_KNOWN.get(p, "unknown"), "version": "", "uncertain": True}
                     for p in ports], [])
        timing = cfg_get(self.cfg, "settings", "nmap_timing", default="T4")
        base_flags = cfg_get(self.cfg, "tools", "nmap_tcp_flags", default="-sV -sC -O")
        # -O (OS tespiti) root ister; root değilsek düşür
        if "-O" in base_flags and not is_root():
            base_flags = base_flags.replace("-O", "").strip()
            sub("root değil — nmap OS tespiti (-O) atlandı")
        port_csv = ",".join(ports)
        nmap_txt = ctx.d("01_network", "nmap_services.txt")
        nmap_xml = ctx.d("01_network", "nmap_services.xml")
        info(f"nmap derin tarama ({len(ports)} port): {base_flags} + NSE vuln")
        run(f"nmap {base_flags} --script vulners,vuln -{timing} -Pn -p {port_csv} "
            f"{ip} -oN {nmap_txt} -oX {nmap_xml}",
            timeout=3600, log=self.log, label="nmap-deep", retries=1)
        ctx.artifact("network", "nmap servis taraması", nmap_txt, ip)
        services = self._parse_services(nmap_txt, ports)
        cves = self._parse_cves(nmap_txt, services)
        return services, cves

    def _parse_services(self, nmap_txt, ports) -> list:
        services, seen = [], set()
        port_re = re.compile(r"^\s*(\d{1,5})/(tcp|udp)\s+(\S+)\s+(\S+)(?:\s+(.*))?$")
        for ln in read_text(nmap_txt).splitlines():
            m = port_re.match(strip_ansi(ln).rstrip())
            if not m or "open" not in m.group(3).lower():
                continue
            svc = (m.group(4) or "").strip().lower()
            ver = (m.group(5) or "").strip()
            # -sV KESİNLİK işareti (PRD §3.1): sürüm yok / tcpwrapped / unknown /
            # filtered → belirsiz. CVE/exploit eşlemesi bu portlarda güvenilmez.
            uncertain = (not ver or svc in ("unknown", "tcpwrapped", "filtered")
                         or "?" in svc)
            services.append({"port": m.group(1), "proto": m.group(2),
                             "service": svc, "version": ver, "uncertain": uncertain})
            seen.add(m.group(1))
        for p in ports:
            if p not in seen:
                # yalnız naabu/masscan buldu, nmap -sV doğrulamadı → belirsiz
                services.append({"port": p, "proto": "tcp",
                                 "service": WELL_KNOWN.get(p, "unknown"),
                                 "version": "", "uncertain": True})
        return services

    def _parse_cves(self, nmap_txt, services) -> list:
        """nmap NSE (vulners) çıktısından CVE + skor çıkarır.
        NOT: vulners skoru çoğunlukla CVSSv2'dir — rapor bunu 'nmap NSE skoru'
        olarak etiketler, yanıltıcı 'CVSS v3.1' iddiası yapmaz."""
        raw = read_text(nmap_txt)
        findings, seen = [], set()
        cur_port, cur_svc = "host", ""
        port_line = re.compile(r"^\s*(\d{1,5})/(tcp|udp)\s+open\s+(\S+)")
        cve_re = re.compile(r"(CVE-\d{4}-\d+)\s+(\d{1,2}(?:\.\d)?)", re.I)
        for ln in raw.splitlines():
            line = strip_ansi(ln)
            pm = port_line.match(line)
            if pm:
                cur_port = pm.group(1)
                cur_svc = pm.group(3)
                continue
            m = cve_re.search(line)
            if m:
                cve = m.group(1).upper()
                try:
                    score = float(m.group(2))
                except ValueError:
                    continue
                if cve in seen:
                    continue
                seen.add(cve)
                findings.append({"cve": cve, "cvss": score, "port": cur_port,
                                 "service": cur_svc, "detail": line.strip()[:260]})
        findings.sort(key=lambda x: -x["cvss"])
        return findings

    # ── UDP ────────────────────────────────────────────────────────────────
    def _udp_scan(self, ip) -> list:
        ctx = self.ctx
        if not tool_exists("nmap"):
            return []
        top = int(cfg_get(self.cfg, "settings", "udp_top_ports", default=50))
        udp_txt = ctx.d("01_network", "nmap_udp.txt")
        info(f"nmap UDP taraması (top {top})")
        run(f"nmap -sU -sV --top-ports {top} -T4 -Pn {ip} -oN {udp_txt}",
            timeout=1800, log=self.log, label="nmap-udp", retries=0)
        if pro_core.DRY_RUN:
            sub("[DRY-RUN] örnek UDP portu: 161 (snmp)")
            return [{"port": "161", "proto": "udp", "service": "snmp", "version": ""}]
        services = []
        port_re = re.compile(r"^\s*(\d{1,5})/udp\s+(\S+)\s+(\S+)(?:\s+(.*))?$")
        for ln in read_text(udp_txt).splitlines():
            m = port_re.match(strip_ansi(ln).rstrip())
            if m and "open" in m.group(2).lower():
                services.append({"port": m.group(1), "proto": "udp",
                                 "service": (m.group(3) or "").strip().lower(),
                                 "version": (m.group(4) or "").strip()})
        if services:
            ctx.artifact("network", "nmap UDP taraması", udp_txt, ip)
            ok(f"UDP açık/olası: {', '.join(s['port'] for s in services)}")
        return services

    # ── searchsploit ─────────────────────────────────────────────────────
    def _searchsploit(self, ip):
        ctx = self.ctx
        xml = ctx.d("01_network", "nmap_services.xml")
        if not tool_exists("searchsploit"):
            return
        if not pro_core.DRY_RUN and not xml.exists():
            return
        info("searchsploit — servis sürümlerini Exploit-DB ile eşliyor")
        _, out = run(f"searchsploit --nmap {xml}",
                     timeout=300, log=self.log, label="searchsploit", retries=0)
        if not out or not out.strip():
            return
        ss = ctx.d("01_network", "searchsploit.txt")
        ss.write_text(out, encoding="utf-8")
        ctx.artifact("network", "searchsploit eşleşmeleri", ss, ip)
        matches = []
        for ln in out.splitlines():
            line = strip_ansi(ln)
            m = re.match(r"^\s*(.+?)\s*\|\s*((?:exploits|shellcodes)/\S+)\s*$", line, re.I)
            if m and m.group(1).strip().lower() not in ("exploit title", "shellcode title"):
                matches.append((m.group(1).strip(), m.group(2).strip()))
        if matches:
            ctx.finding(
                title=f"searchsploit: {len(matches)} olası exploit eşleşmesi",
                severity="medium", phase="network", category="exploit", target=ip,
                description="Servis sürümlerine karşılık gelen Exploit-DB kayıtları "
                "bulundu — her biri manuel doğrulanmalıdır (false-positive olabilir).",
                evidence="\n".join(f"{t}  →  {p}" for t, p in matches[:30]),
                tool="searchsploit")

    # ── Servise özel kontroller ──────────────────────────────────────────
    def _service_modules(self, ip, services):
        ctx = self.ctx

        def has(*names, ports=()):
            names = [n.lower() for n in names]
            for s in services:
                if any(n in s["service"] for n in names) or s["port"] in ports:
                    return s
            return None

        # SMB ───────────────────────────────────────────────────────────────
        smb = has("smb", "microsoft-ds", "netbios-ssn", ports=("445", "139"))
        if smb:
            self._mod_smb(ip, smb["port"])

        # SNMP (udp 161) ──────────────────────────────────────────────────
        if has("snmp", ports=("161",)):
            self._mod_snmp(ip)

        # SSH ─────────────────────────────────────────────────────────────
        ssh = has("ssh", ports=("22",))
        if ssh:
            self._mod_ssh(ip, ssh["port"])

        # FTP ─────────────────────────────────────────────────────────────
        ftp = has("ftp", ports=("21",))
        if ftp:
            self._mod_ftp(ip, ftp["port"])

        # NFS ─────────────────────────────────────────────────────────────
        if has("nfs", "rpcbind", ports=("2049", "111")):
            self._mod_nfs(ip)

        # TLS/SSL portları ───────────────────────────────────────────────
        self._mod_tls(ip, services)

        # IKE/IPSec (udp 500) ─────────────────────────────────────────────
        if has("isakmp", "ike", "ipsec", ports=("500",)):
            self._mod_ike(ip)

        # RDP ─────────────────────────────────────────────────────────────
        if has("ms-wbt-server", "rdp", ports=("3389",)):
            self._mod_nse(ip, "3389", "rdp-ntlm-info,rdp-enum-encryption,rdp-vuln-ms12-020",
                          "RDP", "rdp")
        # VNC ─────────────────────────────────────────────────────────────
        if has("vnc", ports=("5900", "5901")):
            self._mod_nse(ip, "5900", "vnc-info,realvnc-auth-bypass", "VNC", "vnc")
        # Redis ───────────────────────────────────────────────────────────
        rd = has("redis", ports=("6379",))
        if rd:
            self._mod_redis(ip, rd["port"])
        # MongoDB ─────────────────────────────────────────────────────────
        mg = has("mongodb", ports=("27017",))
        if mg:
            self._mod_nse(ip, mg["port"], "mongodb-info,mongodb-databases",
                          "MongoDB", "mongodb", unauth_hint=True)
        # Elasticsearch ───────────────────────────────────────────────────
        if has("elasticsearch", ports=("9200",)):
            self._mod_http_unauth(ip, "9200", "/", "Elasticsearch", "elasticsearch")
        # Memcached ───────────────────────────────────────────────────────
        if has("memcached", ports=("11211",)):
            self._mod_nse(ip, "11211", "memcached-info", "Memcached", "memcached",
                          unauth_hint=True)
        # MySQL ───────────────────────────────────────────────────────────
        my = has("mysql", ports=("3306",))
        if my:
            self._mod_nse(ip, my["port"], "mysql-info,mysql-empty-password",
                          "MySQL", "mysql")
        # MSSQL ───────────────────────────────────────────────────────────
        ms = has("ms-sql", ports=("1433",))
        if ms:
            self._mod_nse(ip, ms["port"], "ms-sql-info,ms-sql-empty-password",
                          "MSSQL", "mssql")
        # PostgreSQL ─────────────────────────────────────────────────────
        if has("postgresql", ports=("5432",)):
            ctx.finding(title="PostgreSQL dış ağa açık (5432)", severity="medium",
                        phase="network", category="database", target=f"{ip}:5432",
                        description="Veritabanı portu dış ağdan erişilebilir — "
                        "güvenlik duvarı ile sınırlandırın.", tool="nmap")
        # SMTP ────────────────────────────────────────────────────────────
        smtp = has("smtp", "submission", ports=("25", "587", "465"))
        if smtp:
            self._mod_smtp(ip, smtp["port"])
        # NTP (udp 123) ───────────────────────────────────────────────────
        if has("ntp", ports=("123",)):
            self._mod_nse(ip, "123", "ntp-monlist", "NTP", "ntp", udp=True)
        # LDAP ────────────────────────────────────────────────────────────
        if has("ldap", ports=("389", "636")):
            self._mod_nse(ip, "389", "ldap-rootdse", "LDAP", "ldap")
        # Telnet ──────────────────────────────────────────────────────────
        if has("telnet", ports=("23",)):
            ctx.finding(title="Telnet servisi açık (düz metin kimlik bilgisi)",
                        severity="high", phase="network", category="telnet",
                        target=f"{ip}:23", description="Telnet şifreleri düz metin "
                        "taşır; SSH'a geçin.", tool="nmap")
        # Docker API ─────────────────────────────────────────────────────
        if has("docker", ports=("2375", "2376")):
            self._mod_http_unauth(ip, "2375", "/version", "Docker API", "docker")

    def _run_nse(self, ip, port, scripts, label, udp=False):
        of = self.ctx.d("01_network", f"enum_{label}.txt")
        proto = "-sU" if udp else ""
        run(f"nmap {proto} -p {port} --script {scripts} -Pn {ip} -oN {of}",
            timeout=600, log=self.log, label=f"nse-{label}", retries=0)
        self.ctx.artifact("network", f"NSE {label}", of, f"{ip}:{port}")
        return of

    def _mod_nse(self, ip, port, scripts, name, cat, unauth_hint=False, udp=False):
        of = self._run_nse(ip, port, scripts, cat, udp=udp)
        txt = read_text(of)
        up = txt.upper()
        if "VULNERABLE" in up or re.search(r"CVE-\d{4}-\d+", up):
            ctx = self.ctx
            cve_m = re.search(r"CVE-\d{4}-\d+", up)
            ctx.finding(title=f"{name}: NSE zafiyet göstergesi", severity="high",
                        phase="network", category=cat, target=f"{ip}:{port}",
                        description=f"{name} servisinde nmap NSE bir zafiyet işaret etti.",
                        evidence=txt[:1200], tool="nmap-nse",
                        cve=cve_m.group(0) if cve_m else "")
        if unauth_hint and ("ok" in txt.lower() and "auth" not in txt.lower()) \
                and port in txt:
            self.ctx.finding(title=f"{name}: kimlik doğrulamasız erişim olası",
                             severity="high", phase="network", category=cat,
                             target=f"{ip}:{port}",
                             description=f"{name} NSE sorgusu kimlik doğrulama olmadan "
                             "yanıt verdi.", evidence=txt[:800], tool="nmap-nse")

    def _mod_smb(self, ip, port):
        ctx = self.ctx
        # SMB signing & bilinen zafiyetler
        of = self._run_nse(ip, "445", "smb2-security-mode,smb-security-mode,"
                           "smb-vuln-ms17-010,smb-vuln-ms08-067,smb-os-discovery", "smb")
        txt = read_text(of)
        if re.search(r"message signing.*(disabled|not required)", txt, re.I):
            ctx.finding(title="SMB imzalama zorunlu değil (relay/MITM riski)",
                        severity="medium", phase="network", category="smb signing",
                        target=f"{ip}:445", evidence=_grep(txt, "signing"),
                        description="SMB imzalama devre dışı/opsiyonel — NTLM relay "
                        "saldırılarına açık.", tool="nmap-nse")
        if re.search(r"ms17-010", txt, re.I) and "VULNERABLE" in txt.upper():
            ctx.finding(title="SMB MS17-010 (EternalBlue) zafiyeti", severity="critical",
                        phase="network", category="smb", target=f"{ip}:445",
                        cve="CVE-2017-0144", evidence=_grep(txt, "ms17"),
                        description="Kritik uzaktan kod çalıştırma zafiyeti.",
                        tool="nmap-nse")
        # enum4linux-ng
        e4l = "enum4linux-ng" if tool_exists("enum4linux-ng") else \
              ("enum4linux" if tool_exists("enum4linux") else "")
        if e4l:
            of2 = ctx.d("01_network", "enum_smb_enum4linux.txt")
            run(f"{e4l} -A {ip}", out_file=of2, timeout=600, log=self.log,
                label="enum4linux", retries=0)
            ctx.artifact("network", "enum4linux-ng (SMB)", of2, ip)
            t2 = read_text(of2)
            if re.search(r"(null session|allows sessions using username '')", t2, re.I):
                ctx.finding(title="SMB null session (anonim) açık", severity="high",
                            phase="network", category="null session", target=f"{ip}:445",
                            description="Anonim SMB oturumu kuruldu — kullanıcı/paylaşım "
                            "numaralandırması mümkün.", tool=e4l)
        # smbmap — anonim paylaşım erişimi
        if tool_exists("smbmap"):
            of3 = ctx.d("01_network", "enum_smb_smbmap.txt")
            run(f"smbmap -H {ip}", out_file=of3, timeout=300, log=self.log,
                label="smbmap", retries=0)
            ctx.artifact("network", "smbmap (SMB)", of3, ip)
            t3 = read_text(of3)
            if re.search(r"READ(,| )?(ONLY|WRITE)", t3, re.I):
                ctx.finding(title="SMB paylaşımına anonim erişim", severity="high",
                            phase="network", category="smb", target=f"{ip}:445",
                            evidence=_grep(t3, "READ"),
                            description="Kimlik doğrulamasız okunabilir/yazılabilir "
                            "paylaşım bulundu.", tool="smbmap")

    def _mod_snmp(self, ip):
        ctx = self.ctx
        if tool_exists("onesixtyone"):
            of = ctx.d("01_network", "enum_snmp_onesixtyone.txt")
            # onesixtyone tek positional community alır; çoklu için -c <dosya> gerekir
            comm = ctx.d("01_network", "snmp_communities.txt")
            if not pro_core.DRY_RUN:
                write_lines(comm, ["public", "private", "manager", "community",
                                   "admin", "cisco", "default"])
            run(f"onesixtyone -c {comm} {ip}", out_file=of,
                timeout=120, log=self.log, label="onesixtyone", retries=0)
            ctx.artifact("network", "onesixtyone (SNMP)", of, ip)
            if re.search(r"\[(public|private|manager)\]", read_text(of)):
                ctx.finding(title="SNMP varsayılan community string açık", severity="high",
                            phase="network", category="snmp", target=f"{ip}:161",
                            evidence=read_text(of)[:600],
                            description="Varsayılan SNMP community (public/private) ile "
                            "cihaz bilgisi okunabiliyor.", tool="onesixtyone")
        if tool_exists("snmpwalk"):
            of = ctx.d("01_network", "enum_snmp_snmpwalk.txt")
            run(f"snmpwalk -v2c -c public -t 5 {ip}", out_file=of, timeout=240,
                log=self.log, label="snmpwalk", retries=0)
            ctx.artifact("network", "snmpwalk (SNMP)", of, ip)

    def _mod_ssh(self, ip, port):
        ctx = self.ctx
        if not tool_exists("ssh-audit"):
            sub("ssh-audit yok — SSH denetimi atlandı")
            return
        of = ctx.d("01_network", "enum_ssh_audit.txt")
        run(f"ssh-audit -p {port} {ip}", out_file=of, timeout=120, log=self.log,
            label="ssh-audit", retries=0)
        ctx.artifact("network", "ssh-audit (SSH)", of, f"{ip}:{port}")
        txt = read_text(of)
        fails = [l for l in txt.splitlines() if "(fail)" in l.lower()]
        cves = re.findall(r"CVE-\d{4}-\d+", txt)
        if fails or cves:
            ctx.finding(title="SSH zayıf algoritma/yapılandırma", severity="medium",
                        phase="network", category="ssh", target=f"{ip}:{port}",
                        evidence="\n".join(fails[:15]) or txt[:800],
                        cve=cves[0] if cves else "",
                        description="ssh-audit zayıf şifreleme/anahtar değişimi ya da "
                        "bilinen CVE bildirdi.", tool="ssh-audit")

    def _mod_ftp(self, ip, port):
        ctx = self.ctx
        of = self._run_nse(ip, port, "ftp-anon,ftp-bounce,ftp-syst", "ftp")
        txt = read_text(of)
        if re.search(r"anonymous ftp login allowed", txt, re.I):
            ctx.finding(title="FTP anonim giriş açık", severity="high",
                        phase="network", category="anonymous ftp", target=f"{ip}:{port}",
                        evidence=_grep(txt, "anonymous"),
                        description="Kimlik doğrulamasız FTP erişimi mümkün.",
                        tool="nmap-nse")

    def _mod_nfs(self, ip):
        ctx = self.ctx
        if not tool_exists("showmount"):
            sub("showmount yok — NFS export listesi atlandı")
            return
        of = ctx.d("01_network", "enum_nfs_showmount.txt")
        run(f"showmount -e {ip}", out_file=of, timeout=120, log=self.log,
            label="showmount", retries=0)
        ctx.artifact("network", "showmount (NFS)", of, ip)
        txt = read_text(of)
        if re.search(r"/\S+\s+(\*|\S+)", txt) and "Export list" in txt:
            ctx.finding(title="NFS export'ları listelenebiliyor", severity="medium",
                        phase="network", category="nfs", target=f"{ip}:2049",
                        evidence=txt[:600], description="NFS paylaşımları dışarıdan "
                        "görülebiliyor; '*' ile dışa açık mount riski.", tool="showmount")

    def _mod_tls(self, ip, services):
        ctx = self.ctx
        TLS_PORTS = {"443", "8443", "993", "995", "465", "636", "989", "990",
                     "5061", "8834", "9443"}
        tls = []
        seen = set()
        for s in services:
            if (s["port"] in TLS_PORTS or any(x in s["service"]
                    for x in ("https", "ssl", "tls", "imaps", "pop3s", "smtps", "ldaps"))):
                if s["port"] not in seen:
                    seen.add(s["port"])
                    tls.append(s)
        if not tls:
            return
        if not tool_exists("sslscan") and not tool_exists("testssl.sh") \
                and not tool_exists("testssl"):
            sub("sslscan/testssl yok — TLS denetimi atlandı")
            return
        for s in tls[:6]:
            port = s["port"]
            of = ctx.d("01_network", f"enum_tls_{port}.txt")
            if tool_exists("sslscan"):
                run(f"sslscan --no-colour {ip}:{port}", out_file=of, timeout=180,
                    log=self.log, label=f"sslscan-{port}", retries=0)
            else:
                ts = "testssl.sh" if tool_exists("testssl.sh") else "testssl"
                run(f"{ts} --color 0 {ip}:{port}", out_file=of, timeout=400,
                    log=self.log, label=f"testssl-{port}", retries=0)
            ctx.artifact("network", f"TLS denetimi :{port}", of, f"{ip}:{port}")
            self._tls_findings(ip, port, read_text(of))

    def _tls_findings(self, ip, port, txt):
        ctx = self.ctx
        tgt = f"{ip}:{port}"
        low = txt.lower()
        if re.search(r"sslv2\s+enabled", low) or re.search(r"sslv3\s+enabled", low):
            ctx.finding(title="Zayıf TLS: SSLv2/SSLv3 etkin", severity="high",
                        phase="network", category="sslv", target=tgt,
                        evidence=_grep(txt, "SSLv"), tool="sslscan")
        if re.search(r"tls(v)?1\.0\s+enabled", low) or re.search(r"tls(v)?1\.1\s+enabled", low):
            ctx.finding(title="Eski TLS sürümü etkin (TLS 1.0/1.1)", severity="medium",
                        phase="network", category="tls 1.0", target=tgt,
                        evidence=_grep(txt, "TLSv1."), tool="sslscan")
        if re.search(r"(rc4|null|export|des-cbc|3des)", low) and "cipher" in low:
            ctx.finding(title="Zayıf TLS şifre takımı sunuluyor", severity="medium",
                        phase="network", category="weak cipher", target=tgt,
                        evidence=_grep(txt, "RC4") or _grep(txt, "DES"), tool="sslscan")
        if "certificate expired" in low or re.search(r"not valid after.*expired", low):
            ctx.finding(title="TLS sertifikası süresi dolmuş", severity="medium",
                        phase="network", category="expired cert", target=tgt,
                        tool="sslscan")
        if "self-signed" in low or "self signed" in low:
            ctx.finding(title="TLS sertifikası kendinden imzalı", severity="low",
                        phase="network", category="self-signed", target=tgt, tool="sslscan")
        if "heartbleed" in low and "vulnerable" in low:
            ctx.finding(title="OpenSSL Heartbleed (CVE-2014-0160)", severity="critical",
                        phase="network", category="heartbleed", target=tgt,
                        cve="CVE-2014-0160", tool="sslscan")

    def _mod_ike(self, ip):
        ctx = self.ctx
        if not tool_exists("ike-scan"):
            sub("ike-scan yok — IPSec/IKE sorgusu atlandı")
            return
        of = ctx.d("01_network", "enum_ike.txt")
        run(f"ike-scan -M {ip}", out_file=of, timeout=120, log=self.log,
            label="ike-scan", retries=0)
        ctx.artifact("network", "ike-scan (IPSec)", of, ip)
        if re.search(r"Aggressive Mode", read_text(of), re.I):
            ctx.finding(title="IKE Aggressive Mode etkin", severity="medium",
                        phase="network", category="ike", target=f"{ip}:500",
                        description="Aggressive Mode PSK hash'i offline kırmaya açar.",
                        evidence=read_text(of)[:600], tool="ike-scan")

    def _mod_smtp(self, ip, port):
        ctx = self.ctx
        of = self._run_nse(ip, port, "smtp-commands,smtp-open-relay,smtp-enum-users", "smtp")
        txt = read_text(of)
        if re.search(r"relay.*allowed|open relay", txt, re.I):
            ctx.finding(title="SMTP open relay", severity="high", phase="network",
                        category="smtp", target=f"{ip}:{port}", evidence=_grep(txt, "relay"),
                        description="Sunucu yetkisiz posta aktarımına izin veriyor.",
                        tool="nmap-nse")
        if re.search(r"VRFY|EXPN", txt):
            ctx.finding(title="SMTP kullanıcı numaralandırma (VRFY/EXPN)", severity="low",
                        phase="network", category="smtp", target=f"{ip}:{port}",
                        evidence=_grep(txt, "VRFY"), tool="nmap-nse")

    def _mod_redis(self, ip, port):
        ctx = self.ctx
        of = self._run_nse(ip, port, "redis-info", "redis")
        txt = read_text(of)
        if "redis_version" in txt.lower() and "requirepass" not in txt.lower():
            ctx.finding(title="Redis kimlik doğrulamasız erişilebilir", severity="high",
                        phase="network", category="redis", target=f"{ip}:{port}",
                        evidence=_grep(txt, "redis_version"),
                        description="Redis parolasız dış ağa açık — veri okunabilir/"
                        "yazılabilir.", tool="nmap-nse")

    def _mod_http_unauth(self, ip, port, path, name, cat):
        ctx = self.ctx
        for scheme in ("http", "https"):
            r = http_fetch(f"{scheme}://{ip}:{port}{path}", self.cfg, timeout=10)
            if r.get("ok") and r.get("status") == 200:
                ctx.finding(title=f"{name}: kimlik doğrulamasız erişim", severity="high",
                            phase="network", category=cat, target=f"{ip}:{port}",
                            evidence=r.get("body_snip", "")[:600],
                            description=f"{name} arayüzü kimlik doğrulama olmadan "
                            f"200 döndürdü ({path}).", tool="http")
                return

    # ── Asset inventory (P3) ────────────────────────────────────────────────
    def _inventory_network(self, ip, services):
        inv = self.ctx.inventory
        ip_asset = inv.add("ip", ip, source="nmap")
        if not self.ctx.is_ip:
            dom = inv.add("domain", self.ctx.host, source="dns")
            inv.relate(dom, ip_asset)
        for s in services:
            svc = inv.add("service", f"{ip}:{s['port']}/{s['proto']}", source="nmap",
                          port=s["port"], proto=s["proto"], service=s["service"],
                          version=s["version"])
            inv.relate(ip_asset, svc)

    # ── Pasif TLS sertifika / SAN envanteri (P3 external) ───────────────────
    def _tls_cert_passive(self, ip, services):
        ctx = self.ctx
        tls_ports = [s["port"] for s in services
                     if s["port"] in ("443", "8443", "993", "995", "465", "636", "9443")
                     or "https" in s["service"] or "ssl" in s["service"]]
        tls_ports = list(dict.fromkeys(tls_ports))[:6]
        if not tls_ports or pro_core.DRY_RUN:
            if pro_core.DRY_RUN and tls_ports:
                sub("[DRY-RUN] TLS sertifika envanteri (ssl soket)")
            return
        import ssl
        import socket
        from datetime import datetime as _dt
        host_for_sni = ctx.host if not ctx.is_ip else ip
        for port in tls_ports:
            try:
                c = ssl.create_default_context()
                c.check_hostname = False
                c.verify_mode = ssl.CERT_NONE
                with socket.create_connection((ip, int(port)), timeout=8) as sock:
                    with c.wrap_socket(sock, server_hostname=host_for_sni) as ss:
                        cert = ss.getpeercert()
                        # verify_mode=NONE → getpeercert boş olabilir; DER'den SAN çek
                        if not cert:
                            der = ss.getpeercert(binary_form=True)
                            cert = _parse_cert_der(der)
            except Exception:
                continue
            if not cert:
                continue
            sans = [v for (k, v) in cert.get("subjectAltName", []) if k == "DNS"]
            for d in sans:
                a = ctx.inventory.add("domain", d, source="tls-cert")
                ctx.inventory.relate(a, ctx.inventory.add("ip", ip, source="tls-cert"))
            notafter = cert.get("notAfter", "")
            of = ctx.d("01_network", f"tls_cert_{port}.txt")
            of.write_text(f"SANs: {', '.join(sans)}\nnotAfter: {notafter}\n"
                          f"issuer: {cert.get('issuer','')}\n", encoding="utf-8")
            ctx.artifact("network", f"TLS sertifika envanteri :{port}", of, f"{ip}:{port}")
            # Yaklaşan/dolmuş son kullanma
            try:
                exp = _dt.strptime(notafter, "%b %d %H:%M:%S %Y %Z")
                days = (exp - _dt.utcnow()).days
                if days < 0:
                    ctx.finding(title="TLS sertifikası süresi dolmuş", severity="medium",
                                phase="network", category="expired cert",
                                target=f"{ip}:{port}", evidence=f"notAfter: {notafter}",
                                tool="tls-cert", status="CONFIRMED", confidence="high")
                elif days < 21:
                    ctx.finding(title=f"TLS sertifikası {days} gün içinde dolacak",
                                severity="low", phase="network", category="tls",
                                target=f"{ip}:{port}", evidence=f"notAfter: {notafter}",
                                tool="tls-cert", status="CONFIRMED", confidence="high")
            except Exception:
                pass
            if sans:
                sub(f"TLS SAN ({port}): {len(sans)} alan adı envantere eklendi")

    def _collect_web_bases(self, ip, services):
        ctx = self.ctx
        web_ports = set()
        for s in services:
            p = s["port"]
            svc = s["service"]
            if ("http" in svc or p in ("80", "443", "8080", "8443", "8000", "8888",
                                        "9000", "9090", "3000", "5000", "8081")):
                scheme = "https" if ("https" in svc or "ssl" in svc or
                                     p in ("443", "8443", "9443")) else "http"
                web_ports.add(f"{scheme}://{ip}:{p}")
        for b in sorted(web_ports):
            if b not in ctx.state["web_bases"]:
                ctx.state["web_bases"].append(b)


def _parse_cert_der(der) -> dict:
    """DER sertifikadan SAN/notAfter/issuer çıkarır (cryptography varsa). Yoksa {}."""
    try:
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend
        c = x509.load_der_x509_certificate(der, default_backend())
        sans = []
        try:
            ext = c.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            sans = [("DNS", n) for n in ext.value.get_values_for_type(x509.DNSName)]
        except Exception:
            pass
        return {
            "subjectAltName": sans,
            "notAfter": c.not_valid_after.strftime("%b %d %H:%M:%S %Y GMT"),
            "issuer": c.issuer.rfc4514_string(),
        }
    except Exception:
        return {}


def _crtsh_subdomains(host: str) -> list:
    """crt.sh certificate transparency loglarından pasif subdomain toplar.
    Hedefe DEĞİL, public bir CT servisine sorar (whois/dig gibi pasif OSINT)."""
    if pro_core.DRY_RUN or not host:
        return []
    import urllib.request
    import json as _j
    import ssl as _ssl
    try:
        c = _ssl.create_default_context()
        c.check_hostname = False
        c.verify_mode = _ssl.CERT_NONE
        url = f"https://crt.sh/?q=%25.{host}&output=json"
        req = urllib.request.Request(url, headers={"User-Agent": "Octoscan"})
        with urllib.request.urlopen(req, timeout=20, context=c) as r:
            data = _j.loads(r.read().decode("utf-8", "replace") or "[]")
        out = set()
        for row in data:
            for nv in str(row.get("name_value", "")).splitlines():
                nv = nv.strip().lstrip("*.").lower()
                if nv.endswith(host) and re.match(r"^[a-z0-9.\-]+$", nv):
                    out.add(nv)
        return sorted(out)
    except Exception:
        return []


def _resp_similar(body_a, body_b, len_a=0, len_b=0, thr=0.90) -> bool:
    """İki yanıt gövdesi 'aynı' mı? (soft-404/SPA fallback tespiti için)."""
    a, b = (body_a or ""), (body_b or "")
    if a and b:
        import difflib
        return difflib.SequenceMatcher(None, a[:3000], b[:3000]).quick_ratio() >= thr
    la = len_a or len(a)
    lb = len_b or len(b)
    if la == 0 and lb == 0:
        return True
    return abs(la - lb) / max(la, lb, 1) < 0.10


def _grep(text, needle, ctx_lines=0, limit=10):
    """Metinde needle geçen satırları döndürür (küçük/büyük harf duyarsız)."""
    out = []
    for ln in (text or "").splitlines():
        if needle.lower() in ln.lower():
            out.append(ln.strip())
            if len(out) >= limit:
                break
    return "\n".join(out)


# ════════════════════════════════════════════════════════════════════════════
# FAZ 2 — WEB UYGULAMASI
# ════════════════════════════════════════════════════════════════════════════
SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS başlığı eksik", "medium", "hsts"),
    "content-security-policy": ("Content-Security-Policy eksik", "medium",
                                "content-security-policy"),
    "x-frame-options": ("X-Frame-Options eksik (clickjacking)", "low", "x-frame-options"),
    "x-content-type-options": ("X-Content-Type-Options eksik (MIME sniffing)", "low",
                               "x-content-type-options"),
    "referrer-policy": ("Referrer-Policy eksik", "info", "referrer-policy"),
    "permissions-policy": ("Permissions-Policy eksik", "info", "permissions-policy"),
}

EXPOSED_PATHS = [
    (".git/HEAD", "Açıkta .git deposu", "high", "git"),
    (".git/config", "Açıkta .git/config", "high", "git"),
    (".env", "Açıkta .env dosyası", "critical", "env file"),
    (".svn/entries", "Açıkta .svn dizini", "high", "exposure"),
    ("config.php.bak", "Yedek yapılandırma dosyası", "high", "exposure"),
    ("backup.zip", "Açıkta yedek arşivi", "high", "exposure"),
    ("backup.sql", "Açıkta veritabanı dökümü", "critical", "exposure"),
    (".DS_Store", "Açıkta .DS_Store", "low", "exposure"),
    ("phpinfo.php", "phpinfo() ifşası", "medium", "exposure"),
    ("server-status", "Apache server-status açık", "medium", "exposure"),
    ("actuator/env", "Spring Boot Actuator /env ifşası", "high", "exposure"),
    (".well-known/security.txt", "security.txt mevcut", "info", "info"),
]


class WebPhase:
    """Web uygulaması taraması: subdomain → httpx → nuclei → içerik keşfi →
    header/CORS analizi → JS secret → exposed files → takeover → screenshot."""

    def __init__(self, ctx: ScanContext):
        self.ctx = ctx
        self.cfg = ctx.cfg
        self.log = ctx.log

    def run(self):
        ctx = self.ctx
        phase_banner("FAZ 2 — WEB UYGULAMASI",
                     "subdomain · httpx · nuclei · içerik keşfi · header/CORS · "
                     "JS secret · exposed files · takeover")
        # Subdomain (yalnızca domain hedefleri) — izole adım
        hosts = ctx.step("Subdomain enumeration", lambda: self._subdomains()) or [ctx.host]
        # httpx ile canlı web host tespiti (çekirdek adım — izole)
        alive = ctx.step("httpx canlı host tespiti", lambda: self._httpx(hosts)) or []
        # Faz 1'den gelen IP web portlarını da ekle
        for b in ctx.state.get("web_bases", []):
            if b not in alive:
                alive.append(b)
        alive = list(dict.fromkeys(alive))
        if not alive:
            warn("Canlı web host bulunamadı — web fazı sınırlı çalışacak")
            alive = [f"https://{ctx.host}"]
        ctx.state["alive_urls"] = alive
        ok(f"Canlı web host: {len(alive)}")

        ctx.step("Güvenlik başlıkları + CORS + cookie analizi",
                 lambda: self._headers_cors(alive))
        ctx.step("Hassas dosya ifşası kontrolü (.git/.env/yedek)",
                 lambda: self._exposed_files(alive))
        ctx.step("nuclei zafiyet taraması", lambda: self._nuclei(alive), aggressive=True)
        ctx.step("İçerik/dizin keşfi (feroxbuster/ffuf)",
                 lambda: self._content_discovery(alive), aggressive=True)
        ctx.step("Crawl + geçmiş URL toplama (katana/gau)", lambda: self._crawl(alive))
        ctx.step("ZAP baseline taraması", lambda: self._zap(alive), aggressive=True)
        ctx.step("Gizli parametre keşfi (arjun)", lambda: self._arjun(alive))
        ctx.step("Kimlikli oturum + yetki karşılaştırması (IDOR/BOLA)",
                 lambda: self._auth_authz(alive, phase="web"), aggressive=True)
        if ctx.profile == "intrusive-opt-in":
            ctx.step("Aktif XSS/SQLi testleri (dalfox/sqlmap)",
                     lambda: self._active_input_tests(), aggressive=True)
        ctx.step("JS secret analizi", lambda: self._js_secrets())
        ctx.step("Subdomain takeover kontrolü", lambda: self._takeover(hosts))
        ctx.step("CMS (WordPress) taraması", lambda: self._cms(alive))
        ctx.step("Ekran görüntüleri (gowitness)", lambda: self._screenshot(alive))

    # ── Subdomain ────────────────────────────────────────────────────────
    def _subdomains(self) -> list:
        ctx = self.ctx
        if ctx.is_ip:
            return [ctx.host]
        host = ctx.host
        out_files = []
        d = ctx.d("02_web", "subdomains")
        if tool_exists("subfinder"):
            f = d / "subfinder.txt"
            run(f"subfinder -d {host} -all -silent -o {f}", timeout=1200,
                log=self.log, label="subfinder", retries=1)
            out_files.append(f)
        if tool_exists("assetfinder"):
            f = d / "assetfinder.txt"
            run(f"assetfinder --subs-only {host}", out_file=f, timeout=600,
                log=self.log, label="assetfinder", retries=1)
            out_files.append(f)
        # chaos (API anahtarı varsa)
        if has_provider_key(self.cfg, "chaos") and tool_exists("chaos"):
            f = d / "chaos.txt"
            run(f"chaos -d {host} -key {cfg_get(self.cfg,'providers','chaos')} -silent -o {f}",
                timeout=300, log=self.log, label="chaos", retries=0)
            out_files.append(f)
        # amass pasif (P3)
        if tool_exists("amass"):
            f = d / "amass.txt"
            run(f"amass enum -passive -nocolor -d {host} -o {f}", timeout=900,
                log=self.log, label="amass-passive", retries=0)
            out_files.append(f)
        # crt.sh certificate transparency (pasif, 3. taraf kaynak)
        crt = _crtsh_subdomains(host)
        subs = {host} | set(crt)
        dom_re = re.compile(r"^[a-z0-9][a-z0-9.\-]{0,251}[a-z0-9]$")
        excl = set(cfg_get(self.cfg, "scope", "exclude_subdomains", default=[]) or [])
        for ff in out_files:
            for ln in read_text(ff).splitlines():
                s = strip_ansi(ln.strip().lower())
                if dom_re.match(s) and (s == host or s.endswith("." + host)) and s not in excl:
                    subs.add(s)
        max_s = int(cfg_get(self.cfg, "scope", "max_subdomains", default=5000))
        subs = sorted(subs)[:max_s]
        write_lines(ctx.d("02_web", "all_subdomains.txt"), subs)
        ctx.state["subdomains"] = subs
        # Asset inventory: subdomain'leri kaydet (P3)
        for s in subs:
            ctx.inventory.add_related("domain", host, "domain", s, source="subdomain-enum")
        if len(subs) > 1:
            ok(f"Subdomain: {len(subs)}")
        return subs

    # ── httpx ──────────────────────────────────────────────────────────────
    def _httpx(self, hosts) -> list:
        ctx = self.ctx
        if not hosts:
            return []
        if not tool_exists("httpx"):
            warn("httpx yok — host'lar https ile varsayılıyor")
            return [f"https://{h}" for h in hosts]
        infile = ctx.d("02_web", "httpx_input.txt")
        write_lines(infile, hosts)
        jout = ctx.d("02_web", "httpx.jsonl")
        ports = ",".join(str(p) for p in cfg_get(self.cfg, "settings", "web_top_ports",
                         default=[80, 443, 8080, 8443]))
        threads = int(cfg_get(self.cfg, "settings", "threads", default=40))
        info("httpx ile canlı web host tespiti")
        run(f"httpx -l {infile} -silent -no-color -threads {threads} -timeout 15 "
            f"-follow-redirects -status-code -title -tech-detect -ip -server "
            f"-content-length -ports {ports} -json -o {jout}",
            timeout=1800, log=self.log, label="httpx", retries=1)
        alive, rows = [], []
        for ln in read_text(jout).splitlines():
            try:
                r = json.loads(ln)
            except Exception:
                continue
            url = r.get("url") or r.get("input") or ""
            if url.startswith("http"):
                alive.append(url)
                rows.append(r)
        # httpx satırlarını sonraki rapor için sakla
        ctx.state["httpx_rows"] = rows
        ctx.artifact("web", "httpx sonuçları", jout, ctx.host)
        # Teknoloji ifşası bulgusu (sürümlü server header'ları)
        for r in rows:
            srv = (r.get("webserver") or r.get("server") or "")
            if re.search(r"\d+\.\d+", srv):
                ctx.finding(title=f"Sunucu sürüm ifşası: {srv}", severity="low",
                            phase="web", category="exposure", target=r.get("url", ""),
                            description="Server başlığı tam sürüm açığa çıkarıyor.",
                            tool="httpx")
        return alive

    # ── ZAP baseline ───────────────────────────────────────────────────────
    def _zap(self, alive):
        ctx = self.ctx
        zap = ZapAdapter()
        if not zap.probe_available():
            from pro_adapter import not_tested_finding
            ctx.store.add(not_tested_finding("zap-baseline.py", "web",
                          "ZAP baseline taraması", ctx.host))
            return
        for url in alive[:2]:
            of = ctx.d("02_web", f"zap_{safe_name(url)}.json")
            res = zap.run(target=url, out_file=of, timeout=1500, log=self.log,
                          label=f"zap-{safe_name(url)}", profile=ctx.profile,
                          store=ctx.store, phase="web", check="ZAP baseline taraması")
            if res["state"] == "COMPLETED":
                for f in zap.normalize_findings(zap.parse_output(out_file=of),
                                                phase="web"):
                    ctx.store.add(f)
                ctx.artifact("web", "ZAP raporu", of, url)

    # ── Parametre keşfi (arjun) ───────────────────────────────────────────
    def _arjun(self, alive):
        ctx = self.ctx
        arj = ArjunAdapter()
        if not arj.probe_available():
            return
        target = alive[0] if alive else f"https://{ctx.host}"
        of = ctx.d("02_web", "arjun_params.json")
        res = arj.run(target=target, out_file=of, timeout=600, log=self.log,
                      profile=ctx.profile, store=ctx.store, phase="web",
                      check="Gizli parametre keşfi")
        if res["state"] == "COMPLETED":
            params = arj.parse_output(out_file=of).get("params", [])
            if params:
                ctx.artifact("web", "arjun parametreler", of, target)
                ctx.finding(title=f"{len(params)} gizli parametre keşfedildi",
                            severity="info", phase="web", category="discovery",
                            target=target, evidence=", ".join(params[:40]),
                            tool="arjun", status="CONFIRMED", confidence="high")

    # ── Kimlikli oturum + yetki karşılaştırması ───────────────────────────
    def _auth_authz(self, alive, phase="web"):
        ctx = self.ctx
        am = AuthManager(ctx.cfg)
        if not am.available():
            ctx.finding(
                title="Yetkilendirme testi yapılmadı — test hesabı sağlanmadı",
                severity="info", phase=phase, category="authorization",
                target=ctx.host, step_state="NOT_TESTED", status="INCONCLUSIVE",
                description="IDOR/BOLA/BFLA için config auth.accounts altında en az "
                "2 test hesabı gerekir. Bu kontrol insan + hesap gerektirir.",
                tool="authz-compare", manual_review_required=True)
            sub("Test hesabı yok (config auth.accounts) — yetki testi NOT_TESTED")
            return
        if ctx.profile == "passive":
            sub("Pasif profil — kimlikli yetki testi atlandı")
            return
        sessions = am.login_all()
        anon = am.anon_session()
        ctx._authz_phase = phase
        urls = ctx.state.get("discovered_urls", []) or alive
        run_authz_tests(ctx, urls, sessions, anon)

    # ── Aktif girdi testleri (opt-in / intrusive) ─────────────────────────
    def _active_input_tests(self):
        ctx = self.ctx
        urls = ctx.state.get("discovered_urls", [])
        param_urls = [u for u in urls if re.search(r"[?&][\w%\-]+=", u)][:15]
        if not param_urls:
            sub("Parametreli URL yok — aktif girdi testi atlandı")
            return
        warn("GİRİŞKEN: aktif XSS/SQLi testleri yalnız parametreli URL'lerde, "
             "güvenli/tespit modunda")
        sq = SqlmapAdapter()
        if sq.probe_available():
            for u in param_urls[:5]:
                of = ctx.d("02_web", f"sqlmap_{safe_name(u)}.txt")
                res = sq.run(target=u, out_file=of, timeout=600, log=self.log,
                             label="sqlmap", profile=ctx.profile, store=ctx.store,
                             phase="web", check="SQLi tespiti")
                txt = read_text(of)
                if res["state"] == "COMPLETED" and re.search(
                        r"is vulnerable|parameter.*injectable", txt, re.I):
                    ctx.finding(title="SQL Injection (sqlmap doğruladı)",
                                severity="critical", phase="web",
                                category="input-validation", target=u,
                                evidence=_grep(txt, "vulnerable", limit=8),
                                tool="sqlmap", status="CONFIRMED", confidence="high",
                                cwe="CWE-89")
                    ctx.artifact("web", "sqlmap", of, u)
        else:
            sub("sqlmap yok — SQLi aktif testi atlandı")

        # Aktif XSS — dalfox (GİRİŞKEN). Daha önce tanımlıydı ama bağlı değildi.
        dx = DalfoxAdapter()
        if dx.probe_available():
            for u in param_urls[:5]:
                of = ctx.d("02_web", f"dalfox_{safe_name(u)}.json")
                res = dx.run(target=u, out_file=of, timeout=600, log=self.log,
                             label="dalfox", profile=ctx.profile, store=ctx.store,
                             phase="web", check="XSS tespiti")
                txt = read_text(of)
                if res["state"] == "COMPLETED" and re.search(
                        r'"type"\s*:\s*"V"|\[POC\]|triggered|verified', txt, re.I):
                    ctx.finding(title="Cross-Site Scripting (dalfox doğruladı)",
                                severity="high", phase="web",
                                category="input-validation", target=u,
                                evidence=_grep(txt, "POC", limit=6) or txt[:300],
                                tool="dalfox", status="CONFIRMED", confidence="high",
                                cwe="CWE-79")
                    ctx.artifact("web", "dalfox", of, u)
        else:
            sub("dalfox yok — XSS aktif testi atlandı")

    # ── Header + CORS + WAF ────────────────────────────────────────────────
    def _headers_cors(self, alive):
        ctx = self.ctx
        info("Güvenlik başlıkları + CORS + cookie analizi")
        # WAF tespiti (ilk host)
        if tool_exists("wafw00f") and alive:
            of = ctx.d("02_web", "wafw00f.txt")
            run(f"wafw00f {alive[0]} -a", out_file=of, timeout=120, log=self.log,
                label="wafw00f", retries=0)
            ctx.artifact("web", "wafw00f", of, alive[0])

        for url in alive[:20]:
            r = http_fetch(url, self.cfg, timeout=12)
            if not r.get("ok"):
                continue
            h = r.get("headers", {})
            # Eksik güvenlik başlıkları
            for hdr, (title, sev, cat) in SECURITY_HEADERS.items():
                if hdr not in h:
                    ctx.finding(title=title, severity=sev, phase="web",
                                category=cat, target=url,
                                description=f"'{hdr}' yanıt başlığı yok.",
                                tool="header-scan")
            # Cookie bayrakları
            setc = h.get("set-cookie", "")
            if setc:
                if "secure" not in setc.lower():
                    ctx.finding(title="Cookie 'Secure' bayrağı yok", severity="low",
                                phase="web", category="headers", target=url,
                                evidence=setc[:200], tool="header-scan")
                if "httponly" not in setc.lower():
                    ctx.finding(title="Cookie 'HttpOnly' bayrağı yok", severity="low",
                                phase="web", category="headers", target=url,
                                evidence=setc[:200], tool="header-scan")
            # CORS yanlış yapılandırması (Origin yansıtma)
            cr = http_fetch(url, self.cfg, timeout=12,
                            headers={"Origin": "https://evil-octoscan.com"})
            if cr.get("ok"):
                acao = cr.get("headers", {}).get("access-control-allow-origin", "")
                acac = cr.get("headers", {}).get("access-control-allow-credentials", "")
                if acao == "https://evil-octoscan.com" or acao == "*":
                    sev = "high" if (acac.lower() == "true" and acao != "*") else "medium"
                    ctx.finding(title="CORS yanlış yapılandırması (origin yansıtma)",
                                severity=sev, phase="web", category="cors", target=url,
                                evidence=f"ACAO: {acao} | ACAC: {acac}",
                                description="Sunucu rastgele origin'i yansıtıyor; "
                                "credentials ile birlikte veri hırsızlığına açık.",
                                tool="cors-scan")

    # ── Exposed sensitive files (soft-404 / SPA fallback ayrımlı) ───────────
    def _exposed_files(self, alive):
        ctx = self.ctx
        info("Hassas dosya/dizin ifşası kontrolü (soft-404/SPA ayrımlı)")
        import random
        bases = alive[:8]
        for base in bases:
            base = base.rstrip("/")
            # 1) Soft-404 baseline: rastgele var-olmayan yol → sunucunun "yok" cevabı
            probe = f"{base}/octoscan-nope-{random.randint(10000,99999)}.xyz"
            bl = http_fetch(probe, self.cfg, timeout=10)
            bl_status = bl.get("status", 0)
            bl_len = bl.get("len", 0)
            bl_body = bl.get("body_snip", "")
            soft404 = (bl_status == 200)  # var-olmayan yol 200 dönüyorsa SPA/soft-404

            for path, title, sev, cat in EXPOSED_PATHS:
                url = f"{base}/{path}"
                r = http_fetch(url, self.cfg, timeout=10)
                if not r.get("ok") or r.get("status") != 200:
                    continue
                body = r.get("body_snip", "")
                # PRD: 200 tek başına kanıt değil — soft-404/SPA fallback'i ele
                if soft404 and _resp_similar(body, bl_body, r.get("len", 0), bl_len):
                    continue  # SPA fallback / soft-404 — gerçek ifşa değil
                # İçerik-tipi doğrulaması (false-positive ayıklama)
                low = body.lower()
                if "<html" in low[:200] and path not in ("server-status", "phpinfo.php"):
                    continue  # HTML dönen "dosya" büyük olasılıkla fallback sayfası
                if path == ".git/HEAD" and "ref:" not in body:
                    continue
                if path == ".git/config" and "[core]" not in low:
                    continue
                if path == ".env" and not re.search(r"^[A-Z0-9_]+=", body, re.M):
                    continue
                if path.endswith(".sql") and "<" in body[:50]:
                    continue
                conf = "high" if path in (".env", ".git/HEAD", ".git/config",
                                          "backup.sql") else "medium"
                ctx.finding(title=title, severity=sev, phase="web", category=cat,
                            target=url, evidence=body[:300], tool="exposure-scan",
                            status="POTENTIAL", confidence=conf,
                            description=f"{path} 200 döndürdü ve soft-404 baseline'dan "
                            "FARKLI — olası hassas içerik ifşası (doğrulayın).")

    # ── nuclei ───────────────────────────────────────────────────────────
    def _nuclei(self, alive):
        ctx = self.ctx
        if not tool_exists("nuclei"):
            warn("nuclei yok — asıl web zafiyet taraması atlandı (install.sh ile kurun)")
            return
        infile = ctx.d("02_web", "nuclei_input.txt")
        write_lines(infile, alive)
        jout = ctx.d("02_web", "nuclei.jsonl")
        sev = cfg_get(self.cfg, "settings", "nuclei_severity",
                      default="info,low,medium,high,critical")
        rl = int(cfg_get(self.cfg, "settings", "nuclei_rate_limit", default=150))
        info(f"nuclei zafiyet taraması (severity: {sev})")
        # -jsonl modern bayrak; eski sürümde -json. tool_help ile seç.
        hlp = tool_help("nuclei")
        jflag = "-jsonl" if "-jsonl" in hlp else "-json"
        run(f"nuclei -l {infile} -severity {sev} -rate-limit {rl} -silent "
            f"-no-color {jflag} -o {jout}",
            timeout=5400, log=self.log, label="nuclei", retries=0)
        ctx.artifact("web", "nuclei bulguları", jout, ctx.host)
        count = 0
        for ln in read_text(jout).splitlines():
            try:
                r = json.loads(ln)
            except Exception:
                continue
            inf = r.get("info", {})
            sevv = (inf.get("severity") or "info").lower()
            name = inf.get("name") or r.get("template-id", "nuclei bulgusu")
            matched = r.get("matched-at") or r.get("host") or ""
            refs = inf.get("reference") or []
            if isinstance(refs, str):
                refs = [refs]
            cve = ""
            cls = inf.get("classification") or {}
            cve_ids = cls.get("cve-id") or []
            if cve_ids:
                cve = (cve_ids[0] if isinstance(cve_ids, list) else str(cve_ids)).upper()
            cvss = 0.0
            try:
                cvss = float(cls.get("cvss-score") or 0) or 0.0
            except Exception:
                cvss = 0.0
            ctx.finding(title=f"[nuclei] {name}", severity=sevv, phase="web",
                        category=",".join(inf.get("tags", [])[:3]) if inf.get("tags") else "nuclei",
                        target=matched, cve=cve, cvss=cvss,
                        description=inf.get("description", "")[:500],
                        references=refs[:4], tool="nuclei")
            count += 1
        ok(f"nuclei: {count} bulgu")

    # ── İçerik/dizin keşfi ─────────────────────────────────────────────────
    def _content_discovery(self, alive):
        ctx = self.ctx
        wl = str(cfg_get(self.cfg, "tools", "wordlist_dirs", default="") or "").strip()
        if not alive:
            return
        base = alive[0]
        of = ctx.d("02_web", "content_discovery.txt")
        if tool_exists("feroxbuster") and _wl_ok(wl):
            info(f"feroxbuster içerik keşfi → {base}")
            run(f"feroxbuster -u {base} -w {wl} -q -k -t 40 -o {of} "
                f"--status-codes 200,204,301,302,307,401,403 --no-recursion",
                timeout=1800, log=self.log, label="feroxbuster", retries=0)
        elif tool_exists("ffuf") and _wl_ok(wl):
            info(f"ffuf içerik keşfi → {base}")
            run(f"ffuf -u {base}/FUZZ -w {wl} -mc 200,204,301,302,307,401,403 "
                f"-t 40 -s -o {of} -of csv",
                timeout=1800, log=self.log, label="ffuf", retries=0)
        elif tool_exists("gobuster") and _wl_ok(wl):
            info(f"gobuster içerik keşfi → {base}")
            run(f"gobuster dir -u {base} -w {wl} -q -t 30 -k --no-error -o {of}",
                timeout=1800, log=self.log, label="gobuster", retries=0)
        else:
            sub("içerik keşfi aracı/wordlist yok — atlandı "
                "(feroxbuster/ffuf/gobuster + seclists)")
            return
        ctx.artifact("web", "içerik keşfi", of, base)

    # ── Crawl + historical ─────────────────────────────────────────────────
    def _crawl(self, alive):
        ctx = self.ctx
        urls = set()
        infile = ctx.d("02_web", "crawl_input.txt")
        write_lines(infile, alive)
        if tool_exists("katana"):
            kf = ctx.d("02_web", "katana.txt")
            hlp = tool_help("katana")
            flags = " ".join(filter(None, [
                "-silent",
                "-jc" if "-jc" in hlp else "",
                "-kf all" if "-kf" in hlp else "",
                "-d 4",
            ]))
            info("katana ile crawl (JS dahil)")
            run(f"katana -list {infile} {flags} -o {kf}", timeout=2400,
                log=self.log, label="katana", retries=1)
            for ln in read_text(kf).splitlines():
                if ln.startswith("http"):
                    urls.add(ln.strip())
        if tool_exists("gau"):
            gf = ctx.d("02_web", "gau.txt")
            run(f"echo {ctx.host} | gau --threads 5 --blacklist "
                f"png,jpg,gif,svg,css,woff,woff2,ttf,ico",
                out_file=gf, timeout=1200, log=self.log, label="gau", retries=0)
            for ln in read_text(gf).splitlines():
                if ln.startswith("http"):
                    urls.add(ln.strip())
        if tool_exists("waybackurls"):
            wf = ctx.d("02_web", "waybackurls.txt")
            run(f"echo {ctx.host} | waybackurls", out_file=wf, timeout=1200,
                log=self.log, label="waybackurls", retries=0)
            for ln in read_text(wf).splitlines():
                if ln.startswith("http"):
                    urls.add(ln.strip())
        max_u = int(cfg_get(self.cfg, "scope", "max_urls", default=50000))
        urls = sorted(urls)[:max_u]
        write_lines(ctx.d("02_web", "all_urls.txt"), urls)
        ctx.state["discovered_urls"] = urls
        if urls:
            ok(f"Keşfedilen URL: {len(urls)}")

    # ── JS secret analizi ──────────────────────────────────────────────────
    def _js_secrets(self):
        ctx = self.ctx
        urls = ctx.state.get("discovered_urls", [])
        js = [u for u in urls if u.lower().split("?")[0].endswith(".js")][:200]
        if not js:
            return
        jsfile = ctx.d("02_web", "js_urls.txt")
        write_lines(jsfile, js)
        info(f"JS secret analizi ({len(js)} dosya)")
        # Basit regex tabanlı secret taraması (araç bağımsız)
        patterns = {
            "AWS Access Key": r"AKIA[0-9A-Z]{16}",
            "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
            "Slack Token": r"xox[baprs]-[0-9A-Za-z\-]{10,}",
            "Generic API Key": r"(?i)api[_-]?key['\"]?\s*[:=]\s*['\"][0-9a-zA-Z\-_]{16,}['\"]",
            "Bearer Token": r"(?i)bearer\s+[0-9a-zA-Z\-_.]{20,}",
            "Private Key": r"-----BEGIN (RSA|EC|DSA|OPENSSH|PRIVATE) PRIVATE KEY-----",
            "JWT": r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
        }
        hits = []
        js_dir = ctx.d("02_web", "js_files", "_.txt").parent  # indirilen JS'ler
        for i, u in enumerate(js[:60]):
            r = http_fetch(u, self.cfg, timeout=10)
            if not r.get("ok"):
                continue
            body = r.get("body_snip", "")
            # trufflehog için diske yaz (dosya-sistemi taraması)
            try:
                (js_dir / f"{i}_{safe_name(u)[:60]}.js").write_text(
                    body, encoding="utf-8", errors="replace")
            except Exception:
                pass
            for name, pat in patterns.items():
                for m in re.finditer(pat, body):
                    hits.append((name, u, m.group(0)[:60]))
        if hits:
            of = ctx.d("02_web", "js_secrets.txt")
            of.write_text("\n".join(f"{n}\t{u}\t{v}" for n, u, v in hits), encoding="utf-8")
            ctx.artifact("web", "JS secrets (regex)", of, ctx.host)
            for name, u, val in hits[:40]:
                ctx.finding(title=f"JS içinde olası sır: {name}", severity="high",
                            phase="web", category="exposure", target=u,
                            evidence=val, tool="js-secret-scan", confidence="medium",
                            description="JavaScript dosyasında sabit kodlanmış gizli "
                            "anahtar/token bulundu — doğrulayın ve döndürün (rotate).")

        # trufflehog ile derin secret doğrulaması (kuruluysa — artık bağlı)
        if tool_exists("trufflehog") and any(js_dir.glob("*.js")):
            tf = ctx.d("02_web", "trufflehog.json")
            run(f"trufflehog filesystem {js_dir} --json --no-update",
                out_file=tf, timeout=600, log=self.log, label="trufflehog", retries=0)
            seen = set()
            for ln in read_text(tf).splitlines():
                try:
                    rec = json.loads(ln)
                except Exception:
                    continue
                det = rec.get("DetectorName") or rec.get("DetectorType") or "secret"
                raw = (rec.get("Raw") or "")[:40]
                verified = rec.get("Verified", False)
                key = (det, raw)
                if key in seen:
                    continue
                seen.add(key)
                ctx.finding(
                    title=f"Doğrulanmış sır (trufflehog): {det}" if verified
                          else f"Olası sır (trufflehog): {det}",
                    severity="critical" if verified else "high",
                    phase="web", category="exposure", target=ctx.host,
                    evidence=f"detector={det} verified={verified}",
                    tool="trufflehog",
                    status="CONFIRMED" if verified else "POTENTIAL",
                    confidence="high" if verified else "medium",
                    description="JS dosyalarında trufflehog ile sır tespit edildi "
                    + ("ve CANLI doğrulandı — derhal döndürün." if verified
                       else "(doğrulanmadı — kontrol edin)."))
            ctx.artifact("web", "trufflehog", tf, ctx.host)

    # ── Subdomain takeover ─────────────────────────────────────────────────
    def _takeover(self, hosts):
        ctx = self.ctx
        if ctx.is_ip or len(hosts) < 2:
            return
        hostfile = ctx.d("02_web", "takeover_input.txt")
        write_lines(hostfile, hosts)
        of = ctx.d("02_web", "takeover.txt")
        if tool_exists("subzy"):
            info("subzy ile subdomain takeover kontrolü")
            run(f"subzy run --targets {hostfile} --hide_fails", out_file=of,
                timeout=1200, log=self.log, label="subzy", retries=0)
            txt = read_text(of)
            for ln in txt.splitlines():
                if "VULNERABLE" in ln.upper():
                    ctx.finding(title="Olası subdomain takeover", severity="high",
                                phase="web", category="subdomain takeover",
                                target=ln.strip()[:120], evidence=ln.strip(),
                                tool="subzy")
            ctx.artifact("web", "takeover", of, ctx.host)
        elif tool_exists("nuclei"):
            run(f"nuclei -l {hostfile} -tags takeover -silent -o {of}",
                timeout=1200, log=self.log, label="nuclei-takeover", retries=0)
            for ln in read_text(of).splitlines():
                if ln.strip():
                    ctx.finding(title="Olası subdomain takeover (nuclei)", severity="high",
                                phase="web", category="subdomain takeover",
                                target=ln.strip()[:120], tool="nuclei")

    # ── CMS (WordPress) ─────────────────────────────────────────────────
    def _cms(self, alive):
        ctx = self.ctx
        if not tool_exists("wpscan"):
            return
        for url in alive[:5]:
            r = http_fetch(url, self.cfg, timeout=10)
            body = r.get("body_snip", "").lower() if r.get("ok") else ""
            if "wp-content" in body or "wp-includes" in body:
                info(f"WordPress tespit edildi → wpscan {url}")
                of = ctx.d("02_web", f"wpscan_{safe_name(url)}.txt")
                run(f"wpscan --url {url} --no-banner --random-user-agent "
                    f"--enumerate vp,vt,cb,dbe --format cli-no-color",
                    out_file=of, timeout=1200, log=self.log, label="wpscan", retries=0)
                ctx.artifact("web", "wpscan", of, url)
                txt = read_text(of)
                vulns = re.findall(r"\[!\].*vulnerab", txt, re.I)
                if vulns:
                    ctx.finding(title="WordPress bilinen zafiyet(ler)", severity="high",
                                phase="web", category="cms", target=url,
                                evidence="\n".join(vulns[:10]), tool="wpscan")
                break

    # ── Screenshot ───────────────────────────────────────────────────────
    def _screenshot(self, alive):
        ctx = self.ctx
        if not tool_exists("gowitness"):
            return
        shot_dir = ctx.d("02_web", "screenshots")
        shot_dir.mkdir(parents=True, exist_ok=True)
        infile = ctx.d("02_web", "shot_input.txt")
        write_lines(infile, alive[:25])
        info("gowitness ekran görüntüleri")
        hlp = tool_help("gowitness")
        # v3: 'gowitness scan file -f <liste>' ; v2: 'gowitness file -f <liste>'
        if "scan" in hlp:
            run(f"gowitness scan file -f {infile} --screenshot-path {shot_dir}",
                timeout=600, log=self.log, label="gowitness", retries=0)
        else:
            run(f"gowitness file -f {infile} -P {shot_dir}",
                timeout=600, log=self.log, label="gowitness", retries=0)


def _wl_ok(wl: str) -> bool:
    if pro_core.DRY_RUN:
        return True
    return bool(wl) and Path(wl).exists()


# ════════════════════════════════════════════════════════════════════════════
# FAZ 3 — API
# ════════════════════════════════════════════════════════════════════════════
API_DOC_PATHS = [
    "swagger.json", "swagger/v1/swagger.json", "openapi.json", "openapi.yaml",
    "api-docs", "v2/api-docs", "v3/api-docs", "swagger-ui.html",
    "swagger-ui/index.html", "api/swagger.json", "api/openapi.json",
    "api-docs/swagger.json", ".well-known/openapi.json", "redoc",
    "graphql", "graphiql", "api/graphql", "v1/graphql", "query",
]

GRAPHQL_INTROSPECTION = (
    '{"query":"query IntrospectionQuery { __schema { queryType { name } '
    'types { name kind } } }"}'
)


class ApiPhase:
    """API taraması: endpoint/spec keşfi → Swagger/OpenAPI ifşası →
    GraphQL introspection → JWT analizi → API CORS/header → nuclei exposures."""

    def __init__(self, ctx: ScanContext):
        self.ctx = ctx
        self.cfg = ctx.cfg
        self.log = ctx.log

    def run(self):
        ctx = self.ctx
        phase_banner("FAZ 3 — API TARAMASI",
                     "Swagger/OpenAPI · GraphQL introspection · JWT · API CORS · "
                     "endpoint keşfi")
        alive = ctx.state.get("alive_urls", []) or [f"https://{ctx.host}"]
        urls = ctx.state.get("discovered_urls", [])

        # Keşfedilen URL'lerden API endpoint'lerini süz
        api_urls = self._filter_api_urls(urls)
        if api_urls:
            ok(f"Crawl'dan {len(api_urls)} API endpoint süzüldü")
            write_lines(ctx.d("03_api", "api_endpoints.txt"), api_urls)
            ctx.artifact("api", "API endpoint listesi",
                         ctx.d("03_api", "api_endpoints.txt"), ctx.host)

        ctx.step("Swagger/OpenAPI doküman keşfi", lambda: self._discover_specs(alive))
        ctx.step("GraphQL introspection kontrolü",
                 lambda: self._graphql(alive, api_urls))
        ctx.step("JWT analizi", lambda: self._jwt_analysis(alive, api_urls))
        ctx.step("Schemathesis şema tabanlı test",
                 lambda: self._schemathesis(alive), aggressive=True)
        ctx.step("API yetki karşılaştırması (BOLA/BFLA)",
                 lambda: WebPhase(ctx)._auth_authz(api_urls or alive, phase="api"),
                 aggressive=True)
        ctx.step("API endpoint fuzzing (ffuf)",
                 lambda: self._api_fuzz(alive), aggressive=True)
        ctx.step("nuclei API/exposure taraması",
                 lambda: self._nuclei_api(api_urls), aggressive=True)

    def _filter_api_urls(self, urls) -> list:
        pat = re.compile(r"/(api|v\d+|graphql|rest|rpc|gql|service|endpoint|swagger|"
                         r"openapi)(/|$|\?)|\.(json|xml)(\?|$)", re.I)
        out = []
        for u in urls:
            try:
                path = urlparse(u).path
            except Exception:
                continue
            if pat.search(u):
                out.append(u)
        return sorted(set(out))[:3000]

    def _discover_specs(self, alive):
        ctx = self.ctx
        info("Swagger/OpenAPI/API doküman keşfi")
        for base in alive[:10]:
            for path in API_DOC_PATHS:
                url = base.rstrip("/") + "/" + path
                r = http_fetch(url, self.cfg, timeout=10)
                if not r.get("ok") or r.get("status") != 200:
                    continue
                body = r.get("body_snip", "")
                low = body.lower()
                ctype = r.get("headers", {}).get("content-type", "")
                is_spec = ("swagger" in low or "openapi" in low or
                           '"paths"' in low or "swagger-ui" in low)
                if not is_spec:
                    continue
                # Spec'ten endpoint sayısı çıkar; gerçek JSON spec ise Schemathesis'e ver
                eps = 0
                is_json_spec = False
                try:
                    if "json" in ctype or body.strip().startswith("{"):
                        spec = json.loads(body)
                        eps = len(spec.get("paths", {}) or {})
                        is_json_spec = eps > 0 or "openapi" in spec or "swagger" in spec
                        if is_json_spec:
                            ctx.state.setdefault("api_spec_urls", []).append(url)
                            ctx.state["api_base"] = base
                except Exception:
                    pass
                # PRD: belgenin erişilebilir olması TEK BAŞINA zafiyet değildir
                desc = ("Swagger/OpenAPI arayüzü/şeması dışarıdan erişilebilir"
                        + (f" ({eps} endpoint tanımı)." if eps else ".")
                        + " Tek başına zafiyet değildir; saldırı yüzeyini açığa "
                        "çıkarır — üretimde kapatılması önerilir.")
                ctx.finding(title=f"API dokümantasyonu ifşası: /{path}",
                            severity="low", phase="api", category="swagger",
                            target=url, evidence=body[:400], description=desc,
                            tool="api-discovery", status="POTENTIAL", confidence="low")
                of = ctx.d("03_api", f"spec_{safe_name(path)}.txt")
                of.write_text(body, encoding="utf-8")
                ctx.artifact("api", f"API spec /{path}", of, url)

    def _schemathesis(self, alive):
        ctx = self.ctx
        specs = ctx.state.get("api_spec_urls", [])
        if not specs:
            sub("Schemathesis için erişilebilir OpenAPI şeması bulunamadı")
            return
        st = SchemathesisAdapter()
        if not st.probe_available():
            from pro_adapter import not_tested_finding
            ctx.store.add(not_tested_finding("schemathesis", "api",
                          "Şema tabanlı API testi", ctx.host))
            return
        base = ctx.state.get("api_base", alive[0] if alive else "")
        for spec in specs[:2]:
            of = ctx.d("03_api", f"schemathesis_{safe_name(spec)}.txt")
            res = st.run(schema=spec, base_url=base, out_file=None, timeout=1200,
                         label="schemathesis", profile=ctx.profile, store=ctx.store,
                         phase="api", check="Şema tabanlı API testi")
            if res["state"] == "COMPLETED":
                fails = st.parse_output(res.get("stdout", "")).get("failures", [])
                of.write_text(res.get("stdout", ""), encoding="utf-8")
                ctx.artifact("api", "Schemathesis", of, spec)
                if fails:
                    ctx.finding(title=f"Schemathesis {len(fails)} şema ihlali/hata",
                                severity="medium", phase="api", category="api",
                                target=spec, evidence="\n".join(fails[:15]),
                                tool="schemathesis", status="POTENTIAL",
                                confidence="medium", manual_review_required=True)

    def _graphql(self, alive, api_urls):
        ctx = self.ctx
        candidates = set()
        for base in alive[:10]:
            for p in ("graphql", "api/graphql", "v1/graphql", "query", "graphiql"):
                candidates.add(base.rstrip("/") + "/" + p)
        for u in api_urls:
            if "graphql" in u.lower() or "/gql" in u.lower():
                candidates.add(u)
        if not candidates:
            return
        info("GraphQL introspection kontrolü")
        for url in sorted(candidates)[:30]:
            # introspection sorgusu POST gövdesi ister → özel yardımcı
            r = self._post_json(url, GRAPHQL_INTROSPECTION)
            if not r.get("ok"):
                continue
            body = r.get("body", "")
            if '"__schema"' in body or '"queryType"' in body:
                of = ctx.d("03_api", f"graphql_{safe_name(url)}.json")
                of.write_text(body[:20000], encoding="utf-8")
                ctx.artifact("api", "GraphQL introspection", of, url)
                ctx.finding(title="GraphQL introspection etkin", severity="low",
                            phase="api", category="graphql introspection", target=url,
                            evidence=body[:400],
                            description="GraphQL şeması introspection ile çekilebiliyor. "
                            "PRD: tek başına zafiyet DEĞİLDİR; saldırı yüzeyini açar — "
                            "üretimde kapatılması önerilir.", tool="api-scan",
                            status="POTENTIAL", confidence="medium")

    def _post_json(self, url, data) -> dict:
        """Küçük bir POST yardımcı (http_fetch gövde desteklemiyor)."""
        import urllib.request
        import ssl
        if pro_core.DRY_RUN:
            print(f"  {C.YELLOW}[DRY-RUN]{C.RESET} {C.DIM}http:{C.RESET} POST {url}")
            return {"ok": False, "dry": True}
        # kapsam + hız sınırı (yerleşik GraphQL probu da uyar)
        sc = getattr(pro_core, "_ACTIVE_SCOPE", None)
        if sc is not None:
            try:
                if not sc.in_scope_url(url):
                    return {"ok": False, "out_of_scope": True}
            except Exception:
                pass
        pro_core._throttle(self.cfg)
        try:
            ctx_ssl = ssl.create_default_context()
            ctx_ssl.check_hostname = False
            ctx_ssl.verify_mode = ssl.CERT_NONE
            ua = cfg_get(self.cfg, "settings", "user_agent", default="Octoscan")
            req = urllib.request.Request(
                url, data=data.encode(), method="POST",
                headers={"Content-Type": "application/json", "User-Agent": ua})
            with urllib.request.urlopen(req, timeout=12, context=ctx_ssl) as resp:
                return {"ok": True, "status": resp.status,
                        "body": resp.read(60000).decode("utf-8", errors="replace")}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def _jwt_analysis(self, alive, api_urls):
        ctx = self.ctx
        import base64
        jwt_re = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*")
        targets = list(alive[:10]) + list(api_urls[:40])
        seen_tokens = set()
        for url in targets:
            r = http_fetch(url, self.cfg, timeout=10)
            if not r.get("ok"):
                continue
            blob = (r.get("body_snip", "") + " " +
                    json.dumps(r.get("headers", {})))
            for m in jwt_re.finditer(blob):
                tok = m.group(0)
                if tok in seen_tokens:
                    continue
                seen_tokens.add(tok)
                try:
                    header_b = tok.split(".")[0]
                    header_b += "=" * (-len(header_b) % 4)
                    hdr = json.loads(base64.urlsafe_b64decode(header_b))
                    alg = str(hdr.get("alg", "")).lower()
                    if alg == "none":
                        ctx.finding(title="JWT 'alg: none' kabul ediliyor olabilir",
                                    severity="high", phase="api", category="jwt",
                                    target=url, evidence=tok[:60], tool="jwt-scan")
                    elif alg.startswith("hs"):
                        ctx.finding(title=f"JWT simetrik imzalama ({alg.upper()})",
                                    severity="low", phase="api", category="jwt",
                                    target=url, evidence=tok[:60],
                                    description="HMAC tabanlı JWT — zayıf secret "
                                    "offline kırılabilir; güçlü secret/asimetrik "
                                    "imzalama önerilir.", tool="jwt-scan")
                except Exception:
                    pass

    def _api_fuzz(self, alive):
        ctx = self.ctx
        wl = str(cfg_get(self.cfg, "tools", "wordlist_api", default="") or "").strip()
        if not alive or not _wl_ok(wl):
            return
        if not tool_exists("ffuf"):
            return
        base = alive[0].rstrip("/")
        of = ctx.d("03_api", "api_fuzz.csv")
        info(f"ffuf ile API endpoint keşfi → {base}")
        run(f"ffuf -u {base}/FUZZ -w {wl} -mc 200,201,204,301,401,403 "
            f"-t 40 -s -o {of} -of csv", timeout=1200, log=self.log,
            label="ffuf-api", retries=0)
        ctx.artifact("api", "API fuzzing", of, base)

    def _nuclei_api(self, api_urls):
        ctx = self.ctx
        if not tool_exists("nuclei") or not api_urls:
            return
        infile = ctx.d("03_api", "nuclei_api_input.txt")
        write_lines(infile, api_urls[:2000])
        of = ctx.d("03_api", "nuclei_api.jsonl")
        hlp = tool_help("nuclei")
        jflag = "-jsonl" if "-jsonl" in hlp else "-json"
        info("nuclei API/exposure taraması")
        run(f"nuclei -l {infile} -tags exposure,token,api -silent -no-color "
            f"{jflag} -o {of}", timeout=2400, log=self.log, label="nuclei-api", retries=0)
        ctx.artifact("api", "nuclei API", of, ctx.host)
        for ln in read_text(of).splitlines():
            try:
                r = json.loads(ln)
            except Exception:
                continue
            inf = r.get("info", {})
            ctx.finding(title=f"[nuclei-api] {inf.get('name','bulgu')}",
                        severity=(inf.get("severity") or "info").lower(),
                        phase="api", category="api",
                        target=r.get("matched-at") or r.get("host", ""),
                        description=inf.get("description", "")[:400], tool="nuclei")
