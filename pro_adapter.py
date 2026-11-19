#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  Octoscan — Tool Adapter Layer (pro_adapter)                          ║
# ║  Her araç için ortak sözleşme + güvenli argv çağrısı + NOT_TESTED akışı.  ║
# ╚══════════════════════════════════════════════════════════════════════════╝
"""
ToolAdapter sözleşmesi (PRD §2/§6):
  probe_available · version · supported_targets · risk_level ·
  build_argv (shell YOK, argüman dizisi) · parse_output · normalize_findings ·
  health_check

Önemli kural (PRD §2): araç kurulu değilse sonuç **NOT_TESTED**'tir — hiçbir koşulda
NOT_VULNERABLE değildir. Profil, adımın risk seviyesine izin vermiyorsa **SKIPPED**.
"""

import shutil
import subprocess

import pro_core
from pro_core import (
    run, StepState, RunProfile, Finding, mask_secrets, VERBOSE, sub, warn,
)


# ── Araç yok → NOT_TESTED bulgusu (kapsam boşluğu, zafiyet DEĞİL) ─────────────
def not_tested_finding(tool: str, phase: str, check: str, target: str = "") -> Finding:
    return Finding(
        title=f"[NOT_TESTED] {check} — '{tool}' kurulu değil",
        severity="info", phase=phase, category="coverage", target=target,
        description=f"'{tool}' aracı bulunamadığı için '{check}' kontrolü "
                    f"ÇALIŞTIRILAMADI. Bu bir zafiyet yokluğu anlamına GELMEZ "
                    f"(NOT_TESTED). Kurmak için: sudo bash install.sh",
        tool=tool, step_state=StepState.NOT_TESTED, status="INCONCLUSIVE",
        confidence="low", manual_review_required=False)


def register_coverage_gaps(store, needed: dict, phase: str, target: str = ""):
    """needed: {araç_adı: 'kontrol açıklaması'} — kurulu olmayanlar için
    store'a NOT_TESTED bulgusu ekler. PRD kabul kriteri: eksik araç = NOT_TESTED."""
    added = 0
    for tool, check in needed.items():
        if shutil.which(tool) is None and not pro_core.DRY_RUN:
            store.add(not_tested_finding(tool, phase, check, target))
            added += 1
    return added


# ── Adapter taban sınıfı ─────────────────────────────────────────────────────
class ToolAdapter:
    name = ""                       # birincil binary adı
    aliases = ()                    # alternatifler (netexec/nxc/crackmapexec)
    risk_level = RunProfile.SAFE_ACTIVE
    supported_targets = ("ip", "domain", "url", "cidr")
    version_flag = "-version"       # sürüm bayrağı (alt sınıf değiştirebilir)

    _bin_cache = {}
    _ver_cache = {}

    # ── Varlık / sürüm ────────────────────────────────────────────────────
    def resolve_binary(self) -> str:
        if pro_core.DRY_RUN:
            return self.name or (self.aliases[0] if self.aliases else "")
        key = self.name or self.__class__.__name__
        if key in self._bin_cache:
            return self._bin_cache[key]
        for cand in (self.name, *self.aliases):
            if cand and shutil.which(cand):
                self._bin_cache[key] = cand
                return cand
        self._bin_cache[key] = ""
        return ""

    def probe_available(self) -> bool:
        if pro_core.DRY_RUN:
            return True
        return bool(self.resolve_binary())

    def version(self) -> str:
        b = self.resolve_binary()
        if not b:
            return ""
        if b in self._ver_cache:
            return self._ver_cache[b]
        ver = ""
        for flag in (self.version_flag, "--version", "-V", "version"):
            try:
                r = subprocess.run([b, flag], capture_output=True, text=True, timeout=10)
                out = (r.stdout or "") + (r.stderr or "")
                import re
                m = re.search(r"\b(\d+\.\d+(?:\.\d+)?)\b", out)
                if m:
                    ver = m.group(1)
                    break
            except Exception:
                continue
        self._ver_cache[b] = ver
        return ver

    def supports(self, target_type: str) -> bool:
        return target_type in self.supported_targets

    def health_check(self) -> dict:
        return {"tool": self.name, "binary": self.resolve_binary(),
                "available": self.probe_available(), "version": self.version(),
                "risk_level": self.risk_level}

    # ── Komut üretimi (alt sınıf override eder) ────────────────────────────
    def build_argv(self, **kw) -> list:
        raise NotImplementedError

    def parse_output(self, text: str, **kw) -> dict:
        return {"raw": text}

    def normalize_findings(self, parsed: dict, **kw) -> list:
        return []

    # ── Çalıştırma — güvenli argv, profil & varlık denetimli ───────────────
    def run(self, out_file=None, timeout=300, log=None, label=None,
            profile=RunProfile.SAFE_ACTIVE, store=None, phase="network",
            target="", check=None, **kw) -> dict:
        label = label or self.name
        check = check or self.name
        result = {"tool": self.name, "state": StepState.PENDING, "stdout": "",
                  "out_file": str(out_file) if out_file else "", "argv": [],
                  "version": "", "available": False}

        # 1) Varlık → NOT_TESTED
        if not self.probe_available():
            result["state"] = StepState.NOT_TESTED
            if store is not None:
                store.add(not_tested_finding(self.name, phase, check, target))
            sub(f"{self.name} yok → NOT_TESTED ({check})")
            return result
        result["available"] = True
        result["version"] = self.version()

        # 2) Profil izni → SKIPPED
        if not RunProfile.allows(profile, self.risk_level):
            result["state"] = StepState.SKIPPED
            sub(f"{self.name} atlandı — profil '{profile}' < gerekli '{self.risk_level}'")
            return result

        # 3) Çalıştır (argv → shell=False)
        argv = self.build_argv(out_file=out_file, target=target, **kw)
        # binary adını çözülen gerçek binary ile değiştir (alias)
        if argv and argv[0] in (self.name, *self.aliases):
            argv[0] = self.resolve_binary()
        result["argv"] = argv
        result["state"] = StepState.RUNNING
        if log:
            log.info(f"[adapter:{self.name} v{result['version']}] "
                     f"{mask_secrets(' '.join(map(str, argv)))}")
        ok, txt = run(argv, out_file=out_file, timeout=timeout, log=log, label=label)
        result["stdout"] = txt
        result["state"] = StepState.COMPLETED if ok else StepState.INCONCLUSIVE
        return result


# ══════════════════════════════════════════════════════════════════════════════
# Referans adapterler (P1+ refactor'da fazlar bunları kullanacak)
# ══════════════════════════════════════════════════════════════════════════════
class NmapAdapter(ToolAdapter):
    name = "nmap"
    risk_level = RunProfile.SAFE_ACTIVE
    supported_targets = ("ip", "domain", "cidr")
    version_flag = "--version"

    def build_argv(self, target="", ports="", scripts="", flags=None,
                   out_file=None, oxml=None, **kw) -> list:
        argv = ["nmap", "-Pn", "-T4"]
        if flags:
            argv += list(flags)
        if ports:
            argv += ["-p", str(ports)]
        if scripts:
            argv += ["--script", scripts]
        if target:
            argv.append(str(target))
        if out_file:
            argv += ["-oN", str(out_file)]
        if oxml:
            argv += ["-oX", str(oxml)]
        return argv


class NucleiAdapter(ToolAdapter):
    name = "nuclei"
    risk_level = RunProfile.SAFE_ACTIVE
    supported_targets = ("url", "domain", "ip")
    version_flag = "-version"

    def build_argv(self, list_file="", severity="info,low,medium,high,critical",
                   rate_limit=150, out_file=None, tags="", jsonl=True, **kw) -> list:
        argv = ["nuclei", "-silent", "-no-color"]
        if list_file:
            argv += ["-l", str(list_file)]
        if severity:
            argv += ["-severity", severity]
        if tags:
            argv += ["-tags", tags]
        if rate_limit:
            argv += ["-rate-limit", str(rate_limit)]
        argv += ["-jsonl"] if jsonl else ["-json"]
        if out_file:
            argv += ["-o", str(out_file)]
        return argv

    def parse_output(self, text: str, **kw) -> dict:
        import json
        rows = []
        for ln in (text or "").splitlines():
            try:
                rows.append(json.loads(ln))
            except Exception:
                continue
        return {"rows": rows}


class ZapAdapter(ToolAdapter):
    """OWASP ZAP baseline taraması (pasif + düşük etkili). Tam aktif tarama ayrıdır."""
    name = "zap-baseline.py"
    aliases = ("zap-baseline", "zaproxy")
    risk_level = RunProfile.SAFE_ACTIVE
    supported_targets = ("url", "domain")
    version_flag = "-h"

    def build_argv(self, target="", out_file=None, minutes=3, ajax=False, **kw) -> list:
        argv = [self.name, "-t", str(target), "-m", str(minutes)]
        if ajax:
            argv.append("-j")
        if out_file:
            argv += ["-J", str(out_file)]   # JSON rapor
        return argv

    def parse_output(self, text="", out_file=None, **kw) -> dict:
        import json as _j
        data = {}
        if out_file:
            try:
                data = _j.loads(open(out_file, encoding="utf-8").read())
            except Exception:
                data = {}
        alerts = []
        for site in (data.get("site") or []):
            for a in (site.get("alerts") or []):
                alerts.append({
                    "name": a.get("name" or a.get("alert", "")),
                    "risk": (a.get("riskdesc", "") or "").split(" ")[0].lower(),
                    "desc": a.get("desc", ""), "cwe": a.get("cweid", ""),
                    "url": (a.get("instances") or [{}])[0].get("uri", ""),
                })
        return {"alerts": alerts}

    def normalize_findings(self, parsed, phase="web", **kw) -> list:
        risk_sev = {"high": "high", "medium": "medium", "low": "low",
                    "informational": "info", "info": "info"}
        out = []
        for a in parsed.get("alerts", []):
            out.append(Finding(
                title=f"[ZAP] {a['name']}", severity=risk_sev.get(a["risk"], "info"),
                phase=phase, category="zap", target=a.get("url", ""),
                description=re.sub(r"<[^>]+>", "", a.get("desc", ""))[:500],
                cwe=(f"CWE-{a['cwe']}" if a.get("cwe") else ""),
                tool="zap", status="POTENTIAL", confidence="medium"))
        return out


class SchemathesisAdapter(ToolAdapter):
    """OpenAPI/GraphQL şema tabanlı API testi (safe-active)."""
    name = "schemathesis"
    aliases = ("st",)
    risk_level = RunProfile.SAFE_ACTIVE
    supported_targets = ("url",)
    version_flag = "--version"

    def build_argv(self, schema="", base_url="", out_file=None, checks="all", **kw) -> list:
        argv = [self.name, "run", str(schema), "--checks", checks]
        if base_url:
            argv += ["--base-url", str(base_url)]
        argv += ["--hypothesis-max-examples", "20"]  # sınırlı — güvenli
        return argv

    def parse_output(self, text="", **kw) -> dict:
        fails = []
        for ln in (text or "").splitlines():
            if re.search(r"\bFAILED\b|\[FAIL\]|assert", ln) and "test" not in ln.lower():
                fails.append(ln.strip()[:200])
        return {"failures": fails}


class ArjunAdapter(ToolAdapter):
    """Gizli HTTP parametre keşfi (safe-active)."""
    name = "arjun"
    risk_level = RunProfile.SAFE_ACTIVE
    supported_targets = ("url",)
    version_flag = "--help"

    def build_argv(self, target="", out_file=None, **kw) -> list:
        argv = [self.name, "-u", str(target)]
        if out_file:
            argv += ["-oJ", str(out_file)]
        return argv

    def parse_output(self, text="", out_file=None, **kw) -> dict:
        import json as _j
        params = []
        if out_file:
            try:
                d = _j.loads(open(out_file, encoding="utf-8").read())
                for v in d.values() if isinstance(d, dict) else []:
                    if isinstance(v, dict):
                        params += v.get("params", [])
            except Exception:
                pass
        return {"params": params}


class DalfoxAdapter(ToolAdapter):
    """Aktif XSS testi — GİRİŞKEN (üretim etkisi olası, opt-in)."""
    name = "dalfox"
    risk_level = RunProfile.INTRUSIVE
    supported_targets = ("url",)
    version_flag = "version"

    def build_argv(self, target="", out_file=None, **kw) -> list:
        argv = [self.name, "url", str(target), "--format", "json", "--silence"]
        if out_file:
            argv += ["-o", str(out_file)]
        return argv


class SqlmapAdapter(ToolAdapter):
    """SQLi tespiti — GİRİŞKEN, yalnızca seçili parametre + güvenli mod (opt-in)."""
    name = "sqlmap"
    risk_level = RunProfile.INTRUSIVE
    supported_targets = ("url",)
    version_flag = "--version"

    def build_argv(self, target="", out_file=None, level=1, risk=1, **kw) -> list:
        # Yalnız TESPİT: --batch, düşük level/risk, --technique BEUST, dump YOK
        return [self.name, "-u", str(target), "--batch", f"--level={level}",
                f"--risk={risk}", "--technique=BEUST", "--smart",
                "--answers=follow=Y", "--flush-session"]


class AmassAdapter(ToolAdapter):
    """Subdomain enumeration — pasif mod (safe-active; passive profilde de uygun)."""
    name = "amass"
    risk_level = RunProfile.PASSIVE
    supported_targets = ("domain",)
    version_flag = "-version"

    def build_argv(self, target="", out_file=None, passive=True, **kw) -> list:
        argv = ["amass", "enum", "-nocolor", "-d", str(target)]  # -silent yok (geçersiz)
        if passive:
            argv.append("-passive")
        if out_file:
            argv += ["-o", str(out_file)]
        return argv


class DnsxAdapter(ToolAdapter):
    """DNS çözümleme / doğrulama (safe-active)."""
    name = "dnsx"
    risk_level = RunProfile.SAFE_ACTIVE
    supported_targets = ("domain",)
    version_flag = "-version"

    def build_argv(self, list_file="", out_file=None, **kw) -> list:
        argv = ["dnsx", "-silent", "-a", "-resp"]
        if list_file:
            argv += ["-l", str(list_file)]
        if out_file:
            argv += ["-o", str(out_file)]
        return argv


class CertipyAdapter(ToolAdapter):
    """AD CS yanlış yapılandırma incelemesi (authenticated; onaylı iç ağ)."""
    name = "certipy"
    aliases = ("certipy-ad",)
    risk_level = RunProfile.AUTHENTICATED
    supported_targets = ("ip", "domain")
    version_flag = "-version"

    def build_argv(self, target="", domain="", username="", password="",
                   out_file=None, **kw) -> list:
        argv = ["certipy", "find", "-dc-ip", str(target), "-vulnerable"]
        if username and domain:
            argv += ["-u", f"{username}@{domain}", "-p", str(password)]
        return argv


# Kayıt defteri — doctor/health-check için
ADAPTERS = {
    "nmap": NmapAdapter(),
    "nuclei": NucleiAdapter(),
    "zap": ZapAdapter(),
    "schemathesis": SchemathesisAdapter(),
    "arjun": ArjunAdapter(),
    "dalfox": DalfoxAdapter(),
    "sqlmap": SqlmapAdapter(),
    "amass": AmassAdapter(),
    "dnsx": DnsxAdapter(),
    "certipy": CertipyAdapter(),
}


def health_report(adapters=None) -> list:
    """Tüm adapterler için {tool, available, version, risk_level} listesi (doctor)."""
    adapters = adapters or ADAPTERS
    return [a.health_check() for a in adapters.values()]
