#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  Octoscan — Doctor (pro_doctor)                                       ║
# ║  Araç varlığı / sürüm / çalışabilirlik raporu (PRD §6).                    ║
# ╚══════════════════════════════════════════════════════════════════════════╝
"""
`octoscan.py --doctor`: her aracın kurulu olup olmadığını, sürümünü ve hangi
segmentte kullanıldığını ayrı ayrı raporlar. Eksik araçlar açıkça gösterilir —
tarama sırasında bunlar NOT_TESTED üretir (asla NOT_VULNERABLE).
"""

import re
import shutil
import subprocess

from pro_core import C

# Segment → araç listesi (fazlarda fiilen kullanılan tüm araçlar)
TOOLS_BY_SEGMENT = {
    "core": ["python3", "nmap", "dig", "whois", "curl"],
    "external": ["naabu", "masscan", "searchsploit", "enum4linux-ng", "smbmap",
                 "snmpwalk", "onesixtyone", "ssh-audit", "sslscan", "testssl.sh",
                 "ike-scan", "showmount", "amass", "dnsx"],
    "internal": ["netexec", "crackmapexec", "responder", "arp-scan", "kerbrute",
                 "ldapdomaindump", "bloodhound-python", "certipy", "ldapsearch"],
    "web": ["httpx", "subfinder", "assetfinder", "nuclei", "feroxbuster", "ffuf",
            "gobuster", "katana", "gau", "waybackurls", "wafw00f", "wpscan",
            "subzy", "gowitness", "arjun", "zap-baseline.py"],
    "api": ["schemathesis"],
    "intrusive": ["dalfox", "sqlmap"],
    "osint": ["theHarvester", "dnstwist", "trufflehog"],
}

# Beklenen minimum sürümler (opsiyonel bilgi; eksikse yalnızca uyarı)
_MIN_VERSIONS = {"nuclei": "3.0", "httpx": "1.3", "naabu": "2.1"}


def _version(binary: str) -> str:
    for flag in ("-version", "--version", "-V", "version"):
        try:
            r = subprocess.run([binary, flag], capture_output=True, text=True, timeout=8)
            out = (r.stdout or "") + (r.stderr or "")
            m = re.search(r"\b(\d+\.\d+(?:\.\d+)?)\b", out)
            if m:
                return m.group(1)
        except Exception:
            continue
    return ""


def doctor_report() -> list:
    """Her araç için {segment, tool, available, version, path} listesi döndürür."""
    rows = []
    for seg, tools in TOOLS_BY_SEGMENT.items():
        for t in tools:
            path = shutil.which(t) or ""
            rows.append({
                "segment": seg, "tool": t, "available": bool(path),
                "version": _version(t) if path else "", "path": path,
            })
    return rows


def _ver_warn(tool, ver) -> str:
    minv = _MIN_VERSIONS.get(tool)
    if not minv or not ver:
        return ""
    try:
        cur = tuple(int(x) for x in ver.split(".")[:2])
        need = tuple(int(x) for x in minv.split(".")[:2])
        return f" (eski! >= {minv} önerilir)" if cur < need else ""
    except Exception:
        return ""


def print_doctor():
    rows = doctor_report()
    print(f"\n{C.CYAN}{C.BOLD}  Octoscan — Doctor (araç sağlık kontrolü){C.RESET}")
    print(f"  {C.DIM}{'─'*62}{C.RESET}")
    total = ok_count = 0
    by_seg = {}
    for r in rows:
        by_seg.setdefault(r["segment"], []).append(r)
    for seg, items in by_seg.items():
        avail = sum(1 for i in items if i["available"])
        print(f"\n  {C.BOLD}{seg.upper()}{C.RESET}  "
              f"{C.DIM}({avail}/{len(items)}){C.RESET}")
        for i in items:
            total += 1
            if i["available"]:
                ok_count += 1
                vw = _ver_warn(i["tool"], i["version"])
                vcol = C.YELLOW if vw else C.DIM
                print(f"   {C.GREEN}✓{C.RESET} {i['tool']:<22}"
                      f"{vcol}{i['version'] or '?'}{vw}{C.RESET}")
            else:
                print(f"   {C.RED}✗{C.RESET} {i['tool']:<22}{C.DIM}(yok){C.RESET}")
    print(f"\n  {C.DIM}{'─'*62}{C.RESET}")
    miss = total - ok_count
    col = C.GREEN if miss == 0 else C.YELLOW
    print(f"  {col}Hazır: {ok_count}/{total}  ·  Eksik: {miss}{C.RESET}")
    if miss:
        print(f"  {C.DIM}Eksikleri kurmak için: sudo bash install.sh{C.RESET}")
        print(f"  {C.DIM}Eksik araçlar tarama sırasında NOT_TESTED üretir "
              f"(zafiyet yokluğu DEĞİL).{C.RESET}")
    print()
    return rows
