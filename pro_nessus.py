#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  Octoscan — Nessus Import (pro_nessus)                                ║
# ║  .nessus XML / CSV bulgularını Finding'e dönüştürür (PRD §3.1).            ║
# ╚══════════════════════════════════════════════════════════════════════════╝
"""
Nessus çıktısını içe aktarır; bulgular korelasyon motoruna girer (aynı CVE'yi
nmap/nuclei de bulduysa birleşir → CONFIRMED). Nessus bulguları dış-araç
raporudur: status=POTENTIAL, source=nessus; kendi doğrulamamız değildir.
"""

import csv
import re
from pathlib import Path

from pro_core import Finding, cvss_to_severity, info, warn

_NESSUS_SEV = {"4": "critical", "3": "high", "2": "medium", "1": "low", "0": "info"}


def _mk(host, port, proto, name, sev, cve, cwe, cvss, desc, solution, plugin=""):
    tgt = f"{host}:{port}" if port and port != "0" else host
    f = Finding(
        title=f"[Nessus] {name}".strip(),
        severity=sev or (cvss_to_severity(cvss) if cvss else "info"),
        phase="network", category="nessus",
        target=tgt, description=(desc or "")[:600],
        evidence=(f"Plugin {plugin}" if plugin else "") +
                 (f" · proto {proto}" if proto else ""),
        tool="nessus", cve=(cve or "").upper(), cvss=cvss or 0.0,
        cwe=(f"CWE-{cwe}" if cwe and not str(cwe).upper().startswith("CWE") else (cwe or "")),
        remediation=(solution or "")[:500],
        status="POTENTIAL", confidence="medium")
    f.sources = ["nessus"]
    return f


def parse_nessus_xml(path) -> list:
    import xml.etree.ElementTree as ET
    try:
        tree = ET.parse(str(path))
    except Exception as e:
        warn(f"Nessus XML ayrıştırılamadı: {e}")
        return []
    root = tree.getroot()
    out = []
    for rh in root.iter("ReportHost"):
        host = rh.get("name", "")
        # HostProperties içinden host-ip (varsa)
        for tag in rh.iter("tag"):
            if tag.get("name") == "host-ip" and tag.text:
                host = tag.text.strip() or host
                break
        for item in rh.iter("ReportItem"):
            sev = _NESSUS_SEV.get(item.get("severity", "0"), "info")
            if item.get("severity", "0") == "0":
                continue  # bilgi amaçlı Nessus kayıtlarını atla (gürültü)
            def _t(tag):
                e = item.find(tag)
                return (e.text or "").strip() if e is not None and e.text else ""
            cvss = 0.0
            for tag in ("cvss3_base_score", "cvss_base_score"):
                v = _t(tag)
                if v:
                    try:
                        cvss = float(v); break
                    except ValueError:
                        pass
            out.append(_mk(
                host=host, port=item.get("port", "0"), proto=item.get("protocol", ""),
                name=item.get("pluginName", "Nessus bulgusu"), sev=sev,
                cve=_t("cve"), cwe=_t("cwe"), cvss=cvss,
                desc=_t("description") or _t("synopsis"), solution=_t("solution"),
                plugin=item.get("pluginID", "")))
    return out


def parse_nessus_csv(path) -> list:
    out = []
    try:
        with open(path, newline="", encoding="utf-8", errors="replace") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                risk = (row.get("Risk") or "").strip().lower()
                if risk in ("", "none"):
                    continue
                sev = {"critical": "critical", "high": "high", "medium": "medium",
                       "low": "low"}.get(risk, "info")
                cvss = 0.0
                for col in ("CVSS v3.0 Base Score", "CVSS V3 Base Score",
                            "CVSS", "CVSS Base Score"):
                    if row.get(col):
                        try:
                            cvss = float(row[col]); break
                        except ValueError:
                            pass
                out.append(_mk(
                    host=row.get("Host", "") or row.get("IP Address", ""),
                    port=row.get("Port", "0"), proto=row.get("Protocol", ""),
                    name=row.get("Name", "Nessus bulgusu"), sev=sev,
                    cve=row.get("CVE", ""), cwe=row.get("CWE", ""), cvss=cvss,
                    desc=row.get("Description", "") or row.get("Synopsis", ""),
                    solution=row.get("Solution", ""),
                    plugin=row.get("Plugin ID", "") or row.get("Plugin", "")))
    except Exception as e:
        warn(f"Nessus CSV ayrıştırılamadı: {e}")
    return out


def import_nessus(path) -> list:
    """Uzantıya göre XML veya CSV ayrıştırır; Finding listesi döndürür."""
    p = Path(path)
    if not p.exists():
        warn(f"Nessus dosyası bulunamadı: {p}")
        return []
    if p.suffix.lower() == ".csv":
        findings = parse_nessus_csv(p)
    else:
        findings = parse_nessus_xml(p)
    info(f"Nessus import: {len(findings)} bulgu ({p.name})")
    return findings
