#!/usr/bin/env python3
# Octoscan — P3 (External/Internal/Segment/OSINT + Inventory + Nessus) testleri
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pro_inventory import AssetInventory, _canon
from pro_nessus import parse_nessus_xml, parse_nessus_csv, import_nessus
from pro_methodologies import classify_segment, email_spoofability
from pro_validation import correlate


# ── Asset Inventory ───────────────────────────────────────────────────────────
def test_inventory_dedup_and_canon():
    inv = AssetInventory()
    inv.add("domain", "WWW.Example.com.", source="a")
    inv.add("domain", "www.example.com", source="b")   # aynı → dedup
    assert len(inv.get("domain")) == 1
    a = inv.find("domain", "www.example.com")
    assert a.sources == {"a", "b"}                      # provenance birleşir


def test_inventory_relations():
    inv = AssetInventory()
    d, i = inv.add_related("domain", "x.com", "ip", "1.2.3.4", source="dns")
    assert i.key in d.related and d.key in i.related
    assert inv.counts() == {"domain": 1, "ip": 1}


def test_inventory_canon_url():
    assert _canon("url", "HTTPS://X.com:443/a/") == "https://x.com:443/a"
    assert _canon("domain", "*.Foo.COM.") == "foo.com"


# ── Nessus import ─────────────────────────────────────────────────────────────
NESSUS_XML = """<?xml version="1.0"?>
<NessusClientData_v2><Report name="t"><ReportHost name="10.0.0.5">
<HostProperties><tag name="host-ip">10.0.0.5</tag></HostProperties>
<ReportItem port="445" svc_name="cifs" protocol="tcp" severity="4"
 pluginID="12345" pluginName="MS17-010">
<description>EternalBlue</description><solution>Patch</solution>
<cvss3_base_score>9.8</cvss3_base_score><cve>CVE-2017-0144</cve><cwe>94</cwe>
</ReportItem>
<ReportItem port="0" protocol="tcp" severity="0" pluginID="1" pluginName="Info">
<description>bilgi</description></ReportItem>
</ReportHost></Report></NessusClientData_v2>"""


def test_parse_nessus_xml():
    d = Path(tempfile.mkdtemp())
    p = d / "scan.nessus"
    p.write_text(NESSUS_XML, encoding="utf-8")
    findings = parse_nessus_xml(p)
    assert len(findings) == 1                          # severity 0 atlandı
    f = findings[0]
    assert f.cve == "CVE-2017-0144" and f.cvss == 9.8
    assert f.severity == "critical" and f.tool == "nessus"
    assert f.cwe == "CWE-94" and f.sources == ["nessus"]


def test_parse_nessus_csv():
    d = Path(tempfile.mkdtemp())
    p = d / "scan.csv"
    p.write_text("Plugin ID,CVE,CVSS,Risk,Host,Protocol,Port,Name,Description,Solution\n"
                 "12345,CVE-2021-1,7.5,High,10.0.0.9,tcp,443,SSL Bug,desc,fix\n"
                 "1,,,None,10.0.0.9,tcp,80,Info,x,y\n", encoding="utf-8")
    findings = parse_nessus_csv(p)
    assert len(findings) == 1 and findings[0].severity == "high"
    assert findings[0].cve == "CVE-2021-1"


def test_nessus_correlates_with_nmap():
    # Nessus + nmap aynı CVE/host → korelasyonda birleşmeli
    from pro_core import Finding
    nmap_f = Finding(title="CVE-2017-0144", cve="CVE-2017-0144", severity="critical",
                     target="10.0.0.5:445", tool="nmap-nse")
    d = Path(tempfile.mkdtemp()); p = d / "s.nessus"
    p.write_text(NESSUS_XML, encoding="utf-8")
    nessus_f = import_nessus(p)
    merged, n = correlate([nmap_f] + nessus_f)
    assert n == 1 and len(merged) == 1
    assert set(merged[0].sources) >= {"nmap-nse", "nessus"}


# ── Segmentasyon sınıflandırma ────────────────────────────────────────────────
def test_classify_segment():
    assert classify_segment("open", "denied") == ("VIOLATION", "high")
    assert classify_segment("filtered", "denied")[0] == "UNCERTAIN"
    assert classify_segment("open", "allowed") == ("OK", "info")
    assert classify_segment("open", "")[0] == "UNCERTAIN"       # beklenti yok
    assert classify_segment("open|filtered", "denied")[0] == "UNCERTAIN"


# ── E-posta spoofability (SPF/DMARC hizalama) ────────────────────────────────
def test_spoofability_no_records():
    out = email_spoofability("", "", "x.com")
    cats = [f.category for f in out]
    assert "spf" in cats and "dmarc" in cats
    assert all(f.severity == "high" for f in out)


def test_spoofability_weak_spf_and_dmarc_none():
    spf = "v=spf1 include:_spf.google.com ~all"
    dmarc = "v=DMARC1; p=none; rua=mailto:x@x.com"
    out = email_spoofability(spf, dmarc, "x.com")
    titles = " ".join(f.title for f in out)
    assert "softfail" in titles
    assert "p=none" in titles or "gözlem" in titles


def test_spoofability_strong_no_findings():
    spf = "v=spf1 -all"
    dmarc = "v=DMARC1; p=reject; pct=100"
    out = email_spoofability(spf, dmarc, "x.com")
    assert out == []     # güçlü politika → bulgu yok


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
