#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  Octoscan — Rapor Üreticisi (pro_report)                              ║
# ║  Bulgu-güdümlü: HTML dashboard + Markdown + JSON                            ║
# ╚══════════════════════════════════════════════════════════════════════════╝
"""
FindingStore + ScanContext'ten üç format üretir:
  * findings.json  — makine-okunur tam döküm
  * report.md      — yönetici özeti + bulgu tabloları
  * report.html    — filtrelenebilir, tema destekli interaktif dashboard

Hiçbir harici kütüphane gerektirmez (saf stdlib + inline CSS/JS).
"""

import json
import html
from pathlib import Path
from datetime import datetime

from pro_core import SEVERITY_ORDER, SEVERITY_COLOR, mask_secrets


def _e(s) -> str:
    return html.escape(str(s if s is not None else ""), quote=True)


def _md(s) -> str:
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ").strip()


# ════════════════════════════════════════════════════════════════════════════
# JSON
# ════════════════════════════════════════════════════════════════════════════
def build_json(outdir, meta: dict, store, ctx=None) -> Path:
    out = Path(outdir) / "findings.json"
    data = {
        "meta": meta,
        "summary": {
            "counts": store.counts(),
            "risk_score": store.risk_score(),
            "total": len(store),
        },
        "findings": [f.to_dict() for f in store.items],
        "artifacts": (ctx.state.get("artifacts", []) if ctx else []),
        "state": {
            "open_ports": (ctx.state.get("open_ports", []) if ctx else []),
            "alive_urls": (ctx.state.get("alive_urls", []) if ctx else []),
            "subdomains_count": (len(ctx.state.get("subdomains", [])) if ctx else 0),
            "urls_count": (len(ctx.state.get("discovered_urls", [])) if ctx else 0),
        },
    }
    out.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str),
                   encoding="utf-8")
    return out


# ════════════════════════════════════════════════════════════════════════════
# Markdown
# ════════════════════════════════════════════════════════════════════════════
def build_markdown(outdir, meta: dict, store, ctx=None) -> Path:
    out = Path(outdir) / "report.md"
    c = store.counts()
    L = []
    L.append(f"# Octoscan Raporu — {meta.get('target','')}")
    L.append("")
    L.append(f"- **Hedef:** {meta.get('target','')}")
    L.append(f"- **Tarih:** {meta.get('timestamp','')}")
    L.append(f"- **Fazlar:** {', '.join(meta.get('phases', []))}")
    L.append(f"- **Mod/Profil:** {meta.get('mode','-')} / {meta.get('profile','-')}")
    L.append(f"- **Süre:** {meta.get('duration','?')}")
    L.append(f"- **Risk Puanı:** {store.risk_score()}/100")
    _val = meta.get("validation", {}) or {}
    if _val:
        L.append(f"- **Doğrulama:** CONFIRMED={_val.get('confirmed',0)} · "
                 f"manuel kuyruk={_val.get('manual_review',0)} · "
                 f"korelasyon={_val.get('correlated_groups',0)} · "
                 f"REMEDIATED={_val.get('remediated',0)}")
    L.append("")

    L.append("## Yönetici Özeti")
    L.append("")
    L.append("| Önem | Adet |")
    L.append("|---|---|")
    for s in SEVERITY_ORDER:
        L.append(f"| {s.upper()} | {c.get(s,0)} |")
    L.append(f"| **Toplam** | **{len(store)}** |")
    L.append("")

    # Bulgular (önem sırasına göre)
    L.append("## Bulgular")
    L.append("")
    if not len(store):
        L.append("_Hiç bulgu kaydedilmedi._")
    for s in SEVERITY_ORDER:
        items = [f for f in store.items if f.severity == s]
        if not items:
            continue
        L.append(f"### {s.upper()} ({len(items)})")
        L.append("")
        for f in items:
            L.append(f"#### {_md(f.title)}")
            L.append("")
            L.append(f"- **Durum:** {getattr(f,'status','-')}  |  "
                     f"**Güven:** {getattr(f,'confidence','-')}  |  "
                     f"**Retest:** {getattr(f,'retest_status','-')}"
                     + ("  |  ⚑ **manuel doğrulama gerekli**"
                        if getattr(f, 'manual_review_required', False) else ""))
            _src = getattr(f, "sources", []) or []
            if len(_src) > 1:
                L.append(f"- **Kaynaklar (korelasyon):** {', '.join(_src)}")
            L.append(f"- **Faz:** {f.phase}  |  **Kategori:** {f.category or '-'}  "
                     f"|  **Araç:** {f.tool or '-'}")
            L.append(f"- **Hedef:** `{_md(f.target)}`")
            if f.cve:
                L.append(f"- **CVE:** {f.cve}" + (f"  (skor: {f.cvss})" if f.cvss else ""))
            if getattr(f, "cwe", ""):
                L.append(f"- **CWE:** {f.cwe}")
            if f.description:
                L.append(f"- **Açıklama:** {_md(f.description)}")
            if f.evidence:
                ev = mask_secrets(f.evidence).strip()
                L.append("")
                L.append("  ```")
                for ln in ev.splitlines()[:20]:
                    L.append("  " + ln)
                L.append("  ```")
            if f.remediation:
                L.append(f"- **Çözüm:** {_md(f.remediation)}")
            if f.references:
                L.append(f"- **Kaynaklar:** {', '.join(f.references)}")
            L.append("")

    # Açık portlar tablosu
    if ctx and ctx.state.get("open_ports"):
        L.append("## Açık Portlar")
        L.append("")
        L.append("| Port | Proto | Servis | Sürüm |")
        L.append("|---|---|---|---|")
        for p in ctx.state["open_ports"]:
            L.append(f"| {p.get('port','')} | {p.get('proto','')} | "
                     f"{_md(p.get('service',''))} | {_md(p.get('version',''))} |")
        L.append("")

    # Artefaktlar
    if ctx and ctx.state.get("artifacts"):
        L.append("## Ham Çıktılar (Artifacts)")
        L.append("")
        for a in ctx.state["artifacts"]:
            L.append(f"- **{_md(a['label'])}** ({a['phase']}) → `{a['file']}`")
        L.append("")

    L.append("---")
    L.append("_Octoscan · Yalnızca yetkili hedeflerde kullanın._")
    out.write_text("\n".join(L), encoding="utf-8")
    return out


# ════════════════════════════════════════════════════════════════════════════
# HTML dashboard
# ════════════════════════════════════════════════════════════════════════════
def build_html(outdir, meta: dict, store, ctx=None) -> Path:
    out = Path(outdir) / "report.html"
    c = store.counts()
    risk = store.risk_score()
    target = meta.get("target", "")

    # Severity özet kartları
    cards = ""
    for s in SEVERITY_ORDER:
        cards += (
            f'<div class="card" style="--c:{SEVERITY_COLOR[s]}">'
            f'<div class="num">{c.get(s,0)}</div>'
            f'<div class="lbl">{s.upper()}</div></div>'
        )

    # Bulgu satırları
    rows = ""
    for i, f in enumerate(store.items):
        refs = "".join(f'<a href="{_e(r)}" target="_blank" rel="noopener">{_e(r)}</a><br>'
                       for r in (f.references or []))
        ev = _e(mask_secrets(f.evidence))[:4000]   # kanıtta sır maskeleme (PRD §5/§6)
        status = getattr(f, "status", "")
        conf = getattr(f, "confidence", "")
        nt = getattr(f, "step_state", "") == "NOT_TESTED"
        mrr = getattr(f, "manual_review_required", False)
        retest = getattr(f, "retest_status", "") or ""
        sources = getattr(f, "sources", []) or []
        st_badge = (f'<span class="stt" data-s="{_e(status)}">{_e(status)}</span>'
                    if status else "")
        cf_badge = (f'<span class="cf">güven: {_e(conf)}</span>' if conf else "")
        rt_badge = (f'<span class="rt" data-r="{_e(retest)}">{_e(retest)}</span>'
                    if retest and retest != "NOT_TESTED" else "")
        src_html = (f'<p><b>Kaynaklar (korelasyon):</b> {_e(", ".join(sources))}</p>'
                    if len(sources) > 1 else "")
        rows += f"""
<tr class="frow" data-sev="{_e(f.severity)}" data-phase="{_e(f.phase)}"
    data-status="{_e(status)}"
    data-search="{_e((f.title + ' ' + f.target + ' ' + f.category + ' ' + f.cve).lower())}">
  <td><span class="sev" style="background:{SEVERITY_COLOR[f.severity]}">{_e(f.severity.upper())}</span></td>
  <td class="ph">{_e(f.phase)}</td>
  <td class="title" onclick="tog({i})">
      <span class="caret" id="cr{i}">▸</span> {_e(f.title)}
      {f'<span class="cve">{_e(f.cve)}</span>' if f.cve else ''}
      {st_badge}{rt_badge}
  </td>
  <td class="tgt">{_e(f.target)}</td>
  <td class="tool">{_e(", ".join(sources)) if len(sources) > 1 else _e(f.tool)}</td>
</tr>
<tr class="detail" id="d{i}"><td colspan="5"><div class="dbox">
  <p>{st_badge} {cf_badge} {rt_badge}
    {'<span class="mrr">⚑ manuel doğrulama gerekli</span>' if mrr else ''}</p>
  {src_html}
  {f'<p><b>Açıklama:</b> {_e(f.description)}</p>' if f.description else ''}
  {f'<p><b>CVSS/Skor:</b> {_e(f.cvss)}{(" (v"+_e(f.cvss_version)+")") if getattr(f,"cvss_version","") else ""}</p>' if f.cvss else ''}
  {f'<p><b>CWE:</b> {_e(f.cwe)}</p>' if getattr(f,"cwe","") else ''}
  {f'<p><b>Kategori:</b> {_e(f.category)}</p>' if f.category else ''}
  {f'<div class="ev"><b>Kanıt:</b><pre>{ev}</pre></div>' if f.evidence else ''}
  {f'<p class="rem"><b>Çözüm:</b> {_e(f.remediation)}</p>' if f.remediation else ''}
  {f'<p class="refs"><b>Kaynaklar:</b><br>{refs}</p>' if refs else ''}
</div></td></tr>"""

    # Açık port tablosu
    ports_html = ""
    if ctx and ctx.state.get("open_ports"):
        pr = "".join(
            f"<tr><td>{_e(p.get('port'))}</td><td>{_e(p.get('proto'))}</td>"
            f"<td>{_e(p.get('service'))}</td><td>{_e(p.get('version'))}</td></tr>"
            for p in ctx.state["open_ports"])
        ports_html = f"""
<section class="panel"><h2>Açık Portlar ({len(ctx.state['open_ports'])})</h2>
<table class="mini"><thead><tr><th>Port</th><th>Proto</th><th>Servis</th>
<th>Sürüm</th></tr></thead><tbody>{pr}</tbody></table></section>"""

    # Tarama bütünlüğü uyarısı (P5) — eksik/kesilmişse görünür şerit
    comp = meta.get("completeness") or {}
    comp_html = ""
    if comp and not comp.get("complete", True):
        if comp.get("interrupted"):
            msg = "Tarama kullanıcı tarafından durduruldu — sonuçlar KISMİdir."
        else:
            fs = ", ".join(comp.get("failed_steps", [])) or "bilinmeyen adım"
            msg = f"Bazı adımlar başarısız oldu ({fs}) — rapor EKSİK olabilir."
        comp_html = (f'<div style="background:#7f1d1d;color:#fecaca;padding:12px 16px;'
                     f'border-radius:10px;margin:14px 0;font-weight:600">'
                     f'⚠ TARAMA EKSİK TAMAMLANDI — {_e(msg)} '
                     f'Bulgu YOKLUĞU, güvenli olduğu anlamına gelmez.</div>')

    # Asset inventory özeti (P3)
    inv = (meta.get("inventory") or {}).get("counts", {})
    inv_html = ""
    if inv:
        cells = "".join(f"<tr><td>{_e(k)}</td><td>{_e(v)}</td></tr>"
                        for k, v in sorted(inv.items()))
        inv_html = f"""
<section class="panel"><h2>Varlık Envanteri (Asset Inventory)</h2>
<table class="mini"><thead><tr><th>Tür</th><th>Adet</th></tr></thead>
<tbody>{cells}</tbody></table>
<p style="color:var(--mut);font-size:12px">Tam envanter: <code>inventory.json</code></p>
</section>"""

    # Artefakt listesi
    arts_html = ""
    if ctx and ctx.state.get("artifacts"):
        al = "".join(
            f"<li><span class='apill'>{_e(a['phase'])}</span> "
            f"<b>{_e(a['label'])}</b> <code>{_e(a['file'])}</code></li>"
            for a in ctx.state["artifacts"])
        arts_html = f"""
<section class="panel"><h2>Ham Çıktılar ({len(ctx.state['artifacts'])})</h2>
<ul class="arts">{al}</ul></section>"""

    # İstatistik şeridi
    val = meta.get("validation", {}) or {}
    stat = lambda v, l: f'<div class="st"><div class="sv">{v}</div><div class="sl">{l}</div></div>'
    stats = (
        stat(len(store), "Toplam Bulgu") +
        stat(f"{risk}/100", "Risk Puanı") +
        stat(val.get("confirmed", 0), "CONFIRMED") +
        stat(val.get("manual_review", 0), "Manuel Kuyruk") +
        stat(val.get("not_tested", 0), "NOT_TESTED") +
        stat(val.get("correlated_groups", 0), "Korelasyon") +
        stat(val.get("remediated", 0), "REMEDIATED") +
        stat(len(ctx.state.get("open_ports", [])) if ctx else 0, "Açık Port")
    )
    # Manuel-doğrulama kuyruğu (NOT_TESTED kapsam boşlukları hariç)
    mq = [f for f in store.items if getattr(f, "manual_review_required", False)
          and getattr(f, "step_state", "") != "NOT_TESTED"]
    mq_html = ""
    if mq:
        rowsq = "".join(
            f"<li><span class='apill'>{_e(f.phase)}</span> <b>{_e(f.title)}</b> "
            f"<code>{_e(f.target)}</code></li>" for f in mq[:100])
        mq_html = f"""
<section class="panel"><h2>⚑ Manuel Doğrulama Kuyruğu ({len(mq)})</h2>
<p style="color:var(--mut);font-size:13px">Bu bulgular otomatik KESİN doğrulanamaz
(yetki/iş-mantığı vb.) — insan incelemesi gerekir.</p>
<ul class="arts">{rowsq}</ul></section>"""

    risk_color = ("#dc2626" if risk >= 70 else "#ea580c" if risk >= 40
                  else "#d97706" if risk >= 15 else "#16a34a")

    doc = f"""<!doctype html>
<html lang="tr" data-theme="dark"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Octoscan — {_e(target)}</title>
<style>
:root {{
  --bg:#0b0f17; --bg2:#131a26; --card:#1a2231; --line:#263142;
  --fg:#e6edf6; --mut:#8b97a8; --accent:#3b82f6;
}}
:root[data-theme="light"] {{
  --bg:#f3f5f9; --bg2:#fff; --card:#fff; --line:#dbe2ec;
  --fg:#111827; --mut:#5b6472; --accent:#2563eb;
}}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--fg);
  font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif; }}
a {{ color:var(--accent); word-break:break-all; }}
header {{ background:linear-gradient(135deg,#0f172a,#1e293b); padding:22px 28px;
  border-bottom:1px solid var(--line); display:flex; align-items:center;
  justify-content:space-between; flex-wrap:wrap; gap:12px; }}
header h1 {{ margin:0; font-size:20px; letter-spacing:.5px; }}
header .sub {{ color:var(--mut); font-size:13px; margin-top:4px; }}
.badge-risk {{ display:flex; align-items:center; gap:10px; }}
.gauge {{ width:62px; height:62px; border-radius:50%;
  background:conic-gradient({risk_color} calc({risk}*1%),var(--line) 0);
  display:grid; place-items:center; }}
.gauge span {{ width:48px;height:48px;border-radius:50%;background:var(--bg2);
  display:grid;place-items:center;font-weight:700;font-size:15px; }}
.wrap {{ max-width:1200px; margin:0 auto; padding:20px 16px 60px; }}
.cards {{ display:grid; grid-template-columns:repeat(5,1fr); gap:10px; margin:18px 0; }}
.card {{ background:var(--card); border:1px solid var(--line); border-left:4px solid var(--c);
  border-radius:10px; padding:14px; }}
.card .num {{ font-size:28px; font-weight:800; color:var(--c); }}
.card .lbl {{ color:var(--mut); font-size:12px; letter-spacing:.6px; }}
.stats {{ display:grid; grid-template-columns:repeat(4,1fr); gap:10px; margin:14px 0 22px; }}
.st {{ background:var(--bg2); border:1px solid var(--line); border-radius:10px;
  padding:12px; text-align:center; }}
.st .sv {{ font-size:19px; font-weight:700; }}
.st .sl {{ color:var(--mut); font-size:11px; margin-top:2px; }}
.toolbar {{ display:flex; gap:8px; flex-wrap:wrap; align-items:center; margin:16px 0; }}
.toolbar input {{ flex:1; min-width:200px; padding:9px 12px; border-radius:8px;
  border:1px solid var(--line); background:var(--bg2); color:var(--fg); }}
.fbtn {{ padding:7px 12px; border-radius:8px; border:1px solid var(--line);
  background:var(--bg2); color:var(--fg); cursor:pointer; font-size:12px; }}
.fbtn.active {{ background:var(--accent); border-color:var(--accent); color:#fff; }}
table {{ width:100%; border-collapse:collapse; background:var(--card);
  border:1px solid var(--line); border-radius:10px; overflow:hidden; }}
th,td {{ padding:10px 12px; text-align:left; border-bottom:1px solid var(--line);
  vertical-align:top; }}
th {{ background:var(--bg2); color:var(--mut); font-size:12px; text-transform:uppercase;
  letter-spacing:.5px; position:sticky; top:0; }}
.sev {{ color:#fff; padding:3px 8px; border-radius:20px; font-size:11px; font-weight:700; }}
.title {{ cursor:pointer; font-weight:600; }}
.caret {{ display:inline-block; width:12px; color:var(--mut); transition:.15s; }}
.caret.open {{ transform:rotate(90deg); }}
.cve {{ background:#7f1d1d; color:#fecaca; padding:1px 6px; border-radius:5px;
  font-size:11px; margin-left:6px; }}
.stt {{ padding:1px 7px; border-radius:5px; font-size:10px; font-weight:700;
  margin-left:6px; border:1px solid var(--line); color:var(--mut); }}
.stt[data-s="CONFIRMED"] {{ background:#064e3b; color:#6ee7b7; }}
.stt[data-s="POTENTIAL"] {{ background:#78350f; color:#fcd34d; }}
.stt[data-s="INCONCLUSIVE"] {{ background:#334155; color:#cbd5e1; }}
.stt[data-s="FALSE_POSITIVE"],.stt[data-s="NOT_VULNERABLE"] {{ background:#1e293b; color:#94a3b8; }}
.cf {{ font-size:11px; color:var(--mut); margin-left:6px; }}
.mrr {{ font-size:11px; color:#fcd34d; margin-left:6px; }}
.rt {{ padding:1px 7px; border-radius:5px; font-size:10px; font-weight:700;
  margin-left:6px; }}
.rt[data-r="NEW"] {{ background:#7c2d12; color:#fed7aa; }}
.rt[data-r="PERSISTENT"] {{ background:#422006; color:#fcd34d; }}
.rt[data-r="REMEDIATED"] {{ background:#064e3b; color:#6ee7b7; }}
.ph,.tool {{ color:var(--mut); font-size:12px; }}
.tgt {{ color:var(--mut); font-size:12px; max-width:280px; word-break:break-all; }}
.detail {{ display:none; }}
.detail.show {{ display:table-row; }}
.dbox {{ background:var(--bg2); border-radius:8px; padding:14px; margin:4px 0; }}
.dbox p {{ margin:6px 0; }}
.ev pre {{ background:#0a0e15; color:#cbd5e1; padding:10px; border-radius:6px;
  overflow:auto; max-height:320px; font-size:12px; white-space:pre-wrap; }}
:root[data-theme="light"] .ev pre {{ background:#0f172a; color:#e2e8f0; }}
.rem {{ border-left:3px solid #16a34a; padding-left:10px; }}
.panel {{ background:var(--card); border:1px solid var(--line); border-radius:10px;
  padding:16px; margin:20px 0; }}
.panel h2 {{ margin:0 0 12px; font-size:16px; }}
table.mini {{ font-size:13px; }}
.arts {{ list-style:none; padding:0; margin:0; }}
.arts li {{ padding:6px 0; border-bottom:1px solid var(--line); font-size:13px; }}
.apill,.themebtn {{ background:var(--bg); border:1px solid var(--line); border-radius:6px;
  padding:2px 8px; font-size:11px; color:var(--mut); }}
.themebtn {{ cursor:pointer; padding:7px 12px; }}
code {{ background:var(--bg); padding:2px 5px; border-radius:4px; font-size:12px; }}
.empty {{ text-align:center; color:var(--mut); padding:40px; }}
.legal {{ color:var(--mut); font-size:12px; text-align:center; margin-top:30px; }}
@media(max-width:860px){{ .cards,.stats{{grid-template-columns:repeat(2,1fr);}} }}
</style></head>
<body>
<header>
  <div>
    <h1>⚡ Octoscan — Güvenlik Raporu</h1>
    <div class="sub">Hedef: <b>{_e(target)}</b> · {_e(meta.get('timestamp',''))}
      · Tür: {_e(', '.join(meta.get('phases', [])))} · Mod: {_e(meta.get('mode','-'))}
      · Profil: {_e(meta.get('profile','-'))} · Süre: {_e(meta.get('duration','?'))}</div>
  </div>
  <div class="badge-risk">
    <div class="gauge"><span>{risk}</span></div>
    <div><div style="font-size:12px;color:var(--mut)">RİSK PUANI</div>
      <div style="font-weight:700">{risk}/100</div></div>
    <button class="themebtn" onclick="theme()">◐ Tema</button>
  </div>
</header>
<div class="wrap">
  {comp_html}
  <div class="cards">{cards}</div>
  <div class="stats">{stats}</div>

  <div class="toolbar">
    <input id="q" placeholder="🔎 Bulgularda ara (başlık, hedef, CVE…)" oninput="flt()">
    <button class="fbtn active" data-f="all" onclick="setf(this,'sev','all')">Tümü</button>
    <button class="fbtn" data-f="critical" onclick="setf(this,'sev','critical')">Critical</button>
    <button class="fbtn" data-f="high" onclick="setf(this,'sev','high')">High</button>
    <button class="fbtn" data-f="medium" onclick="setf(this,'sev','medium')">Medium</button>
    <button class="fbtn" data-f="low" onclick="setf(this,'sev','low')">Low</button>
    <button class="fbtn" data-f="info" onclick="setf(this,'sev','info')">Info</button>
    <span style="width:1px;background:var(--line);align-self:stretch"></span>
    <button class="fbtn active" data-p="all" onclick="setf(this,'phase','all')">Her Faz</button>
    <button class="fbtn" data-p="network" onclick="setf(this,'phase','network')">Ağ</button>
    <button class="fbtn" data-p="web" onclick="setf(this,'phase','web')">Web</button>
    <button class="fbtn" data-p="api" onclick="setf(this,'phase','api')">API</button>
  </div>

  <table><thead><tr><th>Önem</th><th>Faz</th><th>Bulgu</th><th>Hedef</th><th>Araç</th></tr></thead>
  <tbody id="tb">{rows if rows else '<tr><td colspan=5 class=empty>Hiç bulgu kaydedilmedi.</td></tr>'}</tbody></table>

  {mq_html}
  {ports_html}
  {inv_html}
  {arts_html}

  <p class="legal">Octoscan · Yalnızca açık yazılı izniniz olan hedeflerde kullanın.
  Bu rapor otomatik üretilmiştir; her bulgu manuel doğrulanmalıdır.</p>
</div>
<script>
var F={{sev:'all',phase:'all'}};
function tog(i){{
  var d=document.getElementById('d'+i), c=document.getElementById('cr'+i);
  if(!d) return; d.classList.toggle('show'); c.classList.toggle('open');
}}
function setf(btn,k,v){{
  F[k]=v;
  var sel='[data-'+(k==='sev'?'f':'p')+']';
  document.querySelectorAll('.fbtn'+sel).forEach(function(b){{b.classList.remove('active');}});
  btn.classList.add('active'); flt();
}}
function flt(){{
  var q=(document.getElementById('q').value||'').toLowerCase();
  document.querySelectorAll('tr.frow').forEach(function(r){{
    var okS=(F.sev==='all'||r.dataset.sev===F.sev);
    var okP=(F.phase==='all'||r.dataset.phase===F.phase);
    var okQ=(!q||(r.dataset.search||'').indexOf(q)>-1);
    var show=okS&&okP&&okQ;
    r.style.display=show?'':'none';
    var d=r.nextElementSibling;
    if(d&&d.classList.contains('detail')&&!show){{d.classList.remove('show');
      r.querySelector('.caret').classList.remove('open');}}
  }});
}}
function theme(){{
  var h=document.documentElement;
  h.dataset.theme=(h.dataset.theme==='dark'?'light':'dark');
}}
</script>
</body></html>"""
    out.write_text(doc, encoding="utf-8")
    return out


def build_pdf(outdir, html_path) -> Path:
    """HTML raporunu PDF'e çevirir. weasyprint → wkhtmltopdf → None (zarif atla)."""
    out = Path(outdir) / "report.pdf"
    html_path = Path(html_path)
    if not html_path.exists():
        return None
    # 1) weasyprint (pip)
    try:
        from weasyprint import HTML  # type: ignore
        HTML(filename=str(html_path)).write_pdf(str(out))
        return out
    except Exception:
        pass
    # 2) wkhtmltopdf (CLI)
    import shutil as _sh
    import subprocess as _sp
    if _sh.which("wkhtmltopdf"):
        try:
            _sp.run(["wkhtmltopdf", "--enable-local-file-access",
                     str(html_path), str(out)],
                    capture_output=True, timeout=120)
            if out.exists() and out.stat().st_size > 0:
                return out
        except Exception:
            pass
    return None


def build_all(outdir, meta: dict, store, ctx=None, formats=None) -> dict:
    """İstenen formatları üretir, {format: path} döndürür."""
    formats = formats or ["html", "markdown", "json"]
    paths = {}
    if "json" in formats:
        paths["json"] = build_json(outdir, meta, store, ctx)
    if "markdown" in formats or "md" in formats:
        paths["markdown"] = build_markdown(outdir, meta, store, ctx)
    if "html" in formats:
        paths["html"] = build_html(outdir, meta, store, ctx)
    if "pdf" in formats and paths.get("html"):
        pdf = build_pdf(outdir, paths["html"])
        if pdf:
            paths["pdf"] = pdf
    return paths
