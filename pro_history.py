#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  Octoscan — Geçmiş/Trend Dashboard (pro_history)                      ║
# ║  Çalışmalar arası bulgu trendi + delta (PRD §4 P4).                        ║
# ╚══════════════════════════════════════════════════════════════════════════╝
"""
output_pro/ altındaki findings.json'ları toplar; aynı tür+hedef için zaman içinde
severity/risk trendini ve çalışmalar arası farkı gösteren history.html üretir.
"""

import re
import json
import html
from pathlib import Path
from datetime import datetime

from pro_core import SEVERITY_ORDER, SEVERITY_COLOR

_DIR_RE = re.compile(r"^(?P<type>[a-z]+)_(?P<target>.+)_(?P<ts>\d{8}_\d{6})$")


def _e(s):
    return html.escape(str(s if s is not None else ""), quote=True)


def collect_runs(out_root, type_key=None, target=None) -> list:
    """findings.json içeren çalışma dizinlerini toplar; filtre + zaman sıralı döndürür."""
    root = Path(out_root)
    runs = []
    if not root.is_dir():
        return runs
    tgt_safe = re.sub(r"[^0-9A-Za-z._-]", "_", target) if target else None
    for p in sorted(root.iterdir()):
        if not p.is_dir():
            continue
        m = _DIR_RE.match(p.name)
        if not m:
            continue
        if type_key and m.group("type") != type_key:
            continue
        if tgt_safe and m.group("target") != tgt_safe:
            continue
        fj = p / "findings.json"
        if not fj.exists():
            continue
        try:
            data = json.loads(fj.read_text(encoding="utf-8"))
        except Exception:
            continue
        summ = data.get("summary", {})
        meta = data.get("meta", {})
        val = meta.get("validation", {}) if isinstance(meta, dict) else {}
        runs.append({
            "dir": p.name, "type": m.group("type"), "target": m.group("target"),
            "ts": m.group("ts"),
            "counts": summ.get("counts", {}), "risk": summ.get("risk_score", 0),
            "total": summ.get("total", 0),
            "confirmed": val.get("confirmed", 0),
            "new": sum(1 for f in data.get("findings", [])
                       if f.get("retest_status") == "NEW"),
            "remediated": val.get("remediated", 0),
        })
    runs.sort(key=lambda r: r["ts"])
    return runs


def _spark(values, color="#3b82f6", w=160, h=36):
    """Basit inline SVG bar grafiği."""
    if not values:
        return ""
    mx = max(values) or 1
    n = len(values)
    bw = max(4, int(w / max(n, 1)) - 3)
    bars = ""
    for i, v in enumerate(values):
        bh = int((v / mx) * (h - 4))
        x = i * (bw + 3)
        y = h - bh
        bars += f'<rect x="{x}" y="{y}" width="{bw}" height="{bh}" fill="{color}" rx="1"/>'
    return f'<svg width="{w}" height="{h}" viewBox="0 0 {w} {h}">{bars}</svg>'


def build_history_html(out_root, runs, title="") -> Path:
    out = Path(out_root) / "history.html"
    if not runs:
        out.write_text("<!doctype html><meta charset=utf-8><body>"
                       "<p>Karşılaştırılacak çalışma bulunamadı.</p>", encoding="utf-8")
        return out

    # Trend serileri
    risks = [r["risk"] for r in runs]
    totals = [r["total"] for r in runs]
    crit = [r["counts"].get("critical", 0) for r in runs]
    high = [r["counts"].get("high", 0) for r in runs]

    rows = ""
    prev = None
    for r in runs:
        delta = ""
        if prev is not None:
            d = r["total"] - prev["total"]
            dc = "#16a34a" if d < 0 else ("#dc2626" if d > 0 else "#6b7280")
            delta = f'<span style="color:{dc}">{"+" if d>0 else ""}{d}</span>'
        cc = r["counts"]
        sev_cells = "".join(
            f'<td style="color:{SEVERITY_COLOR[s]};font-weight:700">{cc.get(s,0)}</td>'
            for s in SEVERITY_ORDER)
        ts = r["ts"]
        try:
            ts = datetime.strptime(r["ts"], "%Y%m%d_%H%M%S").strftime("%Y-%m-%d %H:%M")
        except Exception:
            pass
        rows += (f"<tr><td>{_e(ts)}</td>{sev_cells}"
                 f"<td><b>{r['total']}</b> {delta}</td>"
                 f"<td>{r['confirmed']}</td><td>{r['new']}</td>"
                 f"<td>{r['remediated']}</td><td><b>{r['risk']}</b></td></tr>")

    doc = f"""<!doctype html><html lang=tr><head><meta charset=utf-8>
<meta name=viewport content="width=device-width, initial-scale=1">
<title>Octoscan — Geçmiş</title><style>
body{{margin:0;background:#0b0f17;color:#e6edf6;font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif}}
.wrap{{max-width:1000px;margin:0 auto;padding:24px 16px}}
h1{{font-size:20px}} .sub{{color:#8b97a8;font-size:13px;margin-bottom:18px}}
.cards{{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:16px 0}}
.card{{background:#1a2231;border:1px solid #263142;border-radius:10px;padding:12px}}
.card .l{{color:#8b97a8;font-size:12px}} .card svg{{margin-top:6px}}
table{{width:100%;border-collapse:collapse;background:#131a26;border:1px solid #263142;border-radius:10px;overflow:hidden}}
th,td{{padding:8px 10px;text-align:center;border-bottom:1px solid #263142;font-size:13px}}
th{{background:#0f1622;color:#8b97a8;text-transform:uppercase;font-size:11px}}
td:first-child,th:first-child{{text-align:left}}
</style></head><body><div class=wrap>
<h1>⚡ Octoscan — Geçmiş & Trend</h1>
<div class=sub>{_e(title)} · {len(runs)} çalışma · {_e(runs[0]['type'])} / {_e(runs[-1]['target'])}</div>
<div class=cards>
  <div class=card><div class=l>Risk Puanı</div>{_spark(risks, "#dc2626")}</div>
  <div class=card><div class=l>Toplam Bulgu</div>{_spark(totals, "#3b82f6")}</div>
  <div class=card><div class=l>Critical</div>{_spark(crit, "#dc2626")}</div>
  <div class=card><div class=l>High</div>{_spark(high, "#ea580c")}</div>
</div>
<table><thead><tr><th>Tarih</th>
{''.join(f'<th>{s[:4].upper()}</th>' for s in SEVERITY_ORDER)}
<th>Toplam</th><th>Confirmed</th><th>New</th><th>Remed.</th><th>Risk</th></tr></thead>
<tbody>{rows}</tbody></table>
<p style="color:#8b97a8;font-size:12px;margin-top:20px">
Her satır bir taramadır (eskiden yeniye). "New/Remed." değerleri bir önceki çalışmaya göre
retest sonucudur.</p>
</div></body></html>"""
    out.write_text(doc, encoding="utf-8")
    return out
