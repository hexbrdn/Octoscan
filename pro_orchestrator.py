#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  Octoscan — Orchestrator (pro_orchestrator)                                ║
# ║  Adım durum takibi + çöken adım izolasyonu + tarama bütünlüğü (PRD §2.7).  ║
# ╚══════════════════════════════════════════════════════════════════════════╝
"""
RunTracker, her metodoloji adımının yaşam döngüsünü (PENDING→RUNNING→
COMPLETED/FAILED/SKIPPED/NOT_TESTED) ve süresini kaydeder. Böylece:
  * Bir adım çökse bile sonraki adımlar çalışır (izolasyon).
  * Rapor "eksik mi tamamlandı mı" bilinir (completeness).
  * run_meta.json'a adım dökümü yazılır (audit).
"""

import re
import json
import time
from pathlib import Path
from dataclasses import dataclass, field

from pro_core import StepState


def is_target_completed(out_root, meth_key: str, target: str) -> bool:
    """Bu tür+hedef için TAM tamamlanmış bir önceki çalışma var mı? (resume için)
    run_meta.json'da completeness.complete == True arar."""
    root = Path(out_root)
    if not root.is_dir():
        return False
    safe = re.sub(r"[^0-9A-Za-z._-]", "_", target)
    prefix = f"{meth_key}_{safe}_"
    for p in root.iterdir():
        if p.is_dir() and p.name.startswith(prefix):
            rm = p / "run_meta.json"
            if rm.exists():
                try:
                    m = json.loads(rm.read_text(encoding="utf-8"))
                    if (m.get("completeness") or {}).get("complete") and not m.get("dry_run"):
                        return True
                except Exception:
                    continue
    return False


@dataclass
class StepRecord:
    name: str
    state: str = StepState.PENDING
    seconds: float = 0.0
    error: str = ""
    _t0: float = field(default=0.0, repr=False)


class RunTracker:
    def __init__(self):
        self.steps = []

    def start(self, name: str) -> StepRecord:
        rec = StepRecord(name=name, state=StepState.RUNNING, _t0=time.time())
        self.steps.append(rec)
        return rec

    def complete(self, rec: StepRecord):
        rec.state = StepState.COMPLETED
        rec.seconds = round(time.time() - rec._t0, 1)

    def fail(self, rec: StepRecord, error: str):
        rec.state = StepState.FAILED
        rec.seconds = round(time.time() - rec._t0, 1)
        rec.error = (error or "")[:300]

    def skip(self, name: str):
        self.steps.append(StepRecord(name=name, state=StepState.SKIPPED))

    def mark(self, name: str, state: str):
        self.steps.append(StepRecord(name=name, state=state))

    # ── Özet / bütünlük ─────────────────────────────────────────────────────
    def counts(self) -> dict:
        c = {s: 0 for s in StepState.ALL}
        for r in self.steps:
            c[r.state] = c.get(r.state, 0) + 1
        return c

    def failed_steps(self) -> list:
        return [r.name for r in self.steps if r.state == StepState.FAILED]

    def is_complete(self) -> bool:
        """Hiç FAILED adım yoksa tarama 'tam' sayılır. SKIPPED/NOT_TESTED kullanıcı/araç
        kaynaklıdır, bütünlüğü bozmaz."""
        return not any(r.state == StepState.FAILED for r in self.steps)

    def summary(self) -> dict:
        c = self.counts()
        return {
            "complete": self.is_complete(),
            "failed_steps": self.failed_steps(),
            "counts": {k: v for k, v in c.items() if v},
            "steps": [{"name": r.name, "state": r.state, "seconds": r.seconds,
                       "error": r.error} for r in self.steps],
        }
