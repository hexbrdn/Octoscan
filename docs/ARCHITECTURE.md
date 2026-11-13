# Octoscan — Mimari

Metodoloji-odaklı, bulgu-güdümlü, katmanlı pentest orkestratörü. Aşağıdaki katmanlar
açık sınırlarla ayrılmıştır (PRD §2).

## Veri akışı

```
          ┌─────────────┐
 Hedefler │ ScopeManager│  her aşamada in_scope() denetimi (redirect/CNAME/subdomain)
   ──────▶│ (pro_scope) │─────────────┐
          └─────────────┘             │ kapsam dışı → istek YOK
                                       ▼
   ┌──────────────┐   ┌───────────────────────────┐   ┌──────────────┐
   │ Metodoloji   │──▶│ Fazlar (pro_phases)        │──▶│ FindingStore │
   │ (8 tür)      │   │ Network / Web / Api +      │   │ (pro_core)   │
   │ pro_method…  │   │ Internal/Segment/OSINT/DoS │   └──────┬───────┘
   └──────────────┘   │  · Tool Adapter (argv)     │          │
          │           │  · AssetInventory besleme  │          │
     mod/gate         └───────────────────────────┘          │
   (auto/manual/hybrid)         │                              ▼
   profil (passive→intrusive)   │                  ┌────────────────────────┐
                                │   Nessus import ▶│ Validation&Correlation │
                                │                  │ (pro_validation)       │
                                │                  │  korelasyon·confidence │
                                │                  │  FP·manuel kuyruk·retest│
                                │                  └───────────┬────────────┘
                                ▼                              ▼
                        AssetInventory            ┌────────────────────────┐
                        (pro_inventory)           │ Reporting (pro_report) │
                                                  │ HTML·MD·JSON·PDF       │
                                                  └────────────────────────┘
```

## Modüller

| Katman (PRD §2) | Dosya | Sorumluluk |
|---|---|---|
| Scope Manager | `pro_scope.py` | Yetkili hedef/port/protokol/bütçe/zaman; her aşamada denetim |
| Asset Inventory | `pro_inventory.py` | domain↔IP↔servis↔subdomain↔cert, provenance, dedup, ilişkiler |
| Discovery/Detection | `pro_phases.py` | NetworkPhase / WebPhase / ApiPhase + mod kapıları |
| (metodoloji) | `pro_methodologies.py` | 8 pentest türü: yol haritası + Internal/Segment/OSINT/DoS |
| Validation&Correlation | `pro_validation.py` | kanıta dayalı birleştirme, confidence, FP, retest |
| Reporting | `pro_report.py` | HTML dashboard + MD + JSON + PDF |
| Tool Adapter | `pro_adapter.py` | probe/version/risk/**argv (shell'siz)**/parse/normalize/health |
| Orchestrator (kısmi) | `pro_core.py` + `octoscan.py` | step-state, timeout, cancel, audit, çalışma döngüsü |
| Doctor / History / Nessus | `pro_doctor.py` / `pro_history.py` / `pro_nessus.py` | sağlık, trend, dış-araç import |
| Çekirdek | `pro_core.py` | config, `run()`, Finding/FindingStore, HTTP, enum'lar, maskeleme |

## Durum makineleri

- **Adım (StepState):** PENDING · RUNNING · COMPLETED · FAILED · SKIPPED · **NOT_TESTED** · INCONCLUSIVE
- **Bulgu (FindingStatus):** CONFIRMED · POTENTIAL · NOT_VULNERABLE · INCONCLUSIVE · FALSE_POSITIVE · REMEDIATED
- **Retest:** NEW · PERSISTENT · REMEDIATED

## Profiller (risk tavanı) vs Modlar (onay)

- **Profil:** passive → safe-active → authenticated → intrusive-opt-in. Bir adımın risk
  seviyesi profili aşarsa **SKIPPED**.
- **Mod:** auto (sormaz) · manual (her adım) · hybrid (agresif adımlar sorar). `ctx.gate()`
  ikisini birleştirir.

## Adapter sözleşmesi

Her araç `ToolAdapter`'dan türer: `probe_available`, `version`, `supported_targets`,
`risk_level`, `build_argv` (liste → `shell=False`), `parse_output`, `normalize_findings`,
`health_check`. Araç yoksa `run()` **NOT_TESTED** döner (asla NOT_VULNERABLE).

## Test

`tests/test_p0..p4.py` — 59 test (scope, durum/profil, maskeleme, adapter, auth, authz
IDOR/BOLA, soft-404, korelasyon, confidence, retest, inventory, nessus, segment, spoofability,
doctor, history, pdf). `pytest -q` veya `python tests/test_pX.py`.
