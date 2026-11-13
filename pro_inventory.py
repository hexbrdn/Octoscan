#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  Octoscan — Asset Inventory (pro_inventory)                           ║
# ║  Birleşik varlık modeli + ilişkiler + provenance + dedup (PRD §2.2).       ║
# ╚══════════════════════════════════════════════════════════════════════════╝
"""
AssetInventory, taranan varlıkları (domain / ip / asn / vhost / port-servis /
tech / endpoint / cert) tutarlı bir modelde saklar; tekilleştirir; her varlığın
kaynağını (provenance) ve ilişkilerini kaydeder.

Anahtar = "<tür>:<kanonik değer>". İlişkiler çift yönlü tutulur.
Rapor ve korelasyon bu envanterden beslenir.
"""

from dataclasses import dataclass, field, asdict
from urllib.parse import urlparse


def _canon(atype: str, value: str) -> str:
    v = (value or "").strip()
    if atype in ("domain", "vhost"):
        return v.rstrip(".").lower().lstrip("*.")
    if atype == "url":
        try:
            u = urlparse(v if "://" in v else "https://" + v)
            host = (u.hostname or "").lower()
            port = f":{u.port}" if u.port else ""
            return f"{u.scheme or 'https'}://{host}{port}{u.path or ''}".rstrip("/")
        except Exception:
            return v.lower()
    if atype == "ip":
        return v.strip("[]")
    return v.lower() if atype in ("tech", "service") else v


@dataclass
class Asset:
    atype: str
    value: str
    attrs: dict = field(default_factory=dict)
    sources: set = field(default_factory=set)
    related: set = field(default_factory=set)

    @property
    def key(self):
        return f"{self.atype}:{_canon(self.atype, self.value)}"

    def to_dict(self):
        d = asdict(self)
        d["sources"] = sorted(self.sources)
        d["related"] = sorted(self.related)
        d["key"] = self.key
        return d


class AssetInventory:
    def __init__(self):
        self._assets = {}   # key -> Asset

    def add(self, atype: str, value: str, source: str = "", **attrs) -> Asset:
        if not value:
            return None
        key = f"{atype}:{_canon(atype, value)}"
        a = self._assets.get(key)
        if a is None:
            a = Asset(atype=atype, value=_canon(atype, value))
            self._assets[key] = a
        for k, v in attrs.items():
            if v not in (None, "", [], {}):
                a.attrs[k] = v
        if source:
            a.sources.add(source)
        return a

    def relate(self, a: "Asset", b: "Asset"):
        if a is None or b is None or a.key == b.key:
            return
        a.related.add(b.key)
        b.related.add(a.key)

    def add_related(self, atype_a, val_a, atype_b, val_b, source=""):
        a = self.add(atype_a, val_a, source)
        b = self.add(atype_b, val_b, source)
        self.relate(a, b)
        return a, b

    # ── Sorgular ──────────────────────────────────────────────────────────
    def get(self, atype: str) -> list:
        return [a for a in self._assets.values() if a.atype == atype]

    def all(self) -> list:
        return list(self._assets.values())

    def find(self, atype: str, value: str):
        return self._assets.get(f"{atype}:{_canon(atype, value)}")

    def counts(self) -> dict:
        c = {}
        for a in self._assets.values():
            c[a.atype] = c.get(a.atype, 0) + 1
        return c

    def summary(self) -> dict:
        return {"counts": self.counts(), "total": len(self._assets)}

    def to_dict(self) -> dict:
        return {"counts": self.counts(),
                "assets": [a.to_dict() for a in self._assets.values()]}

    def __len__(self):
        return len(self._assets)
