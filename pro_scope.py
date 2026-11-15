#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  Octoscan — Scope Manager (pro_scope)                                 ║
# ║  Kapsam zorlaması: her aşamada izinli hedef denetimi (PRD §2).            ║
# ╚══════════════════════════════════════════════════════════════════════════╝
"""
ScopeManager, "yalnızca yetkili hedeflere istek" kuralını KODDAN zorlar.

Yetki kaynakları:
  * authorized_targets : kullanıcının -t/-iL ile verdiği hedefler (domain/IP/CIDR)
  * config scope.authorized_domains : ek izinli alan adları (opsiyonel)
  * config scope.allowed_ports / exclude_ports / out_of_scope_ips
  * config scope.request_budget / time_window

Keşfedilen her yeni varlık (subdomain, CNAME, redirect hedefi, API referansı)
in_scope_* ile TEKRAR denetlenir → kör kapsam genişlemesi engellenir (PRD §6/§7).
"""

import re
import time
import ipaddress
from datetime import datetime
from urllib.parse import urlparse


def _registrable(host: str) -> str:
    """Kaba kayıtlanabilir alan adı (son iki etiket). TLD listesi yok — basit sezgi."""
    host = (host or "").strip().strip(".").lower()
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    # yaygın 2. seviye TLD'ler için 3 etiket al (co.uk, com.tr, …)
    second = {"co", "com", "net", "org", "gov", "edu", "ac", "mil"}
    if parts[-2] in second and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


class ScopeManager:
    def __init__(self, cfg: dict, authorized_targets):
        self.cfg = cfg or {}
        scope = (self.cfg.get("scope") or {}) if isinstance(self.cfg, dict) else {}
        self.authorized_targets = list(authorized_targets or [])

        # İzinli alan adları + kayıtlanabilir kökleri
        self.authorized_domains = set()
        self.authorized_roots = set()
        self.authorized_networks = []  # ipaddress ağları
        self.authorized_ips = set()

        explicit_domains = scope.get("authorized_domains") or []
        for item in list(self.authorized_targets) + list(explicit_domains):
            self._classify_authorized(item)

        # Kapsam dışı + port politikası
        self.out_of_scope = [str(x).strip() for x in (scope.get("out_of_scope_ips") or [])
                             if str(x).strip()]
        self.exclude_ports = {int(p) for p in (scope.get("exclude_ports") or [])
                              if str(p).strip().isdigit()}
        self.allowed_ports = {int(p) for p in (scope.get("allowed_ports") or [])
                              if str(p).strip().isdigit()}  # boşsa: tüm portlar
        self.allowed_protocols = set(
            str(x).lower() for x in (scope.get("allowed_protocols") or ["http", "https"]))

        # İstek bütçesi & zaman penceresi
        self.request_budget = int(scope.get("request_budget", 0) or 0)  # 0 = sınırsız
        self._requests = 0
        self.budget_hit = False      # bütçe tükendi mi? (sessiz atlamayı görünür kılar)
        self.time_window = scope.get("time_window") or {}  # {"start":"HH:MM","end":"HH:MM"}

        self.blocked_log = []  # kapsam dışı reddedilenler (audit)

    # ── İzinli hedef sınıflandırma ──────────────────────────────────────────
    def _classify_authorized(self, item: str):
        item = (item or "").strip()
        if not item:
            return
        host = item
        if "://" in item:
            host = urlparse(item).hostname or item
        host = host.strip().strip("[]")
        # IP / CIDR?
        try:
            net = ipaddress.ip_network(host, strict=False)
            self.authorized_networks.append(net)
            if net.num_addresses == 1:
                self.authorized_ips.add(str(net.network_address))
            return
        except ValueError:
            pass
        # Domain
        host = re.sub(r"^\*\.", "", host.lower())
        if host:
            self.authorized_domains.add(host)
            self.authorized_roots.add(_registrable(host))

    # ── Kapsam dışı kontrolü ────────────────────────────────────────────────
    def _is_out_of_scope_ip(self, ip: str) -> bool:
        try:
            ipobj = ipaddress.ip_address(ip)
        except ValueError:
            return False
        for ex in self.out_of_scope:
            try:
                if ipobj in ipaddress.ip_network(ex, strict=False):
                    return True
            except ValueError:
                continue
        return False

    # ── Zaman penceresi & bütçe ─────────────────────────────────────────────
    def in_time_window(self) -> bool:
        tw = self.time_window
        if not tw or not tw.get("start") or not tw.get("end"):
            return True
        try:
            now = datetime.now().time()
            s = datetime.strptime(tw["start"], "%H:%M").time()
            e = datetime.strptime(tw["end"], "%H:%M").time()
            return (s <= now <= e) if s <= e else (now >= s or now <= e)
        except Exception:
            return True

    def has_budget(self) -> bool:
        return self.request_budget == 0 or self._requests < self.request_budget

    def consume(self, n: int = 1):
        self._requests += n

    # ── Ana denetimler ──────────────────────────────────────────────────────
    def in_scope_host(self, host: str) -> bool:
        host = (host or "").strip().strip("[]").lower()
        if not host:
            return False
        host = re.sub(r"^\*\.", "", host)
        # IP ise ağ kontrolü
        try:
            ipaddress.ip_address(host)
            return self.in_scope_ip(host)
        except ValueError:
            pass
        if self._is_out_of_scope_ip(host):
            return False
        # Alan adı: tam eşleşme veya izinli kök altındaki subdomain
        if host in self.authorized_domains:
            return True
        root = _registrable(host)
        if root in self.authorized_roots:
            return True
        # İzinli bir domain'in subdomain'i mi?
        for d in self.authorized_domains:
            if host == d or host.endswith("." + d):
                return True
        return False

    def in_scope_ip(self, ip: str) -> bool:
        ip = (ip or "").strip().strip("[]")
        try:
            ipobj = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if self._is_out_of_scope_ip(ip):
            return False
        if not self.authorized_networks:
            # IP tabanlı yetki yoksa, yalnız domain yetkisi varsa IP'yi reddet
            return False if self.authorized_domains else True
        return any(ipobj in net for net in self.authorized_networks)

    def in_scope_port(self, port) -> bool:
        try:
            p = int(port)
        except (ValueError, TypeError):
            return True
        if p in self.exclude_ports:
            return False
        if self.allowed_ports and p not in self.allowed_ports:
            return False
        return True

    def in_scope_url(self, url: str) -> bool:
        try:
            u = urlparse(url if "://" in url else "https://" + url)
        except Exception:
            return False
        if u.scheme and u.scheme.lower() not in self.allowed_protocols:
            return False
        if not self.has_budget():
            self.budget_hit = True      # bütçe tükendi — çağıran görünür kılar
            return False
        if not self.in_time_window():
            return False
        host = u.hostname or ""
        port = u.port or (443 if u.scheme == "https" else 80)
        if not self.in_scope_host(host):
            self._block(f"url:{url}")
            return False
        if not self.in_scope_port(port):
            self._block(f"port:{url}")
            return False
        self.consume(1)
        return True

    def check(self, asset: str):
        """(ok, reason) döndürür — herhangi bir varlık (host/ip/url) için."""
        if "://" in asset:
            ok = self.in_scope_url(asset)
            return ok, ("" if ok else "kapsam dışı URL/port/bütçe")
        # host veya ip
        try:
            ipaddress.ip_address(asset.strip("[]"))
            ok = self.in_scope_ip(asset)
        except ValueError:
            ok = self.in_scope_host(asset)
        return ok, ("" if ok else "kapsam dışı varlık")

    def filter_hosts(self, hosts):
        """Liste içinden yalnızca kapsam içi host'ları döndürür (keşif sonrası re-check)."""
        kept, dropped = [], []
        for h in hosts:
            if self.in_scope_host(h):
                kept.append(h)
            else:
                dropped.append(h)
                self._block(f"host:{h}")
        return kept, dropped

    def _block(self, what: str):
        self.blocked_log.append(what)

    def summary(self) -> dict:
        return {
            "authorized_domains": sorted(self.authorized_domains),
            "authorized_networks": [str(n) for n in self.authorized_networks],
            "out_of_scope": self.out_of_scope,
            "exclude_ports": sorted(self.exclude_ports),
            "allowed_ports": sorted(self.allowed_ports),
            "request_budget": self.request_budget,
            "requests_made": self._requests,
            "budget_hit": self.budget_hit,
            "blocked_count": len(self.blocked_log),
        }
