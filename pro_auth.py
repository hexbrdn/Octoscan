#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  Octoscan — Kimlik Doğrulama Oturum Yöneticisi (pro_auth)             ║
# ║  Test hesaplarıyla kimlikli tarama + oturum yönetimi (PRD §3.3/P1).        ║
# ╚══════════════════════════════════════════════════════════════════════════╝
"""
AuthManager, config'teki test hesaplarıyla oturum açar ve her hesap için izole bir
Session döndürür. Yetki (authz) karşılaştırması bu oturumları kullanır.

Config (pro_config.yaml → auth:):
  auth:
    accounts:
      - name: user1
        role: user
        type: form            # form | json | bearer | basic | header | cookie
        login_url: "https://app/login"
        username: "u1@test"
        password: "***"
        username_field: "email"     # form/json için alan adları
        password_field: "password"
        success_indicator: "logout" # yanıt gövdesinde bu varsa giriş başarılı
        token: ""                   # bearer/header türü için
        headers: {}                 # header türü için ek başlıklar

Oturum sırları ASLA log/rapora düz yazılmaz (mask_secrets + raporda maskelenir).
Güvenli olmayan doğrulama yapılmaz; yalnızca sağlanan hesaplarla giriş denenir.
"""

import re
import json as _json
from urllib.parse import urlparse

import pro_core
from pro_core import cfg_get, info, ok, warn, sub, http_fetch, mask_secrets

try:
    import requests as _requests
    _HAS_REQUESTS = True
except Exception:
    _requests = None
    _HAS_REQUESTS = False


class Session:
    """Tek bir kimliğin (ya da anonim) HTTP oturumu. fetch(url) -> dict döndürür."""

    def __init__(self, name="anon", role="anon", cfg=None, headers=None):
        self.name = name
        self.role = role
        self.cfg = cfg or {}
        self.headers = dict(headers or {})
        self.authenticated = False
        self._rsession = _requests.Session() if _HAS_REQUESTS else None
        if self._rsession is not None:
            self._rsession.verify = False
            try:
                import urllib3
                urllib3.disable_warnings()
            except Exception:
                pass

    def fetch(self, url, method="GET", data=None, timeout=15) -> dict:
        """Oturum başlıkları/çerezleriyle istek atar. Kapsam zorlaması http_fetch'te."""
        if pro_core.DRY_RUN:
            print(f"  [DRY-RUN] http({self.name}): {method} {url}")
            return {"ok": False, "dry": True, "status": 0, "headers": {},
                    "body": "", "len": 0}
        # Kapsam denetimi (http_fetch de ayrıca denetler)
        scope = getattr(pro_core, "_ACTIVE_SCOPE", None)
        if scope is not None:
            try:
                if not scope.in_scope_url(url):
                    return {"ok": False, "out_of_scope": True, "status": 0,
                            "headers": {}, "body": "", "len": 0}
            except Exception:
                pass
        if self._rsession is not None:
            try:
                r = self._rsession.request(
                    method, url, headers=self.headers, data=data,
                    timeout=timeout, allow_redirects=True)
                return {"ok": True, "status": r.status_code,
                        "headers": {k.lower(): v for k, v in r.headers.items()},
                        "body": r.text or "", "len": len(r.text or "")}
            except Exception as e:
                return {"ok": False, "error": str(e), "status": 0,
                        "headers": {}, "body": "", "len": 0}
        # requests yoksa: pro_core.http_fetch (çerez kalıcılığı sınırlı)
        r = http_fetch(url, self.cfg, timeout=timeout, method=method, headers=self.headers)
        return {"ok": r.get("ok", False), "status": r.get("status", 0),
                "headers": r.get("headers", {}), "body": r.get("body_snip", ""),
                "len": r.get("len", 0)}


class AuthManager:
    def __init__(self, cfg: dict):
        self.cfg = cfg or {}
        self.accounts = cfg_get(self.cfg, "auth", "accounts", default=[]) or []
        self.sessions = []

    def available(self) -> bool:
        return len(self.accounts) > 0

    def login_all(self) -> list:
        """Tüm hesaplar için oturum açar; başarılı Session listesi döndürür."""
        self.sessions = []
        for acc in self.accounts:
            s = self._login(acc)
            if s:
                self.sessions.append(s)
        if self.sessions:
            ok(f"Kimlikli oturum: {len(self.sessions)} hesap "
               f"({', '.join(s.name for s in self.sessions)})")
        return self.sessions

    def anon_session(self) -> Session:
        return Session(name="anon", role="anon", cfg=self.cfg)

    def _login(self, acc: dict):
        name = acc.get("name", "user")
        atype = (acc.get("type") or "form").lower()
        s = Session(name=name, role=acc.get("role", "user"), cfg=self.cfg,
                    headers=acc.get("headers", {}))

        if pro_core.DRY_RUN:
            s.authenticated = True
            sub(f"[DRY-RUN] giriş: {name} ({atype})")
            return s

        try:
            if atype == "bearer":
                tok = acc.get("token", "")
                if not tok:
                    warn(f"{name}: bearer token yok — atlanıyor"); return None
                s.headers["Authorization"] = f"Bearer {tok}"
                s.authenticated = True
            elif atype == "basic":
                import base64
                raw = f"{acc.get('username','')}:{acc.get('password','')}".encode()
                s.headers["Authorization"] = "Basic " + base64.b64encode(raw).decode()
                s.authenticated = True
            elif atype == "header":
                s.headers.update(acc.get("headers", {}))
                s.authenticated = bool(acc.get("headers"))
            elif atype == "cookie":
                s.headers["Cookie"] = acc.get("cookie", "")
                s.authenticated = bool(acc.get("cookie"))
            elif atype in ("form", "json"):
                s.authenticated = self._form_login(s, acc, as_json=(atype == "json"))
            else:
                warn(f"{name}: bilinmeyen auth tipi '{atype}'"); return None
        except Exception as e:
            warn(f"{name}: giriş hatası ({e})"); return None

        if s.authenticated:
            ok(f"Giriş başarılı: {name}")
            return s
        warn(f"{name}: giriş doğrulanamadı — başarı göstergesi bulunamadı")
        return None

    def _form_login(self, s: Session, acc: dict, as_json=False) -> bool:
        url = acc.get("login_url", "")
        if not url:
            warn(f"{acc.get('name')}: login_url yok"); return False
        uf = acc.get("username_field", "username")
        pf = acc.get("password_field", "password")
        payload = {uf: acc.get("username", ""), pf: acc.get("password", "")}
        # ek sabit alanlar (csrf vs. — statikse)
        for k, v in (acc.get("extra_fields", {}) or {}).items():
            payload[k] = v
        if as_json:
            s.headers.setdefault("Content-Type", "application/json")
            r = s.fetch(url, method="POST", data=_json.dumps(payload))
        else:
            r = s.fetch(url, method="POST", data=payload)
        # Başarı göstergesi: body'de indicator, veya token çerezi, veya 200/302
        ind = acc.get("success_indicator", "")
        body = r.get("body", "")
        if ind and re.search(re.escape(ind), body, re.I):
            return True
        # Set-Cookie ile oturum çerezi geldiyse başarı say
        if "set-cookie" in r.get("headers", {}) or (
                s._rsession is not None and len(s._rsession.cookies) > 0):
            return True
        # JSON yanıtta token alanı
        try:
            j = _json.loads(body)
            for tk in ("token", "access_token", "jwt", "id_token"):
                if j.get(tk):
                    s.headers["Authorization"] = f"Bearer {j[tk]}"
                    return True
        except Exception:
            pass
        return r.get("status", 0) in (200, 302)
