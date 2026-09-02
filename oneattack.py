#!/usr/bin/env python3

import atexit, os, sys, re, json, yaml, time, logging, argparse, html, sqlite3, random
import subprocess, shutil, threading, signal
# Konsol çıktısını UTF-8'e sabitle (Windows cp1254 vb. kod sayfalarında banner/kutu
# karakterlerinin UnicodeEncodeError vermesini önler). Linux'ta zaten no-op olur.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass
from pathlib import Path
from datetime import datetime
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode

# ── HTTP Client (Cloudflare-friendly) ─────────────────────────────────────────
try:
    from curl_cffi import requests as _cf_requests  # type: ignore
    _HAS_CURL_CFFI = True
except Exception:
    _cf_requests = None
    _HAS_CURL_CFFI = False

try:
    import requests as _py_requests  # type: ignore
except Exception:
    _py_requests = None

# ── Colors ────────────────────────────────────────────────────────────────────
class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    CYAN    = "\033[96m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    WHITE   = "\033[97m"

def info(m):  print(f"{C.BLUE}[*]{C.RESET} {m}", flush=True)
def ok(m):    print(f"{C.GREEN}[✓]{C.RESET} {m}", flush=True)
def warn(m):  print(f"{C.YELLOW}[!]{C.RESET} {m}", flush=True)
def err(m):   print(f"{C.RED}[✗]{C.RESET} {m}", flush=True)
def sub(m):   print(f"  {C.DIM}→{C.RESET} {m}", flush=True)

def _spinner(stop_evt: threading.Event, label: str):
    frames = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
    i = 0
    if not sys.stdout.isatty():
        return
    while not stop_evt.is_set():
        sys.stdout.write(f"\r  {C.CYAN}{frames[i % len(frames)]}{C.RESET} {C.DIM}{label}{C.RESET}   ")
        sys.stdout.flush()
        i += 1
        time.sleep(0.08)
    sys.stdout.write(f"\r{' ' * (len(label) + 22)}\r")
    sys.stdout.flush()

def stage(n, t):
    print(f"\n{C.CYAN}{C.BOLD}{'═'*60}\n  STAGE {n}: {t}\n{'═'*60}{C.RESET}", flush=True)

# ── Constants ─────────────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).parent
CFG_FILE = BASE_DIR / "config.yaml"
VENV_PY  = BASE_DIR / ".venv" / "bin" / "python3"
ANSI_RE  = re.compile(r"\x1b\[[0-9;]*m")

_TS_RE = re.compile(r"^(?P<name>.+)_(?P<ts>\d{8}_\d{6})$")

def _find_latest_output(safe_name: str):
    """BASE_DIR/output altında '{safe_name}_YYYYMMDD_HHMMSS' kalıbına uyan en son
    (zaman damgası en büyük) klasörü döndürür; yoksa None. --resume için kullanılır."""
    out_root = BASE_DIR / "output"
    if not out_root.is_dir():
        return None
    best = None
    best_ts = ""
    for p in out_root.iterdir():
        if not p.is_dir():
            continue
        m = _TS_RE.match(p.name)
        if not m or m.group("name") != safe_name:
            continue
        ts = m.group("ts")
        if ts > best_ts:
            best_ts, best = ts, p
    return best

def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s or "")

# ── Config ────────────────────────────────────────────────────────────────────
def load_config(path=None):
    p = Path(path or CFG_FILE)
    defaults = {
        "settings": {
            "threads": 20,
            "rate_limit": 8,
            "timeout": 20,
            "use_curl_cffi": True,
            "curl_cffi_impersonate": "chrome110",
            "proxy": "",
            "jitter_max": 0.6,
            "default_scheme": "https",
            "use_referer": True,
            "adaptive_rate": True,
            "adaptive_threshold": 0.18,
            "adaptive_floor_mult": 0.25,
            "canonicalize_urls": True,
            "rerun_on_block": True,
            "rerun_max": 1,
            "rerun_backoff": 0.65,
            "rerun_pause_sec": 6,
            "udp_top_ports": 50,       # stage6 UDP taramasında taranacak top port sayısı
            "max_live_hosts": 256,     # host discovery sonrası taranacak azami canlı host
        },
        "api_keys": {},
        "tools": {},
        "performance": {
            "full_port_scan":        True,   # stage6: tüm 65535 port (naabu/nmap -p-)
            "port_scan_top_ports":   1000,   # full_port_scan=false iken TCP top-port
            "initial_nmap":          True,   # stage1 hızlı ön nmap taraması
            "initial_nmap_top_ports": 1000,
            "os_detection":          True,   # nmap -O
            "vuln_scan":             True,   # nmap NSE vulners,vuln (CVE/CVSS)
            "searchsploit":          True,   # Exploit-DB eşleme
            "udp_scan":              True,   # nmap -sU
            "service_modules":       True,   # servise özel enum ana anahtarı
            "nikto":                 True,
            "gobuster":              True,
            "snmp_brute":            True,   # onesixtyone community brute
            "deep_crawl":            True,   # katana derin tarama
            "crawl_depth":           5,
            "active_dns_brute":      True,   # stage2: puredns/massdns DNS brute
            "dns_permutation":       True,   # stage2: alterx/dnsgen permütasyon
            "cloud_recon":           True,   # stage1: cloud_enum
            "feed_portscan_to_httpx": True,  # stage3: nmap web portlarını httpx'e besle
            "nuclei":                True,   # stage7: template zafiyet taraması
            "ffuf":                  True,   # stage7: parametre/dizin fuzzing
            "secret_scan":           True,   # stage7: trufflehog secret tarama
        },
        "scope": {
            "out_of_scope_ips": [],   # taranmayacak IP/CIDR listesi
            "exclude_ports":    [],   # port taramalarından hariç tutulacak portlar
            "max_subdomains":   5000,
            "max_urls":         100000,
        },
    }
    if not p.exists():
        return defaults
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8", errors="replace")) or {}
    except Exception:
        return defaults
    for k, v in defaults.items():
        if k not in data:
            data[k] = v
        elif isinstance(v, dict):
            for k2, v2 in v.items():
                data[k].setdefault(k2, v2)
    return data

def _cfg_get(cfg: dict, *keys, default=None):
    cur = cfg
    for k in keys:
        if not isinstance(cur, dict):
            return default
        cur = cur.get(k, default)
        if cur is None:
            return default
    return cur

def _perf(cfg: dict, key, default):
    """performance.<key> okur; yoksa geriye dönük uyumluluk için settings.<key>'e
    düşer, o da yoksa default döner. Uzun süren taramaların açık-kapa anahtarları."""
    v = _cfg_get(cfg, "performance", key, default=None)
    if v is None:
        v = _cfg_get(cfg, "settings", key, default=None)
    return default if v is None else v

# ── Logger ────────────────────────────────────────────────────────────────────
def setup_logger(log_file):
    log = logging.getLogger(f"oneattack_{Path(log_file).stem}")
    log.setLevel(logging.DEBUG)
    log.propagate = False
    fh = logging.FileHandler(log_file, encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    log.addHandler(fh)
    return log

def tool_exists(name):
    # Dry-run: tam komut planını gösterebilmek için tüm araçları "kurulu" say.
    if DRY_RUN:
        return True
    return shutil.which(name) is not None

def has_valid_api_key(cfg, key):
    v = cfg.get("api_keys", {}).get(key, "")
    bad = {"", "your_key_here", "change_me", "none", "null",
           "your_shodan_api_key", "your_censys_api_key"}
    return bool(v) and v.strip().lower() not in bad

# ── Interactive prompt ─────────────────────────────────────────────────────────
def ask_yes_no(question, default="y"):
    is_yes = default.lower() in ("y", "e", "yes", "evet")
    if not sys.stdin.isatty():
        return is_yes
    hint = "[E/h]" if is_yes else "[e/H]"
    print(f"\n{C.MAGENTA}{'─'*60}{C.RESET}")
    print(f"{C.WHITE}{C.BOLD}  {question}{C.RESET}")
    print(f"{C.MAGENTA}{'─'*60}{C.RESET}")
    while True:
        try:
            ans = input(f"  {C.BOLD}{hint}: {C.RESET}").strip().lower() or default.lower()
        except (EOFError, KeyboardInterrupt):
            return False
        if ans in ("e", "y", "evet", "yes", "1"):
            return True
        if ans in ("h", "n", "hayir", "no", "0"):
            return False
        warn("'e' veya 'h' girin.")

# ── Interrupt State ───────────────────────────────────────────────────────────
class _IS:
    _tool  = False
    _hard  = False
    _cnt   = 0
    _last  = 0.0
    _WIN   = 1.5
    _lock  = threading.Lock()

    @classmethod
    def reset(cls):
        with cls._lock:
            cls._tool = False
            cls._cnt  = 0
            cls._last = 0.0

    @classmethod
    def interrupted(cls): return cls._tool

    @classmethod
    def hard(cls): return cls._hard

    @classmethod
    def handle(cls, sig, frm):
        now = time.time()
        with cls._lock:
            elapsed = now - cls._last
            cls._last = now
            cls._cnt += 1
            if cls._cnt == 1 or elapsed > cls._WIN:
                cls._cnt  = 1
                cls._tool = True
                print(f"\n{C.YELLOW}[!]{C.RESET} Ctrl+C — tool stopped (press again to exit)", flush=True)
            else:
                cls._hard = True
                print(f"\n{C.RED}[✗] Force exit...{C.RESET}", flush=True)

_INT = _IS
signal.signal(signal.SIGINT,  _INT.handle)
signal.signal(signal.SIGTERM, lambda s, f: (
    setattr(_INT, "_hard", True),
    print(f"\n{C.RED}[✗] SIGTERM{C.RESET}", flush=True)
))

# ── Timeouts ──────────────────────────────────────────────────────────────────
T = {
    "whois": 120, "whatweb": 600, "wafw00f": 120, "nmap": 1800,
    "harvester": 900, "shodan": 120,
    "subfinder": 1800, "assetfinder": 900, "sublist3r": 1200, "findomain": 900,
    "httpx": 1800,
    "gau": 3600, "waybackurls": 3600, "katana": 3600, "hakrawler": 1800,
    "naabu": 1800, "searchsploit": 300,
    # Yeni araçlar
    "puredns": 1800, "massdns": 1800, "alterx": 600, "dnsgen": 600,
    "nuclei": 3600, "ffuf": 1800, "trufflehog": 1200, "cloud_enum": 900,
}

# ── URL Patterns ──────────────────────────────────────────────────────────────
_PAT_SENSITIVE = re.compile(
    r'\.(env|git|svn|htaccess|htpasswd|config|cfg|conf|ini|bak|backup|old|sql|db|log|'
    r'pem|key|cert|crt|ppk|p12|pfx|ovpn)(\?|$)|'
    r'/(phpinfo|phpmyadmin|adminer|shell|cmd|exec|eval|debug|trace|'
    r'dev|staging|internal|private|secret|credentials|password|passwd|shadow)', re.I)
_PAT_ADMIN  = re.compile(r'/(admin|administrator|wp-admin|cpanel|dashboard|panel|'
                          r'manage|management|cms|backend|control|webmaster|adm|manager)', re.I)
_PAT_LOGIN  = re.compile(r'/(login|signin|sign-in|auth|authenticate|session|'
                          r'account|member|portal|sso|oauth|saml)', re.I)
_PAT_API    = re.compile(r'/(api|v\d+|graphql|rest|rpc|endpoint|service|webhook|swagger|openapi)', re.I)
_PAT_FORM   = re.compile(r'\.(php|asp|aspx|jsp|cfm|cgi|pl)(\?|$)', re.I)
_PAT_PARAM  = re.compile(r'[?&][a-zA-Z0-9_\-%]+=', re.I)
_PAT_SKIP   = re.compile(
    r'\.(png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|otf|css|'
    r'mp4|mp3|avi|pdf|zip|tar|gz|exe|dmg)(\?|$)', re.I)

# ── URL normalization / canonicalization ──────────────────────────────────────
_TRACKING_KEYS = {
    "utm_source","utm_medium","utm_campaign","utm_term","utm_content",
    "gclid","fbclid","yclid","mc_cid","mc_eid","igshid","ref","ref_src"
}
def canonicalize_url(u: str) -> str:
    try:
        u = (u or "").strip()
        if not u.startswith(("http://","https://")):
            return u
        p = urlparse(u)
        scheme = (p.scheme or "https").lower()
        netloc = (p.netloc or "").strip()
        if netloc.endswith(":80") and scheme == "http":
            netloc = netloc[:-3]
        if netloc.endswith(":443") and scheme == "https":
            netloc = netloc[:-4]
        path = re.sub(r"/{2,}", "/", p.path or "/")
        fragment = ""
        q = []
        for k, v in parse_qsl(p.query or "", keep_blank_values=False):
            if not k:
                continue
            kl = k.lower()
            if kl in _TRACKING_KEYS or kl.startswith("utm_"):
                continue
            q.append((k, v))
        q.sort(key=lambda kv: (kv[0].lower(), kv[1]))
        query = urlencode(q, doseq=True)
        params = p.params or ""
        return urlunparse((scheme, netloc, path, params, query, fragment))
    except Exception:
        return u

# ── Robust URL/domain parsing ─────────────────────────────────────────────────
_HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$")

def _normalize_url_like(s: str, default_scheme: str = "https") -> str:
    s = (s or "").strip()
    if not s:
        return ""
    if s.startswith(("http://", "https://")):
        return s
    if s.startswith("//"):
        return f"{default_scheme}:{s}"
    if _HOST_RE.match(s) or ("/" not in s and " " not in s):
        return f"{default_scheme}://{s}"
    return s

def _extract_domain_from_any(s: str) -> str:
    s = (s or "").strip()
    if not s:
        return ""
    try:
        if not s.startswith(("http://","https://")):
            s2 = "https://" + s
        else:
            s2 = s
        h = urlparse(s2).hostname or ""
        h = re.sub(r"^[*]\.", "", h)
        return h
    except Exception:
        pass
    m = re.search(r"([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}", s)
    return re.sub(r"^[*]\.", "", m.group(0)) if m else ""

# ── Dry-run (simülasyon) modu ─────────────────────────────────────────────────
# --dry-run ile açılır: harici araçlar çalıştırılmaz, sadece komutlar gösterilir.
DRY_RUN = False

# ── Scope enforcement ─────────────────────────────────────────────────────────
def _as_ip_network(s: str):
    """Bir string'i IP/CIDR ağı olarak ayrıştırır (maskeyi korur).
    Ham değeri, sonra host-çıkarılmış hâlini dener. Başarısızsa None."""
    import ipaddress
    s = (s or "").strip().strip("[]")
    for cand in (s, (_extract_domain_from_any(s) or "").strip().strip("[]")):
        if not cand:
            continue
        try:
            return ipaddress.ip_network(cand, strict=False)
        except ValueError:
            continue
    return None

def _ip_in_scope_exclusions(target: str, exclude_list) -> bool:
    """Hedef IP/CIDR, out_of_scope_ips listesindeki bir IP/CIDR ile kesişiyor mu?
    Kapsam dışı bir aralığa TAMAMEN giren ya da onu kapsayan hedefleri yakalar."""
    import ipaddress
    if not exclude_list:
        return False
    tnet = _as_ip_network(target)
    if tnet is None:
        return False
    for ex in exclude_list:
        ex = str(ex).strip()
        if not ex:
            continue
        try:
            enet = ipaddress.ip_network(ex, strict=False)
        except ValueError:
            continue
        if tnet.version != enet.version:
            continue
        # kesişim varsa kapsam dışı say
        if tnet.subnet_of(enet) or enet.subnet_of(tnet) or tnet.overlaps(enet):
            return True
    return False

def _expand_cidr_live_hosts(targets: list, cfg: dict, log=None) -> list:
    """CIDR hedeflerini nmap -sn (ping sweep) ile canlı IP'lere genişletir.
    Tek IP/domain hedefleri olduğu gibi bırakılır. Dış ağ pentest'te ölü
    IP'leri taramamak için host discovery adımıdır."""
    max_hosts = int(_cfg_get(cfg, "settings", "max_live_hosts", default=256))
    out = []
    for t in targets:
        net = _as_ip_network(t)
        is_cidr = bool(net is not None and net.num_addresses > 1)
        host = str(net) if is_cidr else t
        if not is_cidr:
            out.append(t)
            continue

        if DRY_RUN:
            print(f"  {C.YELLOW}[DRY-RUN]{C.RESET} {C.DIM}host-discovery:{C.RESET} "
                  f"nmap -sn -n {host} -oG - (CIDR olduğu gibi bırakılır)")
            out.append(t)
            continue

        if not tool_exists("nmap"):
            warn(f"nmap yok — {host} CIDR'i host discovery olmadan olduğu gibi taranacak")
            out.append(t)
            continue

        info(f"Host discovery (nmap -sn) → {host}")
        tmp = BASE_DIR / "output" / f"_hostdisc_{re.sub(r'[^0-9A-Za-z]', '_', host)}.gnmap"
        tmp.parent.mkdir(parents=True, exist_ok=True)
        run_cmd(f"nmap -sn -n -T4 {host} -oG {tmp}",
                timeout=T.get("nmap", 1800), log=log, label="host-discovery", retries=1)
        live = []
        if tmp.exists():
            for ln in tmp.read_text(errors="replace").splitlines():
                m = re.search(r'Host:\s+(\S+).*Status:\s+Up', ln)
                if m:
                    live.append(m.group(1))
            try: tmp.unlink()
            except: pass
        live = list(dict.fromkeys(live))
        if not live:
            warn(f"{host}: canlı host bulunamadı — CIDR olduğu gibi taranacak")
            out.append(t)
            continue
        if len(live) > max_hosts:
            warn(f"{host}: {len(live)} canlı host bulundu, ilk {max_hosts} taranacak (settings.max_live_hosts)")
            live = live[:max_hosts]
        ok(f"{host}: {len(live)} canlı host → ayrı ayrı taranacak")
        out.extend(live)
    # tekilleştir, sıra koru
    return list(dict.fromkeys(out))

def _exclude_ports_arg(cfg: dict, tool: str) -> str:
    """config scope.exclude_ports → ilgili aracın hariç-tutma bayrağı."""
    ports = _cfg_get(cfg, "scope", "exclude_ports", default=[]) or []
    ports = [str(p).strip() for p in ports if str(p).strip()]
    if not ports:
        return ""
    csv = ",".join(ports)
    if tool == "nmap":
        return f" --exclude-ports {csv}"
    if tool == "naabu":
        return f" -exclude-ports {csv}"
    return ""

def _is_ip_target(s: str) -> bool:
    """IPv4, IPv6 veya CIDR bloğu mu? (host adı bir URL içinden gelebilir)"""
    import ipaddress
    s = (s or "").strip()
    if not s:
        return False
    # URL ise host kısmını çıkar
    host = _extract_domain_from_any(s) or s
    host = host.strip().strip("[]")
    for candidate in (host, s):
        candidate = candidate.strip().strip("[]")
        try:
            ipaddress.ip_address(candidate)
            return True
        except ValueError:
            pass
        try:
            ipaddress.ip_network(candidate, strict=False)
            if "/" in candidate:
                return True
        except ValueError:
            pass
    return False

def _expand_targets(raw_list, target_file=None):
    """Domain/IP/CIDR karışık listeyi (ve nmap tarzı -iL dosyasını) tek listede
    normalize eder, yorum/boş satırları atar, tekilleştirir."""
    out = []
    def _add(item):
        item = (item or "").strip()
        if not item or item.startswith("#"):
            return
        out.append(item)
    for it in (raw_list or []):
        _add(it)
    if target_file:
        tf = Path(target_file)
        if not tf.exists():
            err(f"--target-list not found: {tf}"); sys.exit(1)
        for ln in tf.read_text(errors="replace").splitlines():
            # Satır içi/başı yorumları ayıkla (# sonrası atılır), sonra
            # nmap -iL tarzı virgül/boşlukla ayrılmış girdileri böl.
            ln = ln.split("#", 1)[0].strip()
            if not ln:
                continue
            for piece in re.split(r"[,\s]+", ln):
                _add(piece)
    # tekilleştir (sıra korunur)
    return list(dict.fromkeys(out))

# ── v6.5: WAF bypass header strategies (genişletildi) ─────────────────────────
_UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:122.0) Gecko/20100101 Firefox/122.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
]

_FAKE_IPS = [
    "127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1",
    "8.8.8.8", "1.1.1.1",
]

def _pick_ua() -> str:
    return random.choice(_UA_POOL)

def _base_headers(ua: str) -> dict:
    return {
        "User-Agent": ua,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "DNT": "1",
        "Upgrade-Insecure-Requests": "1",
    }

# v6.5: WAF bypass için ek headerlar
def _bypass_headers_extra() -> dict:
    fake_ip = random.choice(_FAKE_IPS)
    return {
        "X-Forwarded-For":   fake_ip,
        "X-Real-IP":         fake_ip,
        "X-Originating-IP":  fake_ip,
        "CF-Connecting-IP":  fake_ip,
        "True-Client-IP":    fake_ip,
        "X-Client-IP":       fake_ip,
    }

_HEADER_STRATEGIES = [
    lambda host, ua: {
        **_base_headers(ua),
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-User": "?1",
    },
    lambda host, ua: {
        **_base_headers(ua),
        **_bypass_headers_extra(),
        "Referer": f"https://{host}/",
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
    },
    lambda host, ua: {
        "User-Agent": ua,
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
        "DNT": "1",
        **_bypass_headers_extra(),
    },
    # v6.5: scanner masquerade strateji
    lambda host, ua: {
        **_base_headers(ua),
        "X-Scanner": "Nessus",
        "X-Security-Scan": "true",
        "Referer": f"https://www.google.com/search?q={host}",
    },
]

def pick_header_strategy(host: str, cfg: dict) -> dict:
    ua = _pick_ua()
    strat = random.choice(_HEADER_STRATEGIES)
    h = strat(host, ua)
    if not bool(_cfg_get(cfg, "settings", "use_referer", default=True)):
        h.pop("Referer", None)
    return h

def _hdr_args_httpx(headers: dict) -> str:
    return "".join([f' -H "{k}: {v}"' for k, v in headers.items()])

# ── WAF fingerprinting ────────────────────────────────────────────────────────
def fingerprint_waf(headers: dict, status: int = 0, body_snip: str = "") -> list:
    h = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    b = (body_snip or "").lower()
    out = set()
    if "cf-ray" in h or "cloudflare" in h.get("server","") or "__cf_bm" in h.get("set-cookie",""):
        out.add("cloudflare")
    if "akamai" in h.get("server","") or "akamai" in h.get("x-akamai-transformed","") or "akamai" in b:
        out.add("akamai")
    if "fastly" in h.get("via","") or "fastly" in h.get("server",""):
        out.add("fastly")
    if "incap_ses" in h.get("set-cookie","") or "incapsula" in h.get("set-cookie","") or "imperva" in b:
        out.add("imperva/incapsula")
    if "sucuri" in h.get("server","") or "sucuri" in b:
        out.add("sucuri")
    if "cloudfront" in h.get("via","") or "x-amz-cf-id" in h or "x-amz-cf-pop" in h:
        out.add("cloudfront")
    if status in (403, 429) and ("captcha" in b or "attention required" in b or "access denied" in b):
        out.add("waf_block_page")
    if "x-waf" in h or "x-sucuri" in h or "x-cdn" in h:
        out.add("waf_hint_header")
    return sorted(out)

# ── CF/WAF-friendly HTTP probe ─────────────────────────────────────────────────
def _get_http_client(cfg: dict):
    settings = (cfg or {}).get("settings", {}) if isinstance(cfg, dict) else {}
    prefer = bool(settings.get("use_curl_cffi", True))
    if prefer and _HAS_CURL_CFFI and _cf_requests is not None:
        return _cf_requests, True
    if _py_requests is not None:
        return _py_requests, False
    return None, False

def http_probe(url: str, cfg: dict, timeout: int = 15) -> dict:
    client, is_cffi = _get_http_client(cfg)
    if client is None:
        return {"ok": False, "error": "no_http_client"}
    settings = (cfg or {}).get("settings", {}) if isinstance(cfg, dict) else {}
    impersonate = settings.get("curl_cffi_impersonate", "chrome110")
    proxy = (settings.get("proxy") or "").strip()
    jitter_max = float(settings.get("jitter_max", 0.0) or 0.0)
    host = _extract_domain_from_any(url) or ""
    headers = pick_header_strategy(host, cfg)
    if jitter_max > 0:
        time.sleep(random.random() * jitter_max)
    try:
        kw = dict(timeout=timeout, allow_redirects=True, headers=headers)
        if proxy:
            kw["proxies"] = {"http": proxy, "https": proxy}
        if is_cffi:
            kw["impersonate"] = impersonate
        r = client.get(url, **kw)
        hdrs = dict(getattr(r, "headers", {}) or {})
        status = int(getattr(r, "status_code", 0) or 0)
        body = ""
        try:
            body = (getattr(r, "text", "") or "")[:1200]
        except Exception:
            body = ""
        waf = fingerprint_waf(hdrs, status=status, body_snip=body)
        return {
            "ok": True,
            "client": "curl_cffi" if is_cffi else "requests",
            "impersonate": impersonate if is_cffi else None,
            "url": url,
            "final_url": str(getattr(r, "url", url)),
            "status": status,
            "server": hdrs.get("server") or hdrs.get("Server") or "",
            "content_type": hdrs.get("content-type") or hdrs.get("Content-Type") or "",
            "len": int(getattr(r, "content", b"") and len(getattr(r, "content", b"")) or 0),
            "headers": {k: str(v)[:500] for k, v in list(hdrs.items())[:50]},
            "proxy": proxy or "",
            "waf_fingerprint": waf,
        }
    except Exception as e:
        return {"ok": False, "client": "curl_cffi" if is_cffi else "requests",
                "error": str(e), "url": url, "proxy": proxy or ""}

# ── File utilities ────────────────────────────────────────────────────────────
def _count_lines(path):
    if not path or not Path(path).exists():
        return 0
    try:
        n = 0
        with Path(path).open("r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.strip():
                    n += 1
        return n
    except:
        return 0

def write_lines(path, lines):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    clean = [strip_ansi((l or "").strip()) for l in lines if strip_ansi((l or "").strip())]
    Path(path).write_text("\n".join(clean) + ("\n" if clean else ""), encoding="utf-8")
    return len(clean)

def checkpoint(path, lines, label):
    n = write_lines(path, lines)
    ok(f"Checkpoint [{label}]: {n:,} entries → {Path(path).name}")
    return n

def _help_text(name):
    results = []
    for args in [[name, "-h"], [name, "--help"]]:
        try:
            p = subprocess.run(args, capture_output=True, text=True, timeout=10)
            combined = (p.stdout or "") + (p.stderr or "")
            if combined.strip():
                results.append(combined)
        except:
            pass
    return "\n".join(results)

def dedup_files_normalized(src_paths, dst, filter_fn=None, normalize_fn=None):
    seen = set()
    count = 0
    Path(dst).parent.mkdir(parents=True, exist_ok=True)
    with Path(dst).open("w", encoding="utf-8") as out:
        for src in src_paths:
            if not src or not Path(src).exists():
                continue
            with Path(src).open("r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = strip_ansi(line.strip())
                    if not line or line.startswith("#"):
                        continue
                    if filter_fn and not filter_fn(line):
                        continue
                    key = normalize_fn(line) if normalize_fn else line
                    if not key:
                        continue
                    if key in seen:
                        continue
                    seen.add(key)
                    out.write(key + "\n")
                    count += 1
    return count

def merge_unique_lines(dest: Path, sources: list):
    seen = set()
    lines = []
    if dest.exists():
        for ln in dest.read_text(errors="replace").splitlines():
            ln = strip_ansi(ln.strip())
            if ln:
                seen.add(ln); lines.append(ln)
    for s in sources:
        if not s or not s.exists():
            continue
        for ln in s.read_text(errors="replace").splitlines():
            ln = strip_ansi(ln.strip())
            if not ln:
                continue
            if ln in seen:
                continue
            seen.add(ln); lines.append(ln)
    write_lines(dest, lines)
    return len(lines)

# ── URL Categorisation (SQLite streaming) ─────────────────────────────────────
def categorise_streaming(url_file, out_dir):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    cats = ["params", "reflection", "forms", "admin", "login", "api", "sensitive", "other"]
    db_path = out_dir / ".categorise_dedup.sqlite"
    if db_path.exists():
        try: db_path.unlink()
        except: pass
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("CREATE TABLE IF NOT EXISTS seen (cat TEXT NOT NULL, url TEXT NOT NULL, PRIMARY KEY(cat, url));")
    conn.commit()
    handles = {c: (out_dir / f"{c}.txt").open("w", encoding="utf-8") for c in cats}
    counts  = {c: 0 for c in cats}

    def _w(cat, url):
        try:
            cur = conn.execute("INSERT OR IGNORE INTO seen(cat,url) VALUES(?,?)", (cat, url))
            if cur.rowcount == 1:
                handles[cat].write(url + "\n")
                counts[cat] += 1
        except Exception:
            handles[cat].write(url + "\n")
            counts[cat] += 1

    batch = 0
    try:
        with Path(url_file).open("r", encoding="utf-8", errors="replace") as f:
            for raw in f:
                url = strip_ansi(raw.strip())
                if not url or not url.startswith("http"):
                    continue
                try:
                    parsed = urlparse(url)
                    path   = parsed.path
                    qs     = parsed.query
                except:
                    continue
                if _PAT_SKIP.search(path):
                    continue
                if _PAT_SENSITIVE.search(path): _w("sensitive", url)
                if _PAT_ADMIN.search(path):     _w("admin", url)
                if _PAT_LOGIN.search(path):     _w("login", url)
                if _PAT_API.search(path):       _w("api", url)
                if qs:
                    _w("params", url)
                    if _PAT_PARAM.search("?" + qs):
                        _w("reflection", url)
                elif _PAT_FORM.search(path):
                    _w("forms", url)
                elif not any([_PAT_SENSITIVE.search(path), _PAT_ADMIN.search(path),
                              _PAT_LOGIN.search(path), _PAT_API.search(path)]):
                    _w("other", url)
                batch += 1
                if batch % 2000 == 0:
                    conn.commit()
    finally:
        try:
            conn.commit()
            conn.close()
        except:
            pass
        for h in handles.values():
            try: h.close()
            except: pass
        try:
            db_path.unlink()
        except:
            pass
    return counts

# ── run_cmd ───────────────────────────────────────────────────────────────────
def run_cmd(cmd, out_file=None, timeout=120, log=None, label="",
            silent=False, stream=False, retries=2, retry_delay=5):
    if _INT.hard():
        return False, ""
    if DRY_RUN:
        lbl = label or (cmd[0] if isinstance(cmd, list) else str(cmd).split()[0])
        shown = cmd if isinstance(cmd, str) else " ".join(cmd)
        print(f"  {C.YELLOW}[DRY-RUN]{C.RESET} {C.DIM}{lbl}:{C.RESET} {shown}")
        if log:
            log.info(f"[DRY-RUN] {shown}")
        return True, ""
    _attempt = 0
    while True:
        _ok, _txt = _run_once(cmd, out_file=out_file, timeout=timeout,
                              log=log, label=label, silent=silent, stream=stream,
                              attempt=_attempt)
        if _INT.hard() or _INT.interrupted():
            return _ok, _txt
        file_lines = _count_lines(out_file) if (out_file and Path(out_file).exists() and Path(out_file).stat().st_size > 0) else 0
        stdout_lines = len([l for l in (_txt or "").splitlines() if l.strip()])
        lc = file_lines or stdout_lines
        if lc > 0 or _attempt >= retries:
            return _ok, _txt
        _attempt += 1
        lbl = label or cmd.split()[0]
        print(
            f"  {C.YELLOW}↻{C.RESET} {C.DIM}{lbl}{C.RESET} — "
            f"{C.YELLOW}0 lines, retry {_attempt}/{retries}{C.RESET} "
            f"{C.DIM}(waiting {retry_delay}s...){C.RESET}",
            flush=True
        )
        if log:
            log.warning(f"RETRY {_attempt}/{retries}: {lbl} — 0 lines")
        time.sleep(retry_delay)
        if out_file and Path(out_file).exists():
            try: Path(out_file).unlink()
            except: pass

def _run_once(cmd, out_file=None, timeout=120, log=None, label="",
              silent=False, stream=False, attempt=0):
    if _INT.hard():
        return False, ""
    label = label or (cmd[0] if isinstance(cmd, list) else cmd.split()[0])
    start = time.time()
    if not silent:
        sub(f"{label}...")

    proc_ref    = [None]
    stdout_buf  = [b""]
    stderr_buf  = [b""]
    timed_out   = [False]
    ctrl_killed = [False]

    def _worker():
        try:
            shell = isinstance(cmd, str)
            p = subprocess.Popen(cmd, shell=shell,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            proc_ref[0] = p
            out, err_out = p.communicate()
            stdout_buf[0] = out or b""
            stderr_buf[0] = err_out or b""
        except Exception as ex:
            stderr_buf[0] = str(ex).encode()

    worker      = threading.Thread(target=_worker, daemon=True)
    stop_spin   = threading.Event()
    spin_thread = threading.Thread(target=_spinner, args=(stop_spin, label), daemon=True)
    worker.start()
    if not silent:
        spin_thread.start()
    for _ in range(int(timeout / 0.2)):
        worker.join(0.2)
        if not worker.is_alive():
            break
        if _INT.interrupted() or _INT.hard():
            ctrl_killed[0] = True
            if proc_ref[0]:
                try: proc_ref[0].kill(); proc_ref[0].wait(2)
                except: pass
            worker.join(2)
            break
    else:
        if worker.is_alive():
            timed_out[0] = True
            if proc_ref[0]:
                try: proc_ref[0].kill(); proc_ref[0].wait(3)
                except: pass
            worker.join(3)
    stop_spin.set()
    if not silent:
        spin_thread.join(0.5)
    elapsed = round(time.time() - start, 1)
    rc      = proc_ref[0].returncode if proc_ref[0] else -1
    txt     = stdout_buf[0].decode("utf-8", errors="replace")
    etxt    = stderr_buf[0].decode("utf-8", errors="replace")
    if out_file:
        Path(out_file).parent.mkdir(parents=True, exist_ok=True)
        if txt.strip():
            Path(out_file).write_text(txt, encoding="utf-8", errors="replace")
    lc = (_count_lines(out_file) if (out_file and Path(out_file).exists())
          else len([l for l in txt.splitlines() if l.strip()]))
    if log:
        log.info(f"CMD: {cmd} | rc={rc} | {elapsed}s | lines={lc}")
        if etxt.strip():
            log.debug(f"STDERR: {strip_ansi(etxt)[:900]}")
    if not silent:
        if ctrl_killed[0]:
            warn(f"{label} stopped ({elapsed}s)")
        elif timed_out[0]:
            warn(f"{label} timed out ({timeout}s) — skipping")
        elif rc == 0:
            ok(f"{label} ({elapsed}s) — {lc:,} lines")
        else:
            warn(f"{label} exit {rc} ({elapsed}s)")
    _INT.reset()
    return (not timed_out[0] and not ctrl_killed[0] and rc == 0), txt


# ── Streaming tool runner ─────────────────────────────────────────────────────
def _stream_tool(cmd, timeout: int, log=None, label: str = "",
                 line_cb=None) -> tuple:
    if _INT.hard():
        return -1, 0, True
    start       = time.time()
    total_lines = [0]
    rc          = [-1]
    killed      = [False]
    proc_ref    = [None]
    stop_spin  = threading.Event()
    spin_label = label or (cmd[0] if isinstance(cmd, list) else cmd.split()[0])

    def _spin_ticker():
        frames = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
        i = 0
        if not sys.stdout.isatty():
            return
        while not stop_spin.is_set():
            elapsed = round(time.time() - start, 0)
            sys.stdout.write(
                f"\r  {C.CYAN}{frames[i % len(frames)]}{C.RESET} "
                f"{C.DIM}{spin_label}{C.RESET} "
                f"{C.DIM}processing {total_lines[0]:,} lines{C.RESET} "
                f"{C.DIM}{int(elapsed)}s{C.RESET}   "
            )
            sys.stdout.flush()
            i += 1
            time.sleep(0.12)
        sys.stdout.write(f"\r{' ' * 72}\r")
        sys.stdout.flush()

    spin_thread = threading.Thread(target=_spin_ticker, daemon=True)

    def _reader():
        try:
            _shell = isinstance(cmd, str)
            p = subprocess.Popen(
                cmd, shell=_shell,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                bufsize=0,
                env={**os.environ, "PYTHONUNBUFFERED": "1", "TERM": "dumb"}
            )
            proc_ref[0] = p
            buf = b""
            while True:
                chunk = p.stdout.read(256)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line_b, buf = buf.split(b"\n", 1)
                    raw = line_b.decode("utf-8", errors="replace")
                    line = strip_ansi(raw.rstrip())
                    if not line:
                        continue
                    total_lines[0] += 1
                    if line_cb:
                        line_cb(line)
            p.wait()
            rc[0] = p.returncode
        except Exception as ex:
            if log:
                log.warning(f"_stream_tool reader error: {ex}")
            rc[0] = -1

    reader_thread = threading.Thread(target=_reader, daemon=True)
    if log:
        log.info(f"[START] {cmd}")
    reader_thread.start()
    spin_thread.start()
    deadline = start + timeout
    while reader_thread.is_alive():
        reader_thread.join(0.3)
        if _INT.interrupted() or _INT.hard():
            killed[0] = True
            if proc_ref[0]:
                try:
                    proc_ref[0].kill()
                    proc_ref[0].wait(3)
                except Exception:
                    pass
            break
        if time.time() > deadline:
            warn(f"{spin_label} timeout ({timeout}s) — stopping")
            killed[0] = True
            if proc_ref[0]:
                try:
                    proc_ref[0].kill()
                    proc_ref[0].wait(3)
                except Exception:
                    pass
            break
    stop_spin.set()
    spin_thread.join(1.0)
    reader_thread.join(2.0)
    elapsed = round(time.time() - start, 1)
    if log:
        log.info(f"[STREAM] {cmd} | rc={rc[0]} | {elapsed}s | lines={total_lines[0]}")
    if killed[0]:
        warn(f"{spin_label} stopped ({elapsed}s) — {total_lines[0]:,} lines read")
    else:
        ok(f"{spin_label} done ({elapsed}s) — {total_lines[0]:,} lines")
    _INT.reset()
    return rc[0], total_lines[0], killed[0]


# ══════════════════════════════════════════════════════════════════════════════
class OneAttackPipeline:
    def __init__(self, target, cfg, resume=False, url_targets=None):
        self.target      = target.strip()
        self.is_ip       = _is_ip_target(self.target)
        self.cfg         = cfg
        self.ts          = datetime.now().strftime("%Y%m%d_%H%M%S")
        # IP/CIDR hedeflerde dosya adı için '/' ve ':' güvenli hale getirilir
        _safe_name       = re.sub(r"[^0-9A-Za-z._-]", "_", self.target)
        self.resume      = resume
        # --resume: aynı hedefe ait en son çıktı klasörünü tekrar kullan.
        prev = _find_latest_output(_safe_name) if resume else None
        if prev is not None:
            self.out = prev
            self.ts  = prev.name[len(_safe_name) + 1:] or self.ts
            ok(f"Resume: mevcut çıktı klasörü kullanılıyor → {prev.name}")
        else:
            if resume:
                warn(f"Resume istendi ama '{self.target}' için önceki çalışma bulunamadı — yeni klasör oluşturuluyor")
            self.out = BASE_DIR / "output" / f"{_safe_name}_{self.ts}"
        self.url_targets = url_targets or []
        self.summary     = {}
        self.log         = None

        self.katana_needs_sudo = False
        self.katana_available  = tool_exists("katana")

        self.adapt_mult      = 1.0
        self.waf_fingerprint = []
        self.block_ratio     = 0.0
        self.adaptive_events = []
        self.reruns          = {}

        for d in ["01_oneattack", "02_subdomains", "03_alive", "04_urls",
                  "05_categorized", "06_services", "07_deepweb", "checkpoints"]:
            (self.out / d).mkdir(parents=True, exist_ok=True)

        self.log = setup_logger(self.out / "pipeline.log")
        atexit.register(self._emergency_save)
        self._precheck_katana_permission()

    def _emergency_save(self):
        try:
            sf = self.out / "SUMMARY.json"
            if not sf.exists():
                sf.write_text(
                    json.dumps({"target": self.target, "stages": self.summary,
                                "adaptive_events": self.adaptive_events,
                                "note": "emergency"}, indent=2, default=str),
                    encoding="utf-8"
                )
        except:
            pass

    def _cp(self, name):    return self.out / "checkpoints" / f"{name}.txt"
    def _cp_ok(self, name):
        p = self._cp(name)
        return self.resume and p.exists() and p.stat().st_size > 0

    def _is_root(self) -> bool:
        try:
            return os.geteuid() == 0
        except Exception:
            return False

    def _precheck_katana_permission(self):
        if not self.katana_available:
            return
        try:
            r = subprocess.run("katana -version", shell=True, capture_output=True, text=True, timeout=5)
            out = (r.stdout or "") + (r.stderr or "")
            if "permission denied" in out.lower() or "could not read flags" in out.lower():
                self.katana_needs_sudo = True
                if not self._is_root():
                    warn("katana requires sudo on this system.")
        except Exception:
            pass

    def _resolve_ip(self, domain: str) -> str:
        # Hedef zaten bir IP ise doğrudan kendisini kullan (çözüm gerekmez)
        if _is_ip_target(domain):
            host = _extract_domain_from_any(domain) or domain
            return host.strip().strip("[]")
        for cmd in [
            f"dig +short {domain} | grep -E '^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$' | head -1",
            f"host {domain} | grep 'has address' | head -1 | awk '{{print $NF}}'",
        ]:
            try:
                r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
                ip = r.stdout.strip()
                if ip and re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
                    return ip
            except:
                pass
        try:
            import socket
            ip = socket.gethostbyname(domain)
            if ip and ip != domain:
                return ip
        except:
            pass
        return ""

    # ── Adaptive tuning (v6.5: exponential backoff) ───────────────────────────
    def _apply_adaptive(self, reason: str, extra_backoff: float = 1.0):
        if not bool(_cfg_get(self.cfg, "settings", "adaptive_rate", default=True)):
            return
        floor = float(_cfg_get(self.cfg, "settings", "adaptive_floor_mult", default=0.25))
        before = float(self.adapt_mult)
        # v6.5: exponential — her çağrıda daha agresif düşüş
        decay = 0.65 * float(extra_backoff)
        self.adapt_mult = max(floor, min(self.adapt_mult, 1.0) * decay)
        after = float(self.adapt_mult)
        evt = {
            "ts": datetime.now().isoformat(timespec="seconds"),
            "reason": reason,
            "mult_before": round(before, 4),
            "mult_after": round(after, 4),
        }
        self.adaptive_events.append(evt)
        warn(f"Adaptive rate ({reason}). Multiplier: {before:.2f} → {after:.2f}")

    def _tuned_threads(self, base: int, cap: int) -> int:
        base = int(base); cap = int(cap)
        v = max(1, int(round(base * self.adapt_mult)))
        return min(max(1, v), cap)

    def _tuned_rate(self, base: int, cap: int) -> int:
        base = int(base); cap = int(cap)
        v = max(1, int(round(base * self.adapt_mult)))
        return min(max(1, v), cap)

    def _tuned_delay_ms(self, base_rate: int) -> int:
        base_rate = max(1, int(base_rate))
        base_delay = int(1000 / base_rate)
        if self.adapt_mult >= 0.99:
            return max(1, base_delay)
        scale = (1.0 / max(self.adapt_mult, 0.15))
        return int(max(1, base_delay * scale))

    def _should_rerun(self, tool_key: str) -> bool:
        if not bool(_cfg_get(self.cfg, "settings", "rerun_on_block", default=True)):
            return False
        max_r = int(_cfg_get(self.cfg, "settings", "rerun_max", default=1))
        return int(self.reruns.get(tool_key, 0)) < max_r

    def _pause_before_rerun(self):
        sec = int(_cfg_get(self.cfg, "settings", "rerun_pause_sec", default=6))
        if sec > 0:
            sub(f"Cooling down: {sec}s")
            time.sleep(sec)

    # ── KATANA Faz 1 yardımcısı: DNS/e-posta güvenliği + ASN/BGP ───────────────
    def _recon_dns_email(self, tgt: str, target_ip: str, d: Path):
        """DNS kayıtları (A/AAAA/NS/MX/SOA/TXT), e-posta güvenliği (SPF/DMARC)
        ve Team Cymru üzerinden ASN/BGP bilgisini toplar. KATANA Faz 1 (Recon)."""
        # ASN / BGP — hem IP hem domain için (Team Cymru IP→ASN whois servisi)
        ip_for_asn = target_ip or ""
        if not ip_for_asn and not self.is_ip and tool_exists("dig"):
            _, o = run_cmd(f"dig +short {tgt} A | head -1", timeout=15,
                           log=self.log, label="dig-a", silent=True, retries=0)
            ip_for_asn = (o or "").strip().splitlines()[0].strip() if (o or "").strip() else ""
        if ip_for_asn and tool_exists("whois"):
            info(f"ASN/BGP lookup (Team Cymru) → {ip_for_asn}")
            run_cmd(
                f'whois -h whois.cymru.com " -v {ip_for_asn}"',
                out_file=d / "asn.txt", timeout=30, log=self.log, label="asn", retries=1
            )

        # DNS + e-posta güvenliği yalnızca domain hedeflerinde anlamlı
        if self.is_ip:
            return
        if not tool_exists("dig"):
            sub("dig (dnsutils) yok — DNS/e-posta recon atlandı")
            return

        info("DNS & e-posta güvenliği recon (A/NS/MX/SOA/SPF/DMARC)")
        lines = []
        queries = [
            ("A",     f"dig +short {tgt} A"),
            ("AAAA",  f"dig +short {tgt} AAAA"),
            ("NS",    f"dig +short {tgt} NS"),
            ("MX",    f"dig +short {tgt} MX"),
            ("SOA",   f"dig +short {tgt} SOA"),
            ("TXT",   f"dig +short {tgt} TXT"),
            ("DMARC", f"dig +short _dmarc.{tgt} TXT"),
        ]
        results = {}
        for label, cmd in queries:
            _, o = run_cmd(cmd, timeout=20, log=self.log, label=f"dig-{label.lower()}",
                           silent=True, retries=0)
            o = (o or "").strip()
            results[label] = o
            lines.append(f"=== {label} ===\n{o or '(kayıt yok)'}\n")

        # E-posta güvenliği değerlendirmesi (SPF / DMARC / MX)
        txt = results.get("TXT", "")
        spf   = "yes" if re.search(r'v=spf1', txt, re.I) else "no"
        dmarc = "yes" if re.search(r'v=DMARC1', results.get("DMARC", ""), re.I) else "no"
        has_mx = "yes" if results.get("MX", "").strip() else "no"
        lines.append(f"=== EMAIL SECURITY ===\nSPF: {spf}\nDMARC: {dmarc}\nMX: {has_mx}\n")

        if not DRY_RUN:
            (d / "dns_email.txt").write_text("\n".join(lines), encoding="utf-8", errors="replace")
        # bulgu: SPF/DMARC eksikliği (dış ağ e-posta spoofing riski)
        findings = []
        if spf == "no":   findings.append("SPF kaydı YOK (e-posta spoofing riski)")
        if dmarc == "no": findings.append("DMARC kaydı YOK (e-posta spoofing riski)")
        if findings:
            for f in findings:
                warn(f"E-posta güvenliği: {f}")
        else:
            ok("E-posta güvenliği: SPF + DMARC mevcut")
        self.summary.setdefault("stage1_recon", {})["email_security"] = {
            "spf": spf, "dmarc": dmarc, "mx": has_mx, "findings": findings}

    # ── Stage 1 ───────────────────────────────────────────────────────────────
    def stage1_oneattack(self):
        stage(1, "Initial Attack")
        d   = self.out / "01_oneattack"
        tgt = self.target
        target_ip = self._resolve_ip(tgt)
        if target_ip:
            ok(f"IP resolved: {tgt} → {target_ip}")
        else:
            warn("IP resolution failed — continuing with domain")
        if DRY_RUN:
            print(f"  {C.YELLOW}[DRY-RUN]{C.RESET} {C.DIM}http_probe:{C.RESET} GET https://{tgt}")
        try:
            probe = {} if DRY_RUN else http_probe(f"https://{tgt}", self.cfg, timeout=12)
            if not DRY_RUN:
                (d / "http_probe.json").write_text(json.dumps(probe, ensure_ascii=False, indent=2), encoding="utf-8")
            if probe.get("ok"):
                ok(f"HTTP probe: {probe.get('status')} ({probe.get('client')}) "
                   f"server={probe.get('server','?')} len={probe.get('len','?')}")
                waf = probe.get("waf_fingerprint") or []
                if waf:
                    self.waf_fingerprint = list(waf)
                    sub(f"WAF fingerprint: {', '.join(waf)}")
                if int(probe.get("status") or 0) in (403, 429):
                    self._apply_adaptive("probe got 403/429")
            else:
                sub(f"HTTP probe failed: {probe.get('error')}")
        except Exception:
            pass
        run_cmd(
            f"whois {tgt} 2>/dev/null || whois -H {tgt} 2>/dev/null || true",
            out_file=d / "whois.txt", timeout=T["whois"],
            log=self.log, label="whois", retries=2, retry_delay=5
        )
        # ── KATANA Faz 1: DNS / e-posta güvenliği + ASN/BGP recon ──────────────
        self._recon_dns_email(tgt, target_ip, d)
        if tool_exists("whatweb"):
            run_cmd(
                f"whatweb {tgt} -a 3 --open-timeout=10 --read-timeout=30 --log-verbose={d}/whatweb.txt",
                timeout=T["whatweb"], log=self.log, label="whatweb"
            )
        else:
            sub("whatweb not found")
        if tool_exists("wafw00f"):
            ok1, o1 = run_cmd(f"wafw00f https://{tgt} -a",
                              timeout=T["wafw00f"], log=self.log, label="wafw00f")
            if not ok1 or not o1.strip():
                _, o1 = run_cmd(f"wafw00f http://{tgt} -a",
                                timeout=T["wafw00f"], log=self.log, label="wafw00f-http")
            if o1.strip():
                (d / "wafw00f.txt").write_text(o1, encoding="utf-8", errors="replace")
        else:
            sub("wafw00f not found")
        if tool_exists("nmap") and _perf(self.cfg, "initial_nmap", True):
            nmap_target = target_ip if target_ip else tgt
            excl = _exclude_ports_arg(self.cfg, "nmap")
            top = int(_perf(self.cfg, "initial_nmap_top_ports", 1000))
            # Hızlı ön tarama (top-ports). IP hedeflerinde tam 65535 port taraması
            # + servise özel enumeration ayrı bir aşamada (stage6) naabu ile yapılır.
            run_cmd(
                f"nmap -sV -sC --open -T4 --top-ports {top}{excl} {nmap_target} -oN {d}/nmap.txt",
                timeout=T["nmap"], log=self.log, label="nmap", retries=1, retry_delay=5
            )
        elif tool_exists("nmap"):
            sub("nmap ön taraması devre dışı (performance.initial_nmap=false)")
        else:
            sub("nmap not found")
        # theHarvester bir alan adı gerektirir — IP/CIDR hedeflerinde atlanır.
        if self.is_ip:
            sub("IP/CIDR target — theHarvester skipped (domain gerektirir)")
        elif tool_exists("theHarvester"):
            run_cmd(
                f"theHarvester -d {tgt} -b bing,duckduckgo,crtsh,dnsdumpster,hackertarget -f {d}/theharvester",
                timeout=T["harvester"], log=self.log, label="theHarvester"
            )
        else:
            sub("theHarvester not found")
        if has_valid_api_key(self.cfg, "shodan") and tool_exists("shodan"):
            ok2, _ = run_cmd("shodan info", timeout=10, log=self.log, label="shodan-check", silent=True, retries=0)
            if ok2:
                st = target_ip if target_ip else f"$(dig +short {tgt} | head -1)"
                run_cmd(f"shodan host {st}", out_file=d / "shodan.txt", timeout=T["shodan"], log=self.log, label="shodan")
        else:
            sub("shodan not configured")

        # ── Bulut varlık keşfi (cloud_enum) — S3/Azure/GCP public depolama ─────
        # Marka/keyword tabanlı olduğundan yalnızca domain hedeflerinde çalışır.
        if _perf(self.cfg, "cloud_recon", True) and not self.is_ip:
            if tool_exists("cloud_enum"):
                keyword = tgt.split(".")[0]   # ör. "example.com" → "example"
                cf = d / "cloud_enum.txt"
                info(f"cloud_enum → '{keyword}' (AWS/Azure/GCP public varlıklar)")
                run_cmd(f"cloud_enum -k {keyword} -k {tgt} -l {cf}",
                        timeout=T["cloud_enum"], log=self.log, label="cloud_enum", retries=0)
            else:
                sub("cloud_enum not found — bulut varlık keşfi atlandı")
        elif _perf(self.cfg, "cloud_recon", True) and self.is_ip:
            sub("cloud_enum atlandı (IP hedefi — marka/keyword gerektirir)")

        self.summary["stage1"] = {"status": "done", "target_ip": target_ip or "unknown", "waf_fingerprint": self.waf_fingerprint}
        checkpoint(self._cp("stage1_done"), [tgt], "stage1")

    # ── Stage 2 ───────────────────────────────────────────────────────────────
    def stage2_subdomains(self):
        stage(2, "Subdomain Enumeration")
        d   = self.out / "02_subdomains"
        tgt = self.target
        # IP/CIDR hedeflerinde subdomain enumeration anlamsızdır — IP'nin
        # kendisini tek "host" olarak besler ve pipeline'ın devamı IP üzerinde çalışır.
        if self.is_ip:
            sub("IP/CIDR target — subdomain enumeration skipped")
            final = [tgt]
            n = checkpoint(self._cp("stage2_subdomains"), final, "subdomains")
            self.summary["stage2"] = {"status": "done", "count": n, "note": "ip_target"}
            ok(f"IP target seeded as host: {tgt}")
            return
        if self._cp_ok("stage2_subdomains"):
            n = _count_lines(self._cp("stage2_subdomains"))
            self.summary["stage2"] = {"status": "done", "count": n, "note": "resumed"}
            ok(f"Stage 2 resumed — {n:,} subdomains")
            return
        out_files = []
        if tool_exists("subfinder"):
            f = d / "subfinder.txt"
            run_cmd(f"subfinder -d {tgt} -all -o {f}",
                    timeout=T["subfinder"], log=self.log, label="subfinder", retries=2, retry_delay=5)
            out_files.append(f)
        else:
            sub("subfinder not found")
        if tool_exists("assetfinder"):
            f = d / "assetfinder.txt"
            run_cmd(f"assetfinder --subs-only {tgt}", out_file=f,
                    timeout=T["assetfinder"], log=self.log, label="assetfinder", retries=2, retry_delay=5)
            out_files.append(f)
        else:
            sub("assetfinder not found")
        f = d / "sublist3r.txt"
        sl3r = next((p for p in [Path("/opt/Sublist3r/sublist3r.py")] if p.exists()), None)
        if tool_exists("sublist3r"):
            run_cmd(f"sublist3r -d {tgt} -o {f}", timeout=T["sublist3r"], log=self.log, label="sublist3r")
            out_files.append(f)
        elif sl3r:
            py = str(VENV_PY) if VENV_PY.exists() else "python3"
            run_cmd(f"{py} {sl3r} -d {tgt} -o {f}", timeout=T["sublist3r"], log=self.log, label="sublist3r")
            out_files.append(f)
        else:
            sub("sublist3r not found")
        if tool_exists("findomain"):
            f = d / "findomain.txt"
            run_cmd(f"findomain -t {tgt} -q", out_file=f,
                    timeout=T["findomain"], log=self.log, label="findomain", retries=2, retry_delay=5)
            out_files.append(f)
        else:
            sub("findomain not found")
        raw_f  = d / "all_raw.txt"
        dom_re = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9\-\.]{0,251}[a-zA-Z0-9]$')
        def _okf(l: str) -> bool:
            if not dom_re.match(l): return False
            l = l.lower()
            t = tgt.lower()
            return (l == t) or l.endswith("." + t)
        seen = set()
        Path(raw_f).parent.mkdir(parents=True, exist_ok=True)
        with Path(raw_f).open("w", encoding="utf-8") as out:
            for src in out_files:
                if not src.exists(): continue
                for ln in src.read_text(errors="replace").splitlines():
                    ln = strip_ansi(ln.strip())
                    if not ln or ln.startswith("#"): continue
                    if not _okf(ln): continue
                    if ln in seen: continue
                    seen.add(ln)
                    out.write(ln + "\n")
        lines = [l.strip() for l in raw_f.read_text(errors="ignore").splitlines() if l.strip()]
        if tgt not in lines:
            lines.insert(0, tgt)
            write_lines(raw_f, lines)
        final = [l.strip() for l in raw_f.read_text(errors="ignore").splitlines() if l.strip()]

        # ── Aktif DNS: brute-force (puredns/massdns) + permütasyon (alterx/dnsgen) ──
        active = self._active_dns_enum(tgt, d, final)
        if active:
            merged = list(dict.fromkeys(final + active))
            gained = len(merged) - len(final)
            final = merged
            write_lines(raw_f, final)
            ok(f"Aktif DNS: +{gained:,} yeni subdomain (toplam {len(final):,})")

        n = checkpoint(self._cp("stage2_subdomains"), final, "subdomains")
        info(f"Total unique subdomains: {n:,}")
        self.summary["stage2"] = {"status": "done", "count": n}

    def _active_dns_enum(self, tgt: str, d: Path, passive: list) -> list:
        """Aktif DNS keşfi: puredns/massdns ile kelime listesi brute-force +
        alterx/dnsgen ile permütasyon üretip çözümleme. Yalnızca çözülen (canlı)
        subdomain'leri döndürür. Araç kurulu değilse ilgili adım atlanır."""
        resolved = []
        wl  = (_cfg_get(self.cfg, "tools", "dns_wordlist", default="") or "").strip()
        res = (_cfg_get(self.cfg, "tools", "resolvers",    default="") or "").strip()

        def _puredns_resolve(candidates_file: Path, label: str) -> list:
            """puredns resolve → yoksa massdns'e düş. Çözülen host'ları döndürür."""
            out_f = d / f"{label}_resolved.txt"
            if tool_exists("puredns"):
                rflag = f" -r {res}" if res and Path(res).exists() else ""
                run_cmd(f"puredns resolve {candidates_file}{rflag} -q --write {out_f}",
                        timeout=T["puredns"], log=self.log, label=f"puredns-{label}", retries=0)
            elif tool_exists("massdns") and res and Path(res).exists():
                raw = d / f"{label}_massdns.txt"
                run_cmd(f"massdns -r {res} -t A -o S -w {raw} {candidates_file}",
                        timeout=T["massdns"], log=self.log, label=f"massdns-{label}", retries=0)
                if raw.exists():
                    hosts = set()
                    for ln in raw.read_text(errors="replace").splitlines():
                        h = ln.split(" ", 1)[0].rstrip(".")
                        if h:
                            hosts.add(h)
                    write_lines(out_f, sorted(hosts))
            else:
                return []
            if DRY_RUN:
                return [f"dev.{tgt}", f"staging.{tgt}"]
            return [l.strip() for l in out_f.read_text(errors="ignore").splitlines()] if out_f.exists() else []

        # 1) Kelime listesi brute-force: <word>.<tgt> adaylarını üret → çözümle
        if _perf(self.cfg, "active_dns_brute", True):
            if (tool_exists("puredns") or tool_exists("massdns")) and wl and (Path(wl).exists() or DRY_RUN):
                info(f"Aktif DNS brute-force (puredns/massdns) — kelime listesi: {Path(wl).name}")
                cand = d / "brute_candidates.txt"
                try:
                    words = Path(wl).read_text(errors="replace").splitlines() if Path(wl).exists() else ["dev", "staging", "test"]
                    write_lines(cand, [f"{w.strip()}.{tgt}" for w in words if w.strip() and not w.startswith("#")])
                    resolved += _puredns_resolve(cand, "brute")
                except Exception as e:
                    warn(f"DNS brute hazırlık hatası: {e}")
            else:
                sub("Aktif DNS brute atlandı (puredns/massdns yok ya da dns_wordlist tanımsız)")

        # 2) Permütasyon: bulunan subdomain'lerden yeni varyasyonlar üret → çözümle
        if _perf(self.cfg, "dns_permutation", True) and passive:
            perm = d / "permutations.txt"
            base_in = d / "perm_input.txt"
            write_lines(base_in, passive)
            if tool_exists("alterx"):
                info("DNS permütasyon (alterx)")
                run_cmd(f"alterx -l {base_in} -o {perm}",
                        timeout=T["alterx"], log=self.log, label="alterx", retries=0)
            elif tool_exists("dnsgen"):
                info("DNS permütasyon (dnsgen)")
                run_cmd(f"cat {base_in} | dnsgen - > {perm}",
                        timeout=T["dnsgen"], log=self.log, label="dnsgen", retries=0)
            else:
                sub("Permütasyon atlandı (alterx/dnsgen yok)")
            if perm.exists() and perm.stat().st_size > 0:
                resolved += _puredns_resolve(perm, "perm")

        # yalnızca hedef kapsamındaki (subdomain'i olan) sonuçları tut
        t = tgt.lower()
        return [h for h in dict.fromkeys(resolved)
                if h and (h.lower() == t or h.lower().endswith("." + t))]

    def _nmap_web_ports(self) -> list:
        """stage1 nmap.txt çıktısından açık web (http/https) portlarını çıkarır.
        Bu portlar httpx taramasına dinamik olarak eklenir (standart dışı web
        servislerinin — ör. 7001, 5601 — canlı host tespitine girmesi için)."""
        nmap_txt = self.out / "01_oneattack" / "nmap.txt"
        if DRY_RUN:
            return ["7001", "5601"]
        if not nmap_txt.exists():
            return []
        ports = []
        port_re = re.compile(r'^\s*(\d{1,5})/tcp\s+open\s+(\S+)')
        web_re  = re.compile(r'http|https|web|ssl|proxy', re.I)
        for ln in nmap_txt.read_text(errors="replace").splitlines():
            m = port_re.match(strip_ansi(ln))
            if m and web_re.search(m.group(2)):
                ports.append(m.group(1))
        return list(dict.fromkeys(ports))

    # ── Stage 3 ───────────────────────────────────────────────────────────────
    def stage3_alive(self):
        stage(3, "Host Validation — httpx")
        d = self.out / "03_alive"
        if self._cp_ok("stage3_alive"):
            n = _count_lines(self._cp("stage3_alive"))
            self.summary["stage3"] = {"status": "done", "count": n, "note": "resumed"}
            ok(f"Stage 3 resumed — {n:,} alive hosts")
            return
        sub_file = self._cp("stage2_subdomains")
        if not sub_file.exists() or sub_file.stat().st_size == 0:
            warn("No subdomain file — using domain directly")
            n = checkpoint(self._cp("stage3_alive"),
                           [f"https://{self.target}", f"http://{self.target}"],
                           "alive-fallback")
            self.summary["stage3"] = {"status": "done", "count": n, "note": "fallback"}
            return
        if not tool_exists("httpx"):
            warn("httpx not found — treating all subdomains as alive")
            subs = [l.strip() for l in sub_file.read_text(errors="ignore").splitlines() if l.strip()]
            urls = sorted({f"https://{s}" if not s.startswith("http") else s for s in subs})
            n = checkpoint(self._cp("stage3_alive"), urls, "alive-nohttpx")
            self.summary["stage3"] = {"status": "done", "count": n, "note": "no-httpx"}
            return
        base_threads = int(_cfg_get(self.cfg, "settings", "threads", default=50))
        threads = self._tuned_threads(min(base_threads, 120), 120)
        json_out = d / "httpx_full.json"
        headers = pick_header_strategy(self.target, self.cfg)
        # v6.5: -favicon, -hash eklendi
        # Standart web portlarına ek olarak stage1 nmap'te bulunan açık web portlarını da tara
        base_ports = ["80", "443", "8080", "8443", "8000", "8888", "9090", "3000", "5000"]
        if _perf(self.cfg, "feed_portscan_to_httpx", True):
            extra = self._nmap_web_ports()
            new_ports = [p for p in extra if p not in base_ports]
            if new_ports:
                info(f"httpx portlarına stage1 nmap'ten eklendi: {', '.join(new_ports)}")
            base_ports += new_ports
        ports_arg = ",".join(dict.fromkeys(base_ports))
        # v6.5: -rate-limit merkezi config'den (WAF/ban koruması)
        rl = int(_cfg_get(self.cfg, "settings", "rate_limit", default=0) or 0)
        rate_arg = f"-rate-limit {max(rl, 1) * 15} " if rl else ""
        httpx_cmd = (
            f"httpx -l {sub_file} -no-color "
            f"-threads {threads} -timeout 20 -retries 2 -follow-redirects "
            f"-status-code -title -tech-detect -ip -server -content-length -response-time "
            f"-favicon -hash md5 {rate_arg}"
            f"-ports {ports_arg} "
            + _hdr_args_httpx(headers)
            + f" -json -o {json_out}"
        )
        run_cmd(httpx_cmd, timeout=T["httpx"], log=self.log, label="httpx", retries=1, retry_delay=5)
        alive_urls = []
        status_cnt = {}
        if json_out.exists() and json_out.stat().st_size > 0:
            with json_out.open("r", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except:
                        continue
                    url = rec.get("url") or rec.get("input") or ""
                    if not url.startswith("http"):
                        continue
                    alive_urls.append(url)
                    status = int(rec.get("status-code") or rec.get("status_code") or 0)
                    status_cnt[status] = status_cnt.get(status, 0) + 1
        total_scanned = sum(status_cnt.values()) if status_cnt else 0
        blocked = status_cnt.get(403, 0) + status_cnt.get(429, 0)
        if total_scanned > 0:
            self.block_ratio = blocked / max(1, total_scanned)
            thr = float(_cfg_get(self.cfg, "settings", "adaptive_threshold", default=0.18))
            if self.block_ratio >= thr:
                self._apply_adaptive(f"httpx block ratio {self.block_ratio:.2%}")
        if not alive_urls:
            warn("httpx no response — using subdomains as fallback")
            subs = [l.strip() for l in sub_file.read_text(errors="ignore").splitlines() if l.strip()]
            for s in subs:
                alive_urls.append(f"https://{s}" if not s.startswith("http") else s)
        alive_urls = sorted(set(alive_urls))
        n = checkpoint(self._cp("stage3_alive"), alive_urls, "alive-hosts")
        info(f"Alive hosts: {n:,}")
        self.summary["stage3"] = {"status": "done", "count": n, "block_ratio": round(self.block_ratio, 4)}

    # ── Stage 4 ───────────────────────────────────────────────────────────────
    def stage4_urls(self):
        stage(4, "URL Discovery")
        d = self.out / "04_urls"
        if self._cp_ok("stage4_urls"):
            n = _count_lines(self._cp("stage4_urls"))
            self.summary["stage4"] = {"status": "done", "count": n, "note": "resumed"}
            ok(f"Stage 4 resumed — {n:,} URLs")
            return
        sub_file   = self._cp("stage2_subdomains")
        alive_file = self._cp("stage3_alive")
        all_subs = []
        if sub_file.exists() and sub_file.stat().st_size > 0:
            all_subs = [l.strip() for l in sub_file.read_text(errors="ignore").splitlines() if l.strip()]
        if not all_subs:
            all_subs = [self.target]
        alive_hosts = []
        if alive_file.exists() and alive_file.stat().st_size > 0:
            for l in alive_file.read_text(errors="ignore").splitlines():
                l = l.strip()
                if l:
                    alive_hosts.append(l if l.startswith("http") else f"https://{l}")
        if not alive_hosts:
            alive_hosts = [f"https://{s}" if not s.startswith("http") else s for s in all_subs]
        url_files = []
        if tool_exists("gau"):
            f_gau    = d / "gau.txt"
            gau_help = _help_text("gau")
            is_v2    = ("--subs" in gau_help) or ("--blacklist" in gau_help)
            gau_in   = d / "gau_input.txt"
            write_lines(gau_in, all_subs)
            if is_v2:
                gau_cmd = (f"cat {gau_in} | gau --providers wayback,commoncrawl,otx,urlscan "
                           f"--subs --threads 10 --retries 3 --timeout 60 "
                           f"--blacklist ttf,woff,svg,png,jpg,jpeg,gif,ico,css,eot,woff2,otf")
            else:
                gau_cmd = (f"cat {gau_in} | gau -subs -threads 10 -retries 3 "
                           f"-b ttf,woff,svg,png,jpg,jpeg,gif,ico,css,eot,woff2,otf")
            run_cmd(gau_cmd, out_file=f_gau, timeout=T["gau"], log=self.log, label="gau", retries=2, retry_delay=15)
            url_files.append(f_gau)
        else:
            sub("gau not found")
        if tool_exists("waybackurls"):
            f_wb  = d / "waybackurls.txt"
            wb_in = d / "wayback_input.txt"
            write_lines(wb_in, all_subs)
            run_cmd(f"cat {wb_in} | waybackurls", out_file=f_wb,
                    timeout=T["waybackurls"], log=self.log, label="waybackurls", retries=2, retry_delay=15)
            url_files.append(f_wb)
        else:
            sub("waybackurls not found")
        if self.katana_available and alive_hosts:
            if self.katana_needs_sudo and not self._is_root():
                warn("katana skipped: permission denied without sudo.")
            else:
                f_kat = d / "katana.txt"
                kin   = d / "katana_input.txt"
                write_lines(kin, alive_hosts)
                kh = _help_text("katana")
                conc = self._tuned_threads(10, 20)
                flags = " ".join(filter(None, [
                    "-silent",
                    "-jc"      if "-jc"     in kh else "",
                    "-kf all"  if "-kf"     in kh else "",
                    "-fx"      if "-fx"     in kh else "",
                    "-retry 2" if "-retry"  in kh else "",
                    f"-concurrency {conc}" if "-concurrency" in kh else "",
                    "-timeout 15" if "-timeout" in kh else "",
                ]))
                depth = int(_perf(self.cfg, "crawl_depth", 5)) if _perf(self.cfg, "deep_crawl", True) else 2
                run_cmd(f"katana -list {kin} -d {depth} {flags} -o {f_kat}",
                        timeout=T["katana"], log=self.log, label="katana", retries=2, retry_delay=8)
                if not f_kat.exists() or f_kat.stat().st_size == 0:
                    run_cmd(f"katana -list {kin} -d 3 -silent -o {f_kat}",
                            timeout=T["katana"], log=self.log, label="katana-min", retries=0)
                url_files.append(f_kat)
        else:
            sub("katana not found")
        if tool_exists("hakrawler") and alive_hosts:
            f_hak = d / "hakrawler.txt"
            hin   = d / "hakrawler_input.txt"
            write_lines(hin, alive_hosts)
            hh    = _help_text("hakrawler")
            flags = " ".join(filter(None, [
                "-d 3",
                "-insecure" if "-insecure" in hh else "",
                "-timeout 10" if "-timeout" in hh else "",
            ]))
            ok1, _ = run_cmd(f"cat {hin} | hakrawler {flags} 2>/dev/null",
                             out_file=f_hak, timeout=T["hakrawler"], log=self.log, label="hakrawler", retries=2, retry_delay=5)
            if not ok1 or not f_hak.exists() or f_hak.stat().st_size == 0:
                run_cmd(f"cat {hin} | hakrawler -d 2 2>/dev/null",
                        out_file=f_hak, timeout=T["hakrawler"], log=self.log, label="hakrawler-min", retries=0)
            if f_hak.exists():
                clean = d / "hakrawler_clean.txt"
                seen = set()
                with f_hak.open(errors="replace") as fi, clean.open("w") as fo:
                    for ln in fi:
                        u = strip_ansi(ln.strip())
                        if not u.startswith("http"):
                            continue
                        if _cfg_get(self.cfg, "settings", "canonicalize_urls", default=True):
                            u = canonicalize_url(u)
                        if u not in seen:
                            seen.add(u)
                            fo.write(u + "\n")
                url_files.append(clean)
        else:
            sub("hakrawler not found")
        raw_all = d / "all_urls_raw.txt"
        def _url_ok(line):
            if not line.startswith("http"):   return False
            if len(line) > 3000:              return False
            if "javascript:" in line.lower(): return False
            if "mailto:" in line.lower():     return False
            try:
                return not _PAT_SKIP.search(urlparse(line).path)
            except:
                return False
        normalize = canonicalize_url if bool(_cfg_get(self.cfg, "settings", "canonicalize_urls", default=True)) else None
        n = dedup_files_normalized(url_files, raw_all, filter_fn=_url_ok, normalize_fn=normalize)
        if n == 0:
            base = [canonicalize_url(u) for u in alive_hosts] if normalize else alive_hosts
            write_lines(raw_all, base)
            n = _count_lines(raw_all)
        shutil.copy2(raw_all, self._cp("stage4_urls"))
        info(f"Total unique URLs: {n:,}")
        self.summary["stage4"] = {"status": "done", "count": n, "canonicalized": bool(normalize)}

    # ── Stage 5 ───────────────────────────────────────────────────────────────
    def stage5_categorise(self):
        stage(5, "URL Categorisation")
        d = self.out / "05_categorized"
        url_file = self._cp("stage4_urls")
        if not url_file.exists() or url_file.stat().st_size == 0:
            warn("No URLs from stage 4 — skipping categorisation")
            self.summary["stage5"] = {"status": "skipped", "reason": "no_urls"}
            return
        counts = categorise_streaming(url_file, d)

        # Checkpoint her kategoriyi ayrı kaydet
        for name in ["reflection", "params", "forms"]:
            p = d / f"{name}.txt"
            if p.exists() and p.stat().st_size > 0:
                shutil.copy2(p, self._cp(f"stage5_{name}"))

        ok(f"Categorisation complete — {sum(counts.values()):,} URLs processed")
        self.summary["stage5"] = {
            "status": "done",
            "categories": {cat: {"count": cnt, "file": str(d / f"{cat}.txt")}
                           for cat, cnt in counts.items()},
        }

    # ══════════════════════════════════════════════════════════════════════════
    # Stage 6 — Port & Service Enum  (IP hedefleri için: naabu → nmap → searchsploit)
    # ══════════════════════════════════════════════════════════════════════════
    def _naabu_open_ports(self, ip: str, d: Path) -> list:
        """naabu ile tüm portları hızlıca tara, açık port numaralarını döndür.
        naabu yoksa/başarısızsa nmap hızlı SYN taramasına düşer."""
        ports_file = d / "naabu_ports.txt"
        rate = int(_cfg_get(self.cfg, "settings", "rate_limit", default=100)) * 10
        rate = min(max(rate, 1000), 10000)

        # performance.full_port_scan: false → yalnızca en yaygın portlar taranır (hızlı)
        full = bool(_perf(self.cfg, "full_port_scan", True))
        top  = int(_perf(self.cfg, "port_scan_top_ports", 1000))
        naabu_scope = "-p -" if full else f"-top-ports {top}"
        nmap_scope  = "-p-"  if full else f"--top-ports {top}"

        if tool_exists("naabu"):
            if full:
                info(f"naabu — full port scan (65535 ports, rate={rate})")
            else:
                info(f"naabu — top {top} ports (full_port_scan=false, rate={rate})")
            excl = _exclude_ports_arg(self.cfg, "naabu")
            run_cmd(
                f"naabu -host {ip} {naabu_scope} -rate {rate} -silent{excl} -o {ports_file}",
                timeout=T["naabu"], log=self.log, label="naabu", retries=1, retry_delay=5
            )
            # Dry-run: naabu çıktı üretmez → downstream komutları göstermek için
            # temsili açık port kümesi döndür.
            if DRY_RUN:
                sub("[DRY-RUN] örnek açık portlar varsayılıyor: 21,22,80,443,445,161")
                return ["21", "22", "80", "443", "445", "161"]
        else:
            sub("naabu not found — falling back to nmap fast scan")
            tmp = d / "_nmap_fast.txt"
            excl = _exclude_ports_arg(self.cfg, "nmap")
            run_cmd(
                f"nmap {nmap_scope} --min-rate 1500 -T4 -Pn --open{excl} {ip} -oG {tmp}",
                timeout=T["nmap"], log=self.log, label="nmap-fast", retries=1, retry_delay=5
            )
            # grep'able çıktıdan portları çıkar → naabu formatına normalize et
            found = set()
            if tmp.exists():
                for ln in tmp.read_text(errors="replace").splitlines():
                    for m in re.finditer(r'(\d{1,5})/open/', ln):
                        found.add(m.group(1))
                try: tmp.unlink()
                except: pass
            if found:
                ports_file.write_text("\n".join(f"{ip}:{p}" for p in sorted(found, key=int)),
                                      encoding="utf-8")

        ports = []
        if ports_file.exists():
            for ln in ports_file.read_text(errors="replace").splitlines():
                ln = ln.strip()
                m = re.search(r':(\d{1,5})\s*$', ln)
                if m:
                    ports.append(m.group(1))
        # tekilleştir + sırala
        ports = sorted(set(ports), key=lambda x: int(x))
        return ports

    def stage6_service_enum(self):
        if _INT.hard():
            return
        # Yalnızca IP/CIDR hedeflerinde çalışır — domain hedeflerinde atlanır.
        if not self.is_ip:
            sub("Domain target — service enumeration skipped (IP hedefleri içindir)")
            self.summary["stage6"] = {"status": "skipped", "reason": "not_ip_target"}
            return

        stage(6, "Port & Service Enumeration")
        d  = self.out / "06_services"
        d.mkdir(parents=True, exist_ok=True)
        # CIDR ise maskeyi koru (naabu/nmap CIDR'i doğrudan kabul eder),
        # aksi halde tekil IP'ye çöz.
        _net = _as_ip_network(self.target)
        if _net is not None and _net.num_addresses > 1:
            ip = str(_net)
        else:
            ip = self._resolve_ip(self.target) or self.target

        if not tool_exists("nmap"):
            warn("nmap not found — service enumeration skipped")
            self.summary["stage6"] = {"status": "skipped", "reason": "nmap_not_found"}
            return

        # ── 1) Hızlı tam port keşfi (naabu) ───────────────────────────────────
        ports = self._naabu_open_ports(ip, d)
        if not ports:
            warn("No open ports discovered — skipping deep scan")
            self.summary["stage6"] = {"status": "done", "open_ports": 0,
                                       "note": "no_open_ports"}
            checkpoint(self._cp("stage6_done"), [f"ports:0"], "service_enum")
            return
        ok(f"Open ports: {len(ports)} → {', '.join(ports[:20])}{' …' if len(ports) > 20 else ''}")

        # ── 2) Açık portlarda derin nmap (servis/versiyon/OS + NSE) ───────────
        port_csv = ",".join(ports)
        nmap_txt = d / "nmap_services.txt"
        nmap_xml = d / "nmap_services.xml"
        # KATANA Faz 2: yetkili vuln taraması ~ nmap NSE (vulners + vuln kategorisi)
        # → CVE + CVSS v3.1 skorları. config settings.vuln_scan ile kapatılabilir.
        vuln = bool(_perf(self.cfg, "vuln_scan", True))
        os_det = bool(_perf(self.cfg, "os_detection", True))
        script_arg = " --script vulners,vuln" if vuln else " -sC"
        o_arg = " -O" if os_det else ""
        info(f"nmap deep scan on {len(ports)} open ports "
             f"(-sV{' +vuln/CVSS' if vuln else ' -sC'}{' -O' if os_det else ''})")
        run_cmd(
            f"nmap -sV{script_arg}{o_arg} -T4 -Pn -p {port_csv} {ip} -oN {nmap_txt} -oX {nmap_xml}",
            timeout=T["nmap"], log=self.log, label="nmap-deep", retries=1, retry_delay=5
        )
        # Rapor bu dosyayı 01_oneattack/nmap.txt'ten okuyor → daha zengin sonucu oraya kopyala
        if nmap_txt.exists() and nmap_txt.stat().st_size > 0:
            try:
                shutil.copy2(nmap_txt, self.out / "01_oneattack" / "nmap.txt")
            except Exception:
                pass

        # ── 3) searchsploit ile CVE / exploit eşleme (nmap XML'den) ───────────
        exploit_count = 0
        ss_txt = d / "searchsploit.txt"
        if not _perf(self.cfg, "searchsploit", True):
            sub("searchsploit devre dışı (performance.searchsploit=false)")
        elif tool_exists("searchsploit"):
            if DRY_RUN or (nmap_xml.exists() and nmap_xml.stat().st_size > 0):
                info("searchsploit — nmap servis versiyonlarını Exploit-DB ile eşliyor")
                _, out = run_cmd(
                    f"searchsploit --nmap {nmap_xml} --color=false",
                    timeout=T["searchsploit"], log=self.log, label="searchsploit", retries=0
                )
                if out and out.strip():
                    ss_txt.write_text(out, encoding="utf-8", errors="replace")
                    # kaba exploit sayımı: 'Exploit Title' başlığı altındaki '|' ayraçlı satırlar
                    for ln in out.splitlines():
                        if re.search(r'\|\s*(exploits|shellcodes)/', ln, re.I):
                            exploit_count += 1
                    ok(f"searchsploit: ~{exploit_count} olası exploit eşleşmesi → {ss_txt.name}")
                else:
                    sub("searchsploit: eşleşme bulunamadı")
            else:
                sub("searchsploit: nmap XML üretilemedi — atlanıyor")
        else:
            sub("searchsploit not found (exploitdb paketi) — CVE eşleme atlandı")

        # ── 4) UDP top-ports taraması (SNMP/DNS/NTP/IKE dış ağda kritik) ──────
        if _perf(self.cfg, "udp_scan", True):
            udp_services = self._udp_scan(ip, d)
        else:
            sub("UDP taraması devre dışı (performance.udp_scan=false)")
            udp_services = []

        # ── 5) Servise özel enumeration (açık porta göre koşullu) ─────────────
        services = self._parse_open_services(nmap_txt, ports) + udp_services

        # Tam port taramasında bulunan web servislerini canlı-host listesine ekle →
        # stage7 (nuclei/ffuf) standart dışı web portlarını (ör. 9000, 7001) da kapsar.
        if _perf(self.cfg, "feed_portscan_to_httpx", True):
            web_urls = []
            for s in services:
                p = s.get("port", "")
                svc = s.get("service", "")
                if "http" in svc or "web" in svc or p in ("80", "443", "8080", "8443", "8000", "8888", "9090", "3000", "5000"):
                    scheme = "https" if ("https" in svc or "ssl" in svc or p in ("443", "8443")) else "http"
                    web_urls.append(f"{scheme}://{ip}:{p}")
            if web_urls:
                acp = self._cp("stage3_alive")
                existing = ([l.strip() for l in acp.read_text(errors="ignore").splitlines() if l.strip()]
                            if acp.exists() else [])
                merged = list(dict.fromkeys(existing + web_urls))
                gained = len(merged) - len(existing)
                if gained:
                    write_lines(acp, merged)
                    ok(f"Port taramasından canlı-host listesine +{gained} web servisi eklendi "
                       f"(stage7 kapsayacak)")

        if _perf(self.cfg, "service_modules", True):
            modules_run = self._run_service_modules(ip, d, services)
        else:
            sub("Servise özel enum modülleri devre dışı (performance.service_modules=false)")
            modules_run = []

        checkpoint(self._cp("stage6_done"),
                   [f"ports:{len(ports)}", f"udp:{len(udp_services)}",
                    f"exploits:{exploit_count}", f"modules:{len(modules_run)}"], "service_enum")
        self.summary["stage6"] = {
            "status":       "done",
            "target_ip":    ip,
            "open_ports":   len(ports),
            "ports":        ports,
            "udp_ports":    [s["port"] for s in udp_services],
            "nmap_file":    str(nmap_txt),
            "searchsploit": {"count": exploit_count, "file": str(ss_txt) if ss_txt.exists() else ""},
            "modules":      modules_run,
        }
        info(f"Service enum done — {len(ports)} TCP + {len(udp_services)} UDP ports, "
             f"~{exploit_count} exploit matches, {len(modules_run)} enum modules")

    def _udp_scan(self, ip: str, d: Path) -> list:
        """nmap -sU ile en yaygın UDP portlarını tarar (SNMP, DNS, NTP, IKE,
        NetBIOS, SIP…). Açık/open|filtered UDP servislerini döndürür."""
        if not tool_exists("nmap"):
            return []
        top = int(_cfg_get(self.cfg, "settings", "udp_top_ports", default=50))
        udp_txt = d / "nmap_udp.txt"
        excl = _exclude_ports_arg(self.cfg, "nmap")
        info(f"nmap UDP scan (top {top} ports)")
        run_cmd(
            f"nmap -sU -sV --top-ports {top} -T4 -Pn{excl} {ip} -oN {udp_txt}",
            timeout=T["nmap"], log=self.log, label="nmap-udp", retries=0
        )
        if DRY_RUN:
            sub("[DRY-RUN] örnek UDP portu varsayılıyor: 161 (snmp)")
            return [{"port": "161", "proto": "udp", "service": "snmp", "version": ""}]
        services = []
        port_re = re.compile(r'^\s*(\d{1,5})/udp\s+(\S+)\s+(\S+)(?:\s+(.*))?$')
        if udp_txt.exists():
            for ln in udp_txt.read_text(errors="replace").splitlines():
                m = port_re.match(strip_ansi(ln).rstrip())
                if not m:
                    continue
                state = m.group(2).lower()
                if "open" not in state:   # 'open' veya 'open|filtered'
                    continue
                services.append({"port": m.group(1), "proto": "udp",
                                 "service": (m.group(3) or "").strip().lower(),
                                 "version": (m.group(4) or "").strip()})
        if services:
            ok(f"UDP açık/olası portlar: {', '.join(s['port'] for s in services)}")
        return services

    # ── Stage 6 yardımcıları: servis parse + enumeration modülleri ─────────────
    def _parse_open_services(self, nmap_txt: Path, ports: list) -> list:
        """nmap normal çıktısından (port, proto, service, version) çıkar.
        nmap satırı yoksa port numarasından iyi bilinen servisi tahmin eder."""
        WELL_KNOWN = {
            "21": "ftp", "22": "ssh", "23": "telnet", "25": "smtp", "53": "domain",
            "80": "http", "110": "pop3", "111": "rpcbind", "135": "msrpc",
            "139": "netbios-ssn", "143": "imap", "161": "snmp", "389": "ldap",
            "443": "https", "445": "microsoft-ds", "1433": "ms-sql-s", "1521": "oracle",
            "2049": "nfs", "3306": "mysql", "3389": "ms-wbt-server", "5432": "postgresql",
            "5900": "vnc", "6379": "redis", "8080": "http-proxy", "8443": "https-alt",
            "27017": "mongodb",
        }
        services = []
        seen = set()
        port_re = re.compile(r'^\s*(\d{1,5})/(tcp|udp)\s+(\S+)\s+(\S+)(?:\s+(.*))?$')
        if nmap_txt and nmap_txt.exists():
            for ln in nmap_txt.read_text(errors="replace").splitlines():
                line = strip_ansi(ln).rstrip()
                m = port_re.match(line)
                if not m or "open" not in m.group(3).lower():
                    continue
                p = m.group(1)
                services.append({
                    "port": p, "proto": m.group(2),
                    "service": (m.group(4) or "").strip().lower(),
                    "version": (m.group(5) or "").strip(),
                })
                seen.add(p)
        # nmap'te görünmeyen (ör. yalnız naabu'nun bulduğu) portlar için tahmin
        for p in ports:
            if p not in seen:
                services.append({"port": p, "proto": "tcp",
                                 "service": WELL_KNOWN.get(p, "unknown"), "version": ""})
        return services

    def _run_service_modules(self, ip: str, d: Path, services: list) -> list:
        """Açık servislere göre ilgili Kali araçlarını koşullu çalıştırır.
        Her modül çıktısını 06_services/enum_<ad>.txt olarak yazar."""
        ran = []

        def _svc_ports(*names):
            names = [n.lower() for n in names]
            return [s for s in services
                    if any(n in s["service"] for n in names) or s["port"] in
                    [pp for pp, nm in {
                        "80":"http","443":"https","8080":"http","8443":"https",
                        "8000":"http","8888":"http","445":"smb","139":"smb",
                        "161":"snmp","21":"ftp","22":"ssh","2049":"nfs","111":"nfs",
                    }.items() if nm in names]]

        def _record(name, tool, out_file, note=""):
            ran.append({"module": name, "tool": tool,
                        "file": str(out_file) if Path(out_file).exists() else "",
                        "note": note})

        # ── WEB (nikto + gobuster) ────────────────────────────────────────────
        web_svcs = _svc_ports("http", "https")
        if web_svcs:
            wl = (_cfg_get(self.cfg, "tools", "wordlist", default="") or "").strip()
            for s in web_svcs[:3]:  # ilk 3 web portu
                port = s["port"]
                scheme = "https" if ("https" in s["service"] or port in ("443", "8443")) else "http"
                base = f"{scheme}://{ip}:{port}"
                if not _perf(self.cfg, "nikto", True):
                    sub("nikto devre dışı (performance.nikto=false)")
                elif tool_exists("nikto"):
                    info(f"nikto → {base}")
                    of = d / f"enum_nikto_{port}.txt"
                    run_cmd(f"nikto -h {base} -maxtime 300 -ask no -nointeractive -o {of} -Format txt",
                            timeout=600, log=self.log, label=f"nikto-{port}", retries=0)
                    _record("web/nikto", "nikto", of, base)
                else:
                    sub("nikto not found — web zafiyet taraması atlandı")
                if not _perf(self.cfg, "gobuster", True):
                    sub("gobuster devre dışı (performance.gobuster=false)")
                elif tool_exists("gobuster") and (DRY_RUN or (wl and Path(wl).exists())):
                    info(f"gobuster dir → {base}")
                    of = d / f"enum_gobuster_{port}.txt"
                    run_cmd(f"gobuster dir -u {base} -w {wl} -q -t 30 -k --no-error -o {of}",
                            timeout=900, log=self.log, label=f"gobuster-{port}", retries=0)
                    _record("web/gobuster", "gobuster", of, base)
                elif tool_exists("gobuster"):
                    sub("gobuster wordlist bulunamadı (config: tools.wordlist) — dizin taraması atlandı")

        # ── SMB (enum4linux-ng + smbmap) ──────────────────────────────────────
        if _svc_ports("smb", "microsoft-ds", "netbios-ssn"):
            e4l = "enum4linux-ng" if tool_exists("enum4linux-ng") else ("enum4linux" if tool_exists("enum4linux") else "")
            if e4l:
                info(f"{e4l} → {ip} (SMB)")
                of = d / "enum_smb_enum4linux.txt"
                run_cmd(f"{e4l} -A {ip}", out_file=of, timeout=600,
                        log=self.log, label="enum4linux", retries=0)
                _record("smb/enum4linux", e4l, of)
            else:
                sub("enum4linux(-ng) not found — SMB enumeration atlandı")
            if tool_exists("smbmap"):
                info(f"smbmap → {ip}")
                of = d / "enum_smb_smbmap.txt"
                run_cmd(f"smbmap -H {ip}", out_file=of, timeout=300,
                        log=self.log, label="smbmap", retries=0)
                _record("smb/smbmap", "smbmap", of)

        # ── SNMP (snmpwalk + onesixtyone) ─────────────────────────────────────
        if _svc_ports("snmp"):
            if not _perf(self.cfg, "snmp_brute", True):
                sub("onesixtyone SNMP brute devre dışı (performance.snmp_brute=false)")
            elif tool_exists("onesixtyone"):
                info(f"onesixtyone → {ip} (SNMP community brute)")
                of = d / "enum_snmp_onesixtyone.txt"
                run_cmd(f"onesixtyone {ip} public private manager",
                        out_file=of, timeout=120, log=self.log, label="onesixtyone", retries=0)
                _record("snmp/onesixtyone", "onesixtyone", of)
            if tool_exists("snmpwalk"):
                info(f"snmpwalk → {ip} (community: public)")
                of = d / "enum_snmp_snmpwalk.txt"
                run_cmd(f"snmpwalk -v2c -c public -t 5 {ip}",
                        out_file=of, timeout=300, log=self.log, label="snmpwalk", retries=0)
                _record("snmp/snmpwalk", "snmpwalk", of)
            if not tool_exists("snmpwalk") and not tool_exists("onesixtyone"):
                sub("snmp araçları bulunamadı (snmp paketi) — SNMP enumeration atlandı")

        # ── SSH (ssh-audit) ───────────────────────────────────────────────────
        ssh_svcs = _svc_ports("ssh")
        if ssh_svcs and tool_exists("ssh-audit"):
            port = ssh_svcs[0]["port"]
            info(f"ssh-audit → {ip}:{port}")
            of = d / "enum_ssh_audit.txt"
            run_cmd(f"ssh-audit -p {port} {ip}", out_file=of, timeout=120,
                    log=self.log, label="ssh-audit", retries=0)
            _record("ssh/ssh-audit", "ssh-audit", of)
        elif ssh_svcs:
            sub("ssh-audit not found — SSH sıkılaştırma denetimi atlandı")

        # ── FTP (anonim login kontrolü) ───────────────────────────────────────
        ftp_svcs = _svc_ports("ftp")
        if ftp_svcs and tool_exists("nmap"):
            port = ftp_svcs[0]["port"]
            info(f"nmap ftp-anon/ftp-bounce → {ip}:{port}")
            of = d / "enum_ftp_anon.txt"
            run_cmd(f"nmap -p {port} --script ftp-anon,ftp-bounce -Pn {ip} -oN {of}",
                    timeout=180, log=self.log, label="ftp-anon", retries=0)
            _record("ftp/anon", "nmap", of)

        # ── NFS (showmount) ───────────────────────────────────────────────────
        if _svc_ports("nfs") or _svc_ports("rpcbind"):
            if tool_exists("showmount"):
                info(f"showmount -e → {ip} (NFS exports)")
                of = d / "enum_nfs_showmount.txt"
                run_cmd(f"showmount -e {ip}", out_file=of, timeout=120,
                        log=self.log, label="showmount", retries=0)
                _record("nfs/showmount", "showmount", of)
            else:
                sub("showmount not found (nfs-common) — NFS export listesi atlandı")

        # ── IPSec / IKE (ike-scan) — KATANA Faz 3 ─────────────────────────────
        ike_svcs = [s for s in services
                    if s["port"] == "500"
                    or any(x in s["service"] for x in ("isakmp", "ike", "ipsec"))]
        if ike_svcs and tool_exists("ike-scan"):
            info(f"ike-scan → {ip} (IPSec/IKE sorgulama)")
            of = d / "enum_ike_scan.txt"
            run_cmd(f"ike-scan -M {ip}", out_file=of, timeout=120,
                    log=self.log, label="ike-scan", retries=0)
            _record("ipsec/ike-scan", "ike-scan", of)
        elif ike_svcs:
            sub("ike-scan not found — IPSec/IKE sorgulama atlandı")

        # ── SSL/TLS (sslscan) — zayıf şifre / sertifika / protokol denetimi ───
        TLS_PORTS = {"443", "8443", "993", "995", "465", "636", "989", "990", "5061", "8834"}
        tls_svcs = [s for s in services
                    if s["port"] in TLS_PORTS
                    or any(x in s["service"] for x in ("https", "ssl", "tls", "imaps", "pop3s", "smtps"))]
        # port bazında tekilleştir
        seen_tls = set()
        tls_svcs = [s for s in tls_svcs if not (s["port"] in seen_tls or seen_tls.add(s["port"]))]
        if tls_svcs:
            if tool_exists("sslscan"):
                for s in tls_svcs[:5]:
                    port = s["port"]
                    info(f"sslscan → {ip}:{port} (TLS denetimi)")
                    of = d / f"enum_ssl_{port}.txt"
                    run_cmd(f"sslscan --no-colour {ip}:{port}", out_file=of,
                            timeout=180, log=self.log, label=f"sslscan-{port}", retries=0)
                    _record("tls/sslscan", "sslscan", of, f"{ip}:{port}")
            else:
                sub("sslscan not found — TLS denetimi atlandı")

        # ── Web screenshot (gowitness) — görsel triyaj ────────────────────────
        if web_svcs and tool_exists("gowitness"):
            shot_dir = d / "screenshots"
            shot_dir.mkdir(parents=True, exist_ok=True)
            for s in web_svcs[:5]:
                port = s["port"]
                scheme = "https" if ("https" in s["service"] or port in ("443", "8443")) else "http"
                url = f"{scheme}://{ip}:{port}"
                info(f"gowitness → {url}")
                run_cmd(f"gowitness scan single -u {url} --screenshot-path {shot_dir}",
                        timeout=120, log=self.log, label=f"gowitness-{port}", retries=0)
            _record("web/screenshot", "gowitness", shot_dir, f"{len(web_svcs[:5])} URL")
        elif web_svcs:
            sub("gowitness not found — web ekran görüntüsü atlandı")

        if ran:
            ok(f"Servis modülleri çalıştı: " + ", ".join(sorted({r['module'] for r in ran})))
        else:
            sub("Eşleşen servise özel modül yok (ya da araçlar kurulu değil)")
        return ran

    # ── HTML Report ───────────────────────────────────────────────────────────
    def _read_text_safe(self, p: Path, limit_bytes: int = 50_000_000) -> str:
        try:
            if not p or not p.exists():
                return ""
            if p.stat().st_size > limit_bytes:
                return f"[TRUNCATED: file too large ({p.stat().st_size} bytes)]\n"
            return p.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            return f"[ERROR reading {p}: {e}]\n"

    def build_full_report(self) -> Path:
        rp = self.out / "oneattack_full_report.html"

        stage4   = self._cp("stage4_urls")
        urls_txt = self._read_text_safe(stage4)

        def esc(s): return html.escape(str(s) or "")

        def _safe_json(obj, indent=2):
            try:
                return json.dumps(obj, indent=indent, ensure_ascii=False, default=str)
            except Exception as e:
                return f"[JSON error: {e}]"

        _s3_count = esc(str((self.summary.get("stage3") or {}).get("count", "?")))
        _s4_count = esc(str((self.summary.get("stage4") or {}).get("count", "?")))

        meta = {
            "target":               self.target,
            "timestamp":            self.ts,
            "adaptive_multiplier":  self.adapt_mult,
            "block_ratio_httpx":    self.block_ratio,
            "waf_fingerprint":      self.waf_fingerprint,
            "adaptive_events":      self.adaptive_events,
            "stages":               self.summary,
        }

        html_doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<meta http-equiv="Content-Security-Policy"
      content="default-src 'none'; style-src 'unsafe-inline'; script-src 'none';
               img-src data:; connect-src 'none'; form-action 'none';" />
<title>OneAttack Report — {esc(self.target)}</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial;
          margin: 0; padding: 20px 28px; background: #0b0f14; color: #e6edf3; }}
  .card {{ background: #0f1620; border: 1px solid #1f2a37; border-radius: 14px;
           padding: 18px 20px; margin: 14px 0;
           box-shadow: 0 4px 16px rgba(0,0,0,.3); }}
  h1 {{ margin: 0 0 4px 0; font-size: 22px; }}
  h2 {{ margin: 0 0 12px 0; font-size: 15px; color: #94a3b8; text-transform: uppercase;
        letter-spacing: .06em; }}
  .muted  {{ color: #4a5568; font-size: 12px; margin-top: 4px; }}
  .scroll {{ max-height: 540px; overflow: auto; }}
  .grid   {{ display: grid; gap: 12px;
             grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); }}
  .stat   {{ background: #0b1220; border: 1px solid #1f2a37; border-radius: 10px;
             padding: 14px 16px; }}
  .stat .label {{ font-size: 11px; color: #4a5568; text-transform: uppercase;
                  letter-spacing: .08em; margin-bottom: 4px; }}
  .stat .value {{ font-size: 28px; font-weight: 700; color: #e2e8f0; }}
  code {{ background: #0b1220; padding: 2px 5px; border-radius: 4px; }}
</style>
</head>
<body>

<h1>OneAttack — Security Report</h1>
<div class="muted">
  Target: <strong style="color:#e2e8f0">{esc(self.target)}</strong>
  &nbsp;·&nbsp; {esc(self.ts)}
  &nbsp;·&nbsp; WAF: {esc(", ".join(self.waf_fingerprint) or "none detected")}
</div>

<!-- Stats -->
<div class="card grid" style="margin-top:18px">
  <div class="stat">
    <div class="label">Alive Hosts</div>
    <div class="value">{_s3_count}</div>
  </div>
  <div class="stat">
    <div class="label">Total URLs</div>
    <div class="value">{_s4_count}</div>
  </div>
</div>

<!-- URLs -->
<div class="card">
  <h2>All Discovered URLs</h2>
  <div class="muted">Source: {esc(str(stage4))}</div>
  <div class="scroll"><pre style="font-size:11px">{esc(urls_txt)}</pre></div>
</div>

<!-- Adaptive timeline -->
<div class="card">
  <h2>Adaptive Rate Timeline</h2>
  <div class="scroll"><pre style="font-size:11px">{esc(_safe_json(self.adaptive_events))}</pre></div>
</div>

<!-- Full metadata -->
<div class="card">
  <h2>Full Scan Metadata</h2>
  <div class="scroll"><pre style="font-size:11px">{esc(_safe_json(meta))}</pre></div>
</div>

</body>
</html>
"""
        rp.write_text(html_doc, encoding="utf-8", errors="replace")
        return rp

    # ── Report ────────────────────────────────────────────────────────────────
    def generate_report(self):
        stage("✦", "Generating Report")
        sf = self.out / "SUMMARY.json"
        try:
            summary_obj = {
                "target":              self.target,
                "timestamp":           self.ts,
                "adaptive_multiplier": self.adapt_mult,
                "block_ratio_httpx":   self.block_ratio,
                "waf_fingerprint":     self.waf_fingerprint,
                "adaptive_events":     self.adaptive_events,
                "stages":              self.summary,
                "output_dir":          str(self.out)
            }
            sf.write_text(
                json.dumps(summary_obj, indent=2, ensure_ascii=False, default=str),
                encoding="utf-8"
            )
        except Exception as _je:
            sf.write_text(json.dumps({"error": str(_je), "target": self.target}), encoding="utf-8")

        full_report = None
        try:
            full_report = self.build_full_report()
            ok(f"FULL Report: {full_report}")
        except Exception as e:
            warn(f"FULL report error: {e}")

        # config output.format — hangi formatların üretileceği (varsayılan: hepsi)
        fmts_raw = _cfg_get(self.cfg, "output", "format", default=["json", "html", "markdown", "xml"])
        if isinstance(fmts_raw, str):
            fmts_raw = [fmts_raw]
        fmts = {str(f).strip().lower() for f in (fmts_raw or [])}
        # eş anlamlıları normalize et
        if "md" in fmts:  fmts.add("markdown")
        if not fmts:      fmts = {"json", "html", "markdown", "xml"}

        report_path = None
        try:
            import report_builder as _rb
            if "html" in fmts:
                report_path = _rb.build_report(self.out, self.target, self.summary)
                ok(f"Report (HTML): {report_path}")
            if "markdown" in fmts:
                md_path = _rb.build_markdown_report(self.out, self.target, self.summary)
                ok(f"Report (Markdown): {md_path}")
            if "xml" in fmts:
                xml_path = _rb.build_xml_report(self.out, self.target, self.summary)
                ok(f"Report (XML): {xml_path}")
        except ImportError:
            warn("report_builder.py not found — using FULL report")
        except Exception as e:
            warn(f"Report error: {e}")

        try:
            import webbrowser
            target_rp = report_path or full_report
            if target_rp:
                webbrowser.open(f"file://{target_rp}")
        except:
            pass

        print(f"\n{C.CYAN}{C.BOLD}{'═'*60}\n  SCAN COMPLETE — {self.target}\n{'═'*60}{C.RESET}")
        print(f"  {C.BLUE}Output      : {self.out}{C.RESET}")
        if report_path:
            print(f"  {C.BLUE}Report      : {report_path}{C.RESET}")
        if full_report:
            print(f"  {C.BLUE}FULL Report : {full_report}{C.RESET}")
        print(f"  {C.BLUE}Log         : {self.out}/pipeline.log{C.RESET}\n")

        # v6.8: web olmayan IP hedefleri için nmap açık port / servis bulguları
        port_cnt = svuln_cnt = exploit_cnt = cvss_cnt = 0
        nuclei_cnt = ffuf_cnt = 0
        cvss_by = {}
        nuclei_by = {}
        try:
            import report_builder as _rb
            _nm = _rb._parse_nmap(self.out)
            port_cnt  = len(_nm.get("ports", []))
            svuln_cnt = len(_nm.get("vulns", []))
            exploit_cnt = len(_rb._parse_searchsploit(self.out).get("exploits", []))
            _cv = _rb._parse_cvss(self.out)
            cvss_cnt = len(_cv.get("findings", []))
            cvss_by  = _cv.get("by_severity", {})
            _dw = _rb._parse_deepweb(self.out)
            nuclei_cnt = len(_dw.get("nuclei", []))
            nuclei_by  = _dw.get("nuclei_by_sev", {})
            ffuf_cnt   = len(_dw.get("ffuf", []))
        except Exception:
            pass
        if port_cnt or svuln_cnt or exploit_cnt or cvss_cnt or nuclei_cnt or ffuf_cnt:
            print(f"\n{C.RED}{C.BOLD}  ⚠  FINDINGS SUMMARY{C.RESET}")
            if port_cnt:
                print(f"  {C.RED}Open Ports       : {port_cnt}{C.RESET}")
            if cvss_cnt:
                sev_str = " | ".join(f"{s.upper()}:{len(cvss_by.get(s, []))}"
                                     for s in ["critical","high","medium","low"]
                                     if cvss_by.get(s))
                print(f"  {C.RED}CVE (CVSS v3.1)  : {cvss_cnt}  [{sev_str}]{C.RESET}")
            if svuln_cnt:
                print(f"  {C.RED}Service Vulns    : {svuln_cnt}  (nmap NSE){C.RESET}")
            if exploit_cnt:
                print(f"  {C.RED}Exploit Matches  : {exploit_cnt}  (searchsploit){C.RESET}")
            if nuclei_cnt:
                nsev = " | ".join(f"{s.upper()}:{len(nuclei_by.get(s, []))}"
                                  for s in ["critical","high","medium","low","info"]
                                  if nuclei_by.get(s))
                print(f"  {C.RED}Nuclei Findings  : {nuclei_cnt}  [{nsev}]{C.RESET}")
            if ffuf_cnt:
                print(f"  {C.RED}Ffuf Discoveries : {ffuf_cnt}  (dizin/parametre){C.RESET}")
            print()

    # ══════════════════════════════════════════════════════════════════════════
    # Stage 7 — Derin Web Analizi  (tüm hedefler: nuclei + ffuf + trufflehog)
    # ══════════════════════════════════════════════════════════════════════════
    def stage7_deep_web(self):
        if _INT.hard():
            return
        stage(7, "Deep Web Analysis (nuclei / ffuf / secrets)")
        d = self.out / "07_deepweb"
        d.mkdir(parents=True, exist_ok=True)

        alive_cp = self._cp("stage3_alive")
        alive = ([l.strip() for l in alive_cp.read_text(errors="ignore").splitlines() if l.strip()]
                 if alive_cp.exists() else [])
        if not alive and not DRY_RUN:
            sub("Canlı web host yok — derin web analizi atlandı")
            self.summary["stage7"] = {"status": "skipped", "reason": "no_alive"}
            return
        alive_file = d / "alive_web.txt"
        write_lines(alive_file, alive or [f"https://{self.target}"])
        results = {}

        # ── 1) nuclei — template tabanlı zafiyet / yanlış konfigürasyon taraması ──
        if _perf(self.cfg, "nuclei", True):
            if tool_exists("nuclei"):
                sev = (_cfg_get(self.cfg, "tools", "nuclei_severity",
                                default="low,medium,high,critical") or "").strip()
                sev_arg = f" -severity {sev}" if sev else ""
                rl = int(_cfg_get(self.cfg, "settings", "rate_limit", default=0) or 0)
                rl_arg = f" -rate-limit {max(rl, 1) * 15}" if rl else ""
                nf = d / "nuclei.txt"
                njson = d / "nuclei.jsonl"
                info(f"nuclei — {len(alive) or 1} canlı host taranıyor{(' ['+sev+']') if sev else ''}")
                run_cmd(f"nuclei -l {alive_file}{sev_arg}{rl_arg} -silent "
                        f"-o {nf} -jsonl -je {njson}",
                        timeout=T["nuclei"], log=self.log, label="nuclei", retries=0)
                cnt = 0
                if nf.exists():
                    cnt = sum(1 for _ in nf.read_text(errors="replace").splitlines() if _.strip())
                ok(f"nuclei: {cnt} bulgu → {nf.name}")
                results["nuclei"] = {"findings": cnt, "file": str(nf)}
            else:
                sub("nuclei not found — template zafiyet taraması atlandı")
        else:
            sub("nuclei devre dışı (performance.nuclei=false)")

        # ── 2) ffuf — dizin + parametre fuzzing ───────────────────────────────
        if _perf(self.cfg, "ffuf", True):
            if tool_exists("ffuf"):
                threads = int(_cfg_get(self.cfg, "tools", "ffuf_threads", default=40))
                dir_wl = (_cfg_get(self.cfg, "tools", "wordlist", default="") or "").strip()
                par_wl = (_cfg_get(self.cfg, "tools", "param_wordlist", default="") or "").strip()
                # 2a) İlk birkaç canlı web host'ta dizin fuzzing
                if dir_wl and (Path(dir_wl).exists() or DRY_RUN):
                    for i, u in enumerate((alive or [f"https://{self.target}"])[:3]):
                        of = d / f"ffuf_dir_{i}.json"
                        info(f"ffuf dir → {u}")
                        run_cmd(f"ffuf -u {u.rstrip('/')}/FUZZ -w {dir_wl} -t {threads} "
                                f"-mc 200,204,301,302,307,401,403 -of json -o {of} -s",
                                timeout=T["ffuf"], log=self.log, label=f"ffuf-dir-{i}", retries=0)
                else:
                    sub("ffuf dizin fuzzing atlandı (tools.wordlist tanımsız)")
                # 2b) Parametreli URL'lerde gizli HTTP parametre keşfi
                params_cp = self.out / "05_categorized" / "params.txt"
                if par_wl and (Path(par_wl).exists() or DRY_RUN) and (params_cp.exists() or DRY_RUN):
                    seed = None
                    if params_cp.exists():
                        for ln in params_cp.read_text(errors="ignore").splitlines():
                            if ln.strip():
                                seed = ln.strip().split("?", 1)[0]
                                break
                    seed = seed or (alive[0] if alive else f"https://{self.target}")
                    of = d / "ffuf_params.json"
                    info(f"ffuf parametre fuzzing → {seed}")
                    run_cmd(f"ffuf -u {seed}?FUZZ=test -w {par_wl} -t {threads} "
                            f"-mc 200 -ac -of json -o {of} -s",
                            timeout=T["ffuf"], log=self.log, label="ffuf-params", retries=0)
                results["ffuf"] = {"note": "dir+param fuzzing"}
            else:
                sub("ffuf not found — fuzzing atlandı")
        else:
            sub("ffuf devre dışı (performance.ffuf=false)")

        # ── 3) trufflehog — toplanan URL/JS içinden sızmış secret taraması ─────
        if _perf(self.cfg, "secret_scan", True):
            if tool_exists("trufflehog"):
                sf = d / "secrets.txt"
                info("trufflehog — canlı host yanıtlarında secret taraması")
                run_cmd(f"trufflehog --no-update filesystem {self.out / '04_urls'} "
                        f"--results=verified,unknown",
                        out_file=sf, timeout=T["trufflehog"], label="trufflehog",
                        log=self.log, retries=0)
                results["trufflehog"] = {"file": str(sf) if sf.exists() else ""}
            else:
                sub("trufflehog not found — secret taraması atlandı")
        else:
            sub("secret taraması devre dışı (performance.secret_scan=false)")

        checkpoint(self._cp("stage7_done"),
                   [f"{k}:{v}" for k, v in results.items()], "deep_web")
        self.summary["stage7"] = {"status": "done", "target": self.target, "modules": results}

    # ── Stage 0 — URL seed ────────────────────────────────────────────────────
    def stage0_seed_urls(self):
        stage(0, "URL Seed Mode (-u/--single)")
        urls = []
        default_scheme = (_cfg_get(self.cfg, "settings", "default_scheme", default="https") or "https").strip()
        for u in self.url_targets:
            u = (u or "").strip()
            if not u:
                continue
            u = _normalize_url_like(u, default_scheme=default_scheme)
            if not u.startswith(("http://","https://")):
                u = f"{default_scheme}://{u}"
            if bool(_cfg_get(self.cfg, "settings", "canonicalize_urls", default=True)):
                u = canonicalize_url(u)
            urls.append(u)
        urls = [u for u in urls if u]
        urls = list(dict.fromkeys(urls))
        if not urls:
            err("No URLs found — exiting")
            sys.exit(1)
        ok(f"Seed URLs: {len(urls):,}")
        for u in urls[:10]:
            sub(u)
        if len(urls) > 10:
            sub(f"... and {len(urls)-10} more")
        hosts = []
        for u in urls:
            h = urlparse(u).hostname or ""
            h = re.sub(r"^[*]\.", "", h)
            if h:
                hosts.append(h)
        hosts = list(dict.fromkeys(hosts))
        write_lines(self._cp("stage2_subdomains"), hosts if hosts else [self.target])
        write_lines(self._cp("stage3_alive"),       urls)
        self.summary.setdefault("stage2", {"status": "done", "count": len(hosts), "note": "url_seed"})
        self.summary.setdefault("stage3", {"status": "done", "count": len(urls),  "note": "url_seed"})

    # ── Run ───────────────────────────────────────────────────────────────────
    def run(self, stages=None):
        all_s = {
            1: self.stage1_oneattack,      2: self.stage2_subdomains,
            3: self.stage3_alive,      4: self.stage4_urls,
            5: self.stage5_categorise, 6: self.stage6_service_enum,
            7: self.stage7_deep_web,
        }
        if self.url_targets:
            if (not self.resume or not self._cp_ok("stage1_done")) and (not stages or 1 in stages):
                self.stage1_oneattack()
            if not self.resume or not self._cp_ok("stage3_alive"):
                self.stage0_seed_urls()
            run_stages = stages or [4, 5, 7]
        else:
            run_stages = stages or list(range(1, 8))
        try:
            for n in run_stages:
                if _INT.hard():
                    warn("Hard exit — writing report...")
                    break
                if n not in all_s:
                    warn(f"Unknown stage: {n}")
                    continue
                try:
                    all_s[n]()
                except SystemExit:
                    warn("Force exit — writing report...")
                    break
                except Exception as e:
                    err(f"Stage {n} crashed: {e}")
                    self.log.exception(f"Stage {n} fatal")
                    warn("Continuing to next stage...")
                _INT.reset()
        finally:
            self.generate_report()


# ── Legal ─────────────────────────────────────────────────────────────────────
def legal_warning():
    print(f"""{C.YELLOW}{C.BOLD}
  ⚠  LEGAL WARNING
  {'─'*56}
  This tool may only be used on AUTHORIZED targets under
  a valid bug bounty program. Unauthorized use is illegal.
  {'─'*56}{C.RESET}""")
    try:
        ans = input(f"  {C.BOLD}I confirm I have authorization (yes/no): {C.RESET}").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.")
        sys.exit(0)
    if ans not in ("yes", "y", "evet", "e"):
        print("Cancelled.")
        sys.exit(0)

# ── CLI ───────────────────────────────────────────────────────────────────────
def main():
    print(f"""{C.CYAN}{C.BOLD}
    ██████╗ ███╗   ██╗███████╗ █████╗ ████████╗████████╗ █████╗  ██████╗██╗  ██╗
   ██╔═══██╗████╗  ██║██╔════╝██╔══██╗╚══██╔══╝╚══██╔══╝██╔══██╗██╔════╝██║ ██╔╝
   ██║   ██║██╔██╗ ██║█████╗  ███████║   ██║      ██║   ███████║██║     █████╔╝ 
   ██║   ██║██║╚██╗██║██╔══╝  ██╔══██║   ██║      ██║   ██╔══██║██║     ██╔═██╗ 
   ╚██████╔╝██║ ╚████║███████╗██║  ██║   ██║      ██║   ██║  ██║╚██████╗██║  ██╗
    ╚═════╝ ╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝   ╚═╝      ╚═╝   ╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝
  ╔══════════════════════════════════════════════════════╗
  ║  OneAttack Sequential Scanner v6.0                      ║
  ║  Attack → Subs → Alive → URLs → Cats → Services       ║
  ╚══════════════════════════════════════════════════════╝{C.RESET}""")

    p = argparse.ArgumentParser(description="OneAttack Bug Bounty Scanner v6.5")
    p.add_argument("-d", "--domain",    required=False, default=None)
    p.add_argument("-t", "--targets",   nargs="+", dest="targets", metavar="TARGET",
                   help="Bir veya daha fazla hedef (domain / IP / CIDR). Her biri sırayla taranır.")
    p.add_argument("-iL", "--target-list", dest="target_list", metavar="FILE",
                   help="Hedef listesi dosyası (nmap -iL tarzı; satır başına domain/IP/CIDR).")
    p.add_argument("-u", "--url",       nargs="+", dest="urls", metavar="URL")
    p.add_argument("-U", "--url-file",  dest="url_file", metavar="FILE")
    p.add_argument("--single",          dest="single", metavar="TARGET")
    p.add_argument("-s", "--stages",    nargs="+", type=int)
    for i in range(1, 8):
        p.add_argument(f"--stage{i}", action="store_true", help=f"Run only stage {i}")
    p.add_argument("--resume",          action="store_true")
    p.add_argument("--no-legal",        action="store_true")
    p.add_argument("--dry-run",         action="store_true", dest="dry_run",
                   help="Simülasyon: hiçbir araç çalıştırılmaz, sadece çalışacak komutları gösterir")
    p.add_argument("--no-host-discovery", action="store_true", dest="no_host_disc",
                   help="CIDR hedeflerini canlı host'lara genişletme (nmap -sn ping sweep'i atla)")
    p.add_argument("--config",          default=str(CFG_FILE))

    # ── Performans profilleri (uzun süren taramaları aç/kapa) ──────────────────
    perf = p.add_argument_group("Performans (uzun süren taramalar)")
    perf.add_argument("--fast", action="store_true",
                      help="Hızlı profil: tam port taraması, UDP, OS tespiti, vuln NSE, "
                           "nikto, gobuster ve derin crawl kapatılır.")
    perf.add_argument("--thorough", "--full", action="store_true", dest="thorough",
                      help="Kapsamlı profil: tüm uzun süren taramalar açılır.")
    # Granüler ezmeler (config'i ve profili ezer)
    perf.add_argument("--no-full-ports",  action="store_true", help="Tam 65535 port taraması yerine top-ports")
    perf.add_argument("--full-ports",     action="store_true", help="Tam 65535 port taramasını zorla")
    perf.add_argument("--no-udp",         action="store_true", help="UDP taramasını atla")
    perf.add_argument("--no-vuln",        action="store_true", help="nmap NSE vulners/vuln (CVE/CVSS) atla")
    perf.add_argument("--no-os",          action="store_true", help="nmap -O OS tespitini atla")
    perf.add_argument("--no-searchsploit",action="store_true", help="Exploit-DB eşlemeyi atla")
    perf.add_argument("--no-service-enum",action="store_true", help="Servise özel enum modüllerini atla")
    perf.add_argument("--no-nikto",       action="store_true", help="nikto web taramasını atla")
    perf.add_argument("--no-gobuster",    action="store_true", help="gobuster dizin brute atla")
    perf.add_argument("--no-snmp-brute",  action="store_true", help="onesixtyone SNMP brute atla")
    perf.add_argument("--no-crawl",       action="store_true", help="katana derin crawl yerine sığ (derinlik 2)")
    perf.add_argument("--no-active-dns",  action="store_true", help="puredns/massdns + alterx/dnsgen aktif DNS keşfini atla")
    perf.add_argument("--no-nuclei",      action="store_true", help="nuclei template zafiyet taramasını atla")
    perf.add_argument("--no-ffuf",        action="store_true", help="ffuf parametre/dizin fuzzing atla")
    perf.add_argument("--no-secret-scan", action="store_true", help="trufflehog secret taramasını atla")
    perf.add_argument("--no-cloud-recon", action="store_true", help="cloud_enum bulut varlık keşfini atla")
    perf.add_argument("--top-ports",      type=int, metavar="N",
                      help="Tam tarama kapalıyken taranacak TCP top-port sayısı (varsayılan 1000)")

    args = p.parse_args()

    global DRY_RUN
    DRY_RUN = bool(args.dry_run)
    if DRY_RUN:
        print(f"{C.YELLOW}{C.BOLD}  ⚙  DRY-RUN modu — hiçbir tarama gerçekten çalıştırılmayacak.{C.RESET}")

    cfg = load_config(Path(args.config))

    # ── Performans profillerini / CLI ezmelerini uygula ────────────────────────
    perf_cfg = cfg.setdefault("performance", {})
    if args.fast and args.thorough:
        err("--fast ve --thorough birlikte kullanılamaz"); sys.exit(1)
    if args.fast:
        perf_cfg.update({
            "full_port_scan": False, "udp_scan": False, "os_detection": False,
            "vuln_scan": False, "nikto": False, "gobuster": False,
            "deep_crawl": False, "active_dns_brute": False, "dns_permutation": False,
            "cloud_recon": False, "nuclei": False, "ffuf": False, "secret_scan": False,
        })
        info("Performans profili: --fast (uzun süren taramalar kısıldı)")
    if args.thorough:
        perf_cfg.update({
            "full_port_scan": True, "udp_scan": True, "os_detection": True,
            "vuln_scan": True, "searchsploit": True, "service_modules": True,
            "nikto": True, "gobuster": True, "snmp_brute": True, "deep_crawl": True,
            "active_dns_brute": True, "dns_permutation": True, "cloud_recon": True,
            "nuclei": True, "ffuf": True, "secret_scan": True,
        })
        info("Performans profili: --thorough (tüm taramalar açık)")
    # Granüler ezmeler — profilden sonra uygulanır (öncelik CLI'da)
    if args.no_full_ports:   perf_cfg["full_port_scan"] = False
    if args.full_ports:      perf_cfg["full_port_scan"] = True
    if args.no_udp:          perf_cfg["udp_scan"] = False
    if args.no_vuln:         perf_cfg["vuln_scan"] = False
    if args.no_os:           perf_cfg["os_detection"] = False
    if args.no_searchsploit: perf_cfg["searchsploit"] = False
    if args.no_service_enum: perf_cfg["service_modules"] = False
    if args.no_nikto:        perf_cfg["nikto"] = False
    if args.no_gobuster:     perf_cfg["gobuster"] = False
    if args.no_snmp_brute:   perf_cfg["snmp_brute"] = False
    if args.no_crawl:        perf_cfg["deep_crawl"] = False
    if args.no_active_dns:   perf_cfg["active_dns_brute"] = False; perf_cfg["dns_permutation"] = False
    if args.no_nuclei:       perf_cfg["nuclei"] = False
    if args.no_ffuf:         perf_cfg["ffuf"] = False
    if args.no_secret_scan:  perf_cfg["secret_scan"] = False
    if args.no_cloud_recon:  perf_cfg["cloud_recon"] = False
    if args.top_ports:       perf_cfg["port_scan_top_ports"] = int(args.top_ports)

    default_scheme = (_cfg_get(cfg, "settings", "default_scheme", default="https") or "https").strip()

    url_targets = []
    if args.single:
        url_targets.append(args.single)
    if args.urls:
        url_targets.extend(list(args.urls))
    if args.url_file:
        uf = Path(args.url_file)
        if not uf.exists():
            err(f"--url-file not found: {uf}"); sys.exit(1)
        for ln in uf.read_text(errors="replace").splitlines():
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                url_targets.append(ln)

    url_targets = [(_normalize_url_like(u, default_scheme=default_scheme)) for u in url_targets if (u or "").strip()]
    url_targets = [u for u in url_targets if u]
    url_targets = list(dict.fromkeys(url_targets))

    stage_flags = [i for i in range(1, 8) if getattr(args, f"stage{i}")]
    if stage_flags and args.stages:
        stages = sorted(set(stage_flags + list(args.stages)))
    elif stage_flags:
        stages = sorted(set(stage_flags))
    else:
        stages = args.stages

    # ── Hedef listesi oluştur (domain + -t/--targets + -iL/--target-list) ──────
    raw_targets = []
    if args.domain:
        raw_targets.append(args.domain)
    if args.targets:
        raw_targets.extend(args.targets)
    targets = _expand_targets(raw_targets, target_file=args.target_list)

    # Hiç hedef verilmediyse seed URL'lerden domain otomatik tespit et
    if not targets:
        if url_targets:
            auto = _extract_domain_from_any(url_targets[0])
            if auto:
                info(f"Domain auto-detected: {auto}")
                targets = [auto]
            else:
                err("Domain could not be detected — use -d"); sys.exit(1)
        else:
            err("-d/--domain, -t/--targets veya -iL/--target-list gerekli (ya da -u/--single ile URL)")
            sys.exit(1)

    # ── Scope enforcement: out_of_scope_ips ile kesişen hedefleri çıkar ────────
    oos = _cfg_get(cfg, "scope", "out_of_scope_ips", default=[]) or []
    if oos:
        kept, dropped = [], []
        for t in targets:
            if _is_ip_target(t) and _ip_in_scope_exclusions(t, oos):
                dropped.append(t)
            else:
                kept.append(t)
        for t in dropped:
            warn(f"KAPSAM DIŞI (scope.out_of_scope_ips) — atlanıyor: {t}")
        if dropped:
            info(f"Scope enforcement: {len(dropped)} hedef kapsam dışı bırakıldı, {len(kept)} kaldı")
        targets = kept
        if not targets:
            err("Tüm hedefler kapsam dışı (scope.out_of_scope_ips) — çıkılıyor"); sys.exit(1)

    # ── Host discovery: CIDR hedeflerini canlı IP'lere genişlet ────────────────
    if not args.no_host_disc and any("/" in t for t in targets):
        targets = _expand_cidr_live_hosts(targets, cfg)
        # genişletme sonrası scope tekrar uygula (canlı IP kapsam dışı olabilir)
        if oos:
            targets = [t for t in targets
                       if not (_is_ip_target(t) and _ip_in_scope_exclusions(t, oos))]
        if not targets:
            err("Host discovery sonrası taranacak hedef kalmadı — çıkılıyor"); sys.exit(1)

    # Birden fazla hedef varsa url_targets (seed) tek bir hedefe ait olduğundan
    # yalnızca tekil hedef modunda uygulanır.
    multi = len(targets) > 1
    if multi and url_targets:
        warn("Çoklu hedef modunda -u/-U/--single seed URL'leri yok sayılır.")
        url_targets = []

    if not args.no_legal:
        legal_warning()

    total = len(targets)
    if multi:
        ip_n  = sum(1 for t in targets if _is_ip_target(t))
        info(f"Toplam {total} hedef sıraya alındı  (IP/CIDR: {ip_n}, domain: {total-ip_n})")

    for idx, tgt in enumerate(targets, 1):
        if total > 1:
            kind = "IP/CIDR" if _is_ip_target(tgt) else "domain"
            print(f"\n{C.CYAN}{C.BOLD}{'━'*60}\n  [{idx}/{total}] TARGET: {tgt}  ({kind})\n{'━'*60}{C.RESET}")
        try:
            OneAttackPipeline(
                tgt, cfg,
                resume=args.resume,
                url_targets=url_targets if (url_targets and not multi) else None,
            ).run(stages=stages)
        except SystemExit:
            if total > 1:
                warn(f"Hedef atlandı: {tgt} — sonraki hedefe geçiliyor")
                continue
            raise
        except Exception as e:
            err(f"Hedef başarısız ({tgt}): {e}")
            if total > 1:
                continue
            raise

    if total > 1:
        print(f"\n{C.GREEN}{C.BOLD}  ✔ Tüm hedefler tamamlandı ({total}/{total}){C.RESET}")

if __name__ == "__main__":
    main()
