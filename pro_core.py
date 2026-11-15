#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  Octoscan — Çekirdek Altyapı (pro_core)                               ║
# ║  Sıfırdan yazılmış: config, komut çalıştırma, hedef işleme, bulgu modeli   ║
# ║  Yetkili sızma testleri / bug bounty içindir. Sorumluluk kullanıcıdadır.   ║
# ╚══════════════════════════════════════════════════════════════════════════╝
"""
pro_core — Octoscan'nun paylaşılan altyapısı.

Tasarım ilkeleri (mevcut Octoscan'teki hatalardan ders çıkarılarak):
  * Config GERÇEKTEN okunur. Tek bir düz anahtar şeması (settings/scope/tools/
    providers) ve kodun okuduğu anahtarlar = dosyadaki anahtarlar.
  * Hiçbir harici dosyaya import bağımlılığı yok (self-contained).
  * Araç yoksa zarifçe atlanır, asla çökmez.
  * Her tarama "Finding" (bulgu) üretir → rapor bulgu-güdümlüdür, ham log değil.
  * --dry-run ile tek bir paket bile gönderilmeden komut planı görülebilir.
"""

import os
import re
import sys
import json
import time
import shutil
import signal
import logging
import threading
import subprocess
import ipaddress
from pathlib import Path
from dataclasses import dataclass, field, asdict
from datetime import datetime
from urllib.parse import urlparse

# Konsolu UTF-8'e sabitle (Windows geliştirme uyumu; Linux'ta no-op).
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass

# ── İsteğe bağlı HTTP istemcileri ───────────────────────────────────────────
try:
    import yaml  # type: ignore
    _HAS_YAML = True
except Exception:
    _HAS_YAML = False

try:
    import requests as _requests  # type: ignore
    _HAS_REQUESTS = True
except Exception:
    _requests = None
    _HAS_REQUESTS = False

try:
    from curl_cffi import requests as _cf_requests  # type: ignore
    _HAS_CF = True
except Exception:
    _cf_requests = None
    _HAS_CF = False


# ════════════════════════════════════════════════════════════════════════════
# Renkler & log yardımcıları
# ════════════════════════════════════════════════════════════════════════════
class C:
    RED = "\033[91m"; GREEN = "\033[92m"; YELLOW = "\033[93m"
    BLUE = "\033[94m"; CYAN = "\033[96m"; MAGENTA = "\033[95m"
    WHITE = "\033[97m"; BOLD = "\033[1m"; DIM = "\033[2m"; RESET = "\033[0m"


def info(m): print(f"{C.BLUE}[*]{C.RESET} {m}", flush=True)
def ok(m):   print(f"{C.GREEN}[✓]{C.RESET} {m}", flush=True)
def warn(m): print(f"{C.YELLOW}[!]{C.RESET} {m}", flush=True)
def err(m):  print(f"{C.RED}[✗]{C.RESET} {m}", flush=True)
def sub(m):  print(f"  {C.DIM}→{C.RESET} {m}", flush=True)


def stage(title: str):
    print(f"\n{C.CYAN}{C.BOLD}{'═'*66}\n  {title}\n{'═'*66}{C.RESET}", flush=True)


def phase_banner(title: str, desc: str = ""):
    line = "━" * 66
    print(f"\n{C.MAGENTA}{C.BOLD}{line}\n  ▐ {title}{C.RESET}", flush=True)
    if desc:
        print(f"{C.MAGENTA}  {desc}{C.RESET}", flush=True)
    print(f"{C.MAGENTA}{C.BOLD}{line}{C.RESET}", flush=True)


_ANSI = re.compile(r"\x1b\[[0-9;]*m")
def strip_ansi(s: str) -> str:
    return _ANSI.sub("", s or "")


# ════════════════════════════════════════════════════════════════════════════
# Global durum
# ════════════════════════════════════════════════════════════════════════════
DRY_RUN = False      # --dry-run: komutları göster, çalıştırma
VERBOSE = False
_ACTIVE_SCOPE = None  # ScopeManager (duck-typed: in_scope_url) — kapsam zorlaması


def set_dry_run(v: bool):
    global DRY_RUN
    DRY_RUN = bool(v)


def set_active_scope(scope):
    """Aktif ScopeManager'ı kaydeder; http_fetch kapsam dışı URL'leri reddeder."""
    global _ACTIVE_SCOPE
    _ACTIVE_SCOPE = scope


# ── İstemci-tarafı hız sınırı (yerleşik HTTP probları için) ───────────────────
_RATE_LOCK = threading.Lock()
_LAST_REQ = [0.0]


def _throttle(cfg):
    """settings.http_rate (istek/sn) uyarınca istekleri yavaşlatır + jitter ekler.
    0/boş = sınırsız. 'safe-active' iddiasının gerçek karşılığı budur."""
    try:
        rate = float(cfg_get(cfg, "settings", "http_rate", default=0) or 0)
    except Exception:
        rate = 0
    if rate <= 0:
        return
    interval = 1.0 / rate
    try:
        jmax = float(cfg_get(cfg, "settings", "http_jitter_ms", default=0) or 0) / 1000.0
    except Exception:
        jmax = 0.0
    with _RATE_LOCK:
        now = time.time()
        wait = (_LAST_REQ[0] + interval) - now
        if wait > 0:
            time.sleep(wait)
        if jmax > 0:
            import random as _r
            time.sleep(_r.uniform(0, jmax))
        _LAST_REQ[0] = time.time()


def set_verbose(v: bool):
    global VERBOSE
    VERBOSE = bool(v)


# ── İnteraktif girdi yardımcıları (menü / onay) ──────────────────────────────
def ask_yes_no(question: str, default: bool = True) -> bool:
    """Evet/hayır sorusu. Etkileşimsiz oturumda / dry-run'da default döner."""
    if DRY_RUN:
        return True
    if not sys.stdin.isatty():
        return default
    hint = "[E/h]" if default else "[e/H]"
    try:
        ans = input(f"  {C.BOLD}{C.WHITE}{question}{C.RESET} {hint}: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    if not ans:
        return default
    return ans in ("e", "evet", "y", "yes", "1")


def ask_choice(title: str, options: list, default: int = 1) -> int:
    """Numaralı menü gösterir, seçilen index'i (1-tabanlı) döndürür.
    options: [(etiket, açıklama)] listesi. Etkileşimsiz → default."""
    print(f"\n{C.CYAN}{C.BOLD}  {title}{C.RESET}")
    print(f"  {C.DIM}{'─'*56}{C.RESET}")
    for i, opt in enumerate(options, 1):
        label = opt[0] if isinstance(opt, (list, tuple)) else str(opt)
        desc = opt[1] if isinstance(opt, (list, tuple)) and len(opt) > 1 else ""
        print(f"  {C.GREEN}{C.BOLD}{i:>2}{C.RESET}) {C.BOLD}{label}{C.RESET}"
              + (f"\n      {C.DIM}{desc}{C.RESET}" if desc else ""))
    print(f"  {C.DIM}{'─'*56}{C.RESET}")
    if not sys.stdin.isatty() or DRY_RUN:
        return default
    while True:
        try:
            ans = input(f"  {C.BOLD}Seçim [{default}]: {C.RESET}").strip()
        except (EOFError, KeyboardInterrupt):
            return default
        if not ans:
            return default
        if ans.isdigit() and 1 <= int(ans) <= len(options):
            return int(ans)
        warn(f"1 ile {len(options)} arası bir sayı girin.")


def ask_text(question: str, default: str = "") -> str:
    """Serbest metin sorar. Etkileşimsiz → default."""
    if not sys.stdin.isatty() or DRY_RUN:
        return default
    try:
        ans = input(f"  {C.BOLD}{C.WHITE}{question}{C.RESET}"
                    + (f" [{default}]" if default else "") + ": ").strip()
    except (EOFError, KeyboardInterrupt):
        return default
    return ans or default


# ── Kesinti (Ctrl+C) yönetimi ───────────────────────────────────────────────
class _Interrupt:
    _soft = False     # mevcut aracı durdur
    _hard = False     # tümüyle çık
    _last = 0.0
    _lock = threading.Lock()

    @classmethod
    def soft(cls): return cls._soft
    @classmethod
    def hard(cls): return cls._hard

    @classmethod
    def reset(cls):
        with cls._lock:
            cls._soft = False

    @classmethod
    def handle(cls, sig, frm):
        now = time.time()
        with cls._lock:
            if now - cls._last < 1.5:
                cls._hard = True
                print(f"\n{C.RED}[✗] Zorla çıkılıyor...{C.RESET}", flush=True)
            else:
                cls._soft = True
                print(f"\n{C.YELLOW}[!]{C.RESET} Ctrl+C — araç durduruldu "
                      f"(çıkmak için tekrar bas)", flush=True)
            cls._last = now


INT = _Interrupt
try:
    signal.signal(signal.SIGINT, INT.handle)
except Exception:
    pass


# ════════════════════════════════════════════════════════════════════════════
# Config — anahtarlar kod ile BİREBİR aynı (mevcut Octoscan'teki hatanın tersi)
# ════════════════════════════════════════════════════════════════════════════
DEFAULT_CONFIG = {
    "settings": {
        "threads": 40,
        "rate_limit": 500,        # paket/sn (naabu/masscan)
        "http_rate": 20,          # istek/sn (yerleşik HTTP probları; 0=sınırsız)
        "http_jitter_ms": 120,    # istek başına rastgele gecikme (ms)
        "timeout": 20,            # saniye (HTTP)
        "nmap_timing": "T4",
        "udp_top_ports": 50,
        "max_live_hosts": 256,
        "full_port_scan": True,   # True: 1-65535, False: top-1000
        "use_curl_cffi": True,
        "curl_cffi_impersonate": "chrome120",
        "proxy": "",
        "user_agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "nuclei_severity": "info,low,medium,high,critical",
        "nuclei_rate_limit": 150,
        "web_top_ports": [80, 443, 8080, 8443, 8000, 8888, 9000, 9090, 3000, 5000, 7001],
    },
    "scope": {
        "out_of_scope_ips": [],   # taranmayacak IP/CIDR
        "exclude_ports": [],      # port taramalarından hariç
        "exclude_subdomains": [],
        "max_subdomains": 5000,
        "max_urls": 50000,
    },
    "tools": {
        "wordlist_dirs": "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
        "wordlist_files": "/usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt",
        "wordlist_dns": "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
        "wordlist_api": "/usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt",
        "nmap_tcp_flags": "-sV -sC -O",
        "resolvers": "",          # dnsx/puredns resolver dosyası (boşsa sistem)
    },
    "providers": {               # API anahtarları (opsiyonel, recon zenginleştirir)
        "shodan": "",
        "censys_id": "",
        "censys_secret": "",
        "virustotal": "",
        "github": "",
        "chaos": "",
        "securitytrails": "",
    },
    "output": {
        "directory": "output_pro",
        "formats": ["html", "markdown", "json", "pdf"],
    },
    "notifications": {
        "slack_webhook": "",
        "discord_webhook": "",
        "telegram_bot_token": "",
        "telegram_chat_id": "",
    },
}


def _deep_merge(base: dict, override: dict) -> dict:
    """override değerlerini base üzerine özyinelemeli uygular (base kopyalanır)."""
    out = dict(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config(path=None) -> dict:
    """pro_config.yaml yükler. Dosyadaki anahtarlar DEFAULT_CONFIG üzerine biner.
    Böylece kullanıcının yazdığı her değer gerçekten etkili olur."""
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))  # derin kopya
    if not path:
        return cfg
    p = Path(path)
    if not p.exists():
        warn(f"Config bulunamadı ({p}) — gömülü varsayılanlar kullanılıyor")
        return cfg
    if not _HAS_YAML:
        warn("PyYAML yok — config okunamadı, varsayılanlar kullanılıyor "
             "(pip install pyyaml)")
        return cfg
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8", errors="replace")) or {}
        cfg = _deep_merge(cfg, data)
        ok(f"Config yüklendi: {p}")
    except Exception as e:
        warn(f"Config ayrıştırılamadı ({e}) — varsayılanlar kullanılıyor")
    return cfg


def cfg_get(cfg: dict, *keys, default=None):
    cur = cfg
    for k in keys:
        if not isinstance(cur, dict):
            return default
        cur = cur.get(k)
        if cur is None:
            return default
    return cur


def has_provider_key(cfg: dict, name: str) -> bool:
    v = str(cfg_get(cfg, "providers", name, default="") or "").strip()
    return bool(v) and v.lower() not in {"your_key_here", "change_me", "none", "null"}


# ════════════════════════════════════════════════════════════════════════════
# Logger
# ════════════════════════════════════════════════════════════════════════════
def setup_logger(log_file: Path) -> logging.Logger:
    log = logging.getLogger(f"octoscan_{Path(log_file).stem}_{id(log_file)}")
    log.setLevel(logging.DEBUG)
    log.propagate = False
    for h in list(log.handlers):
        log.removeHandler(h)
    try:
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        log.addHandler(fh)
    except Exception:
        pass
    return log


# ════════════════════════════════════════════════════════════════════════════
# Araç tespiti & komut çalıştırma
# ════════════════════════════════════════════════════════════════════════════
_TOOL_CACHE: dict = {}


def tool_exists(name: str) -> bool:
    """Araç PATH'te mi? --dry-run'da her araç 'var' sayılır (komut planı için)."""
    if DRY_RUN:
        return True
    if name in _TOOL_CACHE:
        return _TOOL_CACHE[name]
    found = shutil.which(name) is not None
    _TOOL_CACHE[name] = found
    return found


def require_tools(*names) -> list:
    """Verilen araçlardan eksik olanların listesini döndürür."""
    return [n for n in names if not tool_exists(n)]


def is_root() -> bool:
    try:
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except Exception:
        return False


def run(cmd, out_file=None, timeout=300, log=None, label="",
        retries=0, retry_delay=4, silent=False, env_extra=None) -> tuple:
    """Bir shell komutunu çalıştırır. (ok: bool, stdout: str) döndürür.

    - out_file verilirse stdout oraya yazılır (araç kendi -o'suyla yazıyorsa boş kalır).
    - --dry-run'da komut yalnızca gösterilir.
    - timeout aşılırsa süreç öldürülür.
    - retries>0 ise çıktı 0 satırsa yeniden denenir.
    """
    label = label or (cmd.split()[0] if isinstance(cmd, str) else str(cmd[0]))
    if INT.hard():
        return False, ""
    if DRY_RUN:
        shown = cmd if isinstance(cmd, str) else " ".join(cmd)
        print(f"  {C.YELLOW}[DRY-RUN]{C.RESET} {C.DIM}{label}:{C.RESET} {shown}")
        if log:
            log.info(f"[DRY-RUN] {shown}")
        return True, ""

    attempt = 0
    while True:
        _ok, txt = _run_once(cmd, out_file, timeout, log, label, silent, env_extra)
        if INT.hard() or INT.soft():
            return _ok, txt
        lines = 0
        if out_file and Path(out_file).exists() and Path(out_file).stat().st_size > 0:
            lines = _count_lines(out_file)
        else:
            lines = len([l for l in (txt or "").splitlines() if l.strip()])
        if lines > 0 or attempt >= retries:
            return _ok, txt
        attempt += 1
        if not silent:
            warn(f"{label}: 0 satır — yeniden deneme {attempt}/{retries} ({retry_delay}s)")
        time.sleep(retry_delay)


def _run_once(cmd, out_file, timeout, log, label, silent, env_extra) -> tuple:
    start = time.time()
    if not silent:
        sub(f"{label} ...")
    proc = [None]
    out_buf = [b""]
    err_buf = [b""]
    timed_out = [False]
    killed = [False]

    def _worker():
        try:
            env = dict(os.environ)
            env.setdefault("PYTHONUNBUFFERED", "1")
            if env_extra:
                env.update(env_extra)
            p = subprocess.Popen(
                cmd, shell=isinstance(cmd, str),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            )
            proc[0] = p
            o, e = p.communicate()
            out_buf[0] = o or b""
            err_buf[0] = e or b""
        except Exception as ex:
            err_buf[0] = str(ex).encode()

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    waited = 0.0
    while t.is_alive():
        t.join(0.25)
        waited += 0.25
        if INT.soft() or INT.hard():
            killed[0] = True
            _kill(proc[0]); break
        if waited >= timeout:
            timed_out[0] = True
            _kill(proc[0]); break

    elapsed = round(time.time() - start, 1)
    rc = proc[0].returncode if proc[0] else -1
    txt = out_buf[0].decode("utf-8", errors="replace")
    etxt = err_buf[0].decode("utf-8", errors="replace")

    if out_file and txt.strip():
        try:
            Path(out_file).parent.mkdir(parents=True, exist_ok=True)
            Path(out_file).write_text(txt, encoding="utf-8", errors="replace")
        except Exception:
            pass

    lc = (_count_lines(out_file) if (out_file and Path(out_file).exists())
          else len([l for l in txt.splitlines() if l.strip()]))

    if log:
        log.info(f"CMD: {mask_secrets(str(cmd))} | rc={rc} | {elapsed}s | lines={lc}")
        if etxt.strip():
            log.debug(f"STDERR[{label}]: {mask_secrets(strip_ansi(etxt))[:1200]}")

    if not silent:
        if killed[0]:
            warn(f"{label} durduruldu ({elapsed}s)")
        elif timed_out[0]:
            warn(f"{label} zaman aşımı ({timeout}s) — atlanıyor")
        elif rc == 0:
            ok(f"{label} ({elapsed}s) — {lc:,} satır")
        else:
            # rc!=0 çoğu güvenlik aracında 'bulgu yok' demektir; sessiz uyarı
            if VERBOSE:
                warn(f"{label} çıkış kodu {rc} ({elapsed}s) — {lc:,} satır")
            else:
                sub(f"{label} bitti ({elapsed}s) — {lc:,} satır")
    INT.reset()
    return (rc == 0 and not timed_out[0] and not killed[0]), txt


def _kill(p):
    if not p:
        return
    try:
        p.kill(); p.wait(3)
    except Exception:
        pass


def _count_lines(path) -> int:
    try:
        n = 0
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for _ in f:
                n += 1
        return n
    except Exception:
        return 0


def read_text(path, limit=80_000_000) -> str:
    try:
        p = Path(path)
        if not p.exists():
            return ""
        if p.stat().st_size > limit:
            return f"[ÇOK BÜYÜK: {p.stat().st_size} bayt — kısaltıldı]\n"
        return p.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return ""


def write_lines(path, lines):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(str(l) for l in lines) + ("\n" if lines else ""),
                 encoding="utf-8", errors="replace")


def tool_help(name: str) -> str:
    """Aracın -h çıktısını döndürür (bayrak desteğini sürüm-bağımsız yoklamak için)."""
    if not tool_exists(name):
        return ""
    for flag in ("-h", "--help", "-help"):
        try:
            r = subprocess.run(f"{name} {flag}", shell=True, capture_output=True,
                               text=True, timeout=10)
            out = (r.stdout or "") + (r.stderr or "")
            if out.strip():
                return out
        except Exception:
            continue
    return ""


# ════════════════════════════════════════════════════════════════════════════
# Hedef işleme (domain / IP / CIDR) & scope
# ════════════════════════════════════════════════════════════════════════════
_HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$")


def extract_host(s: str) -> str:
    """URL ya da ham girdiden host kısmını çıkarır."""
    s = (s or "").strip()
    if not s:
        return ""
    try:
        s2 = s if s.startswith(("http://", "https://")) else "https://" + s
        h = urlparse(s2).hostname or ""
        return re.sub(r"^\*\.", "", h)
    except Exception:
        return s


def as_network(s: str):
    """Girdiyi ipaddress ağı olarak ayrıştırır (CIDR dahil); değilse None."""
    s = (s or "").strip().strip("[]")
    for cand in (s, extract_host(s)):
        cand = (cand or "").strip().strip("[]")
        if not cand:
            continue
        try:
            return ipaddress.ip_network(cand, strict=False)
        except ValueError:
            continue
    return None


def is_ip_target(s: str) -> bool:
    """IPv4/IPv6 adresi veya CIDR bloğu mu?"""
    host = extract_host(s) or s
    for cand in (host, s):
        cand = (cand or "").strip().strip("[]")
        try:
            ipaddress.ip_address(cand)
            return True
        except ValueError:
            pass
        try:
            ipaddress.ip_network(cand, strict=False)
            if "/" in cand:
                return True
        except ValueError:
            pass
    return False


def is_cidr(s: str) -> bool:
    net = as_network(s)
    return bool(net is not None and net.num_addresses > 1)


def resolve_ip(target: str) -> str:
    """Domain'i ilk A kaydına çözer. IP ise kendini döndürür."""
    if is_ip_target(target):
        return (extract_host(target) or target).strip().strip("[]")
    host = extract_host(target) or target
    try:
        import socket
        return socket.gethostbyname(host)
    except Exception:
        return ""


def ip_in_exclusions(target: str, exclude_list) -> bool:
    if not exclude_list:
        return False
    tnet = as_network(target)
    if tnet is None:
        return False
    for ex in exclude_list:
        try:
            enet = ipaddress.ip_network(str(ex).strip(), strict=False)
        except ValueError:
            continue
        if tnet.version != enet.version:
            continue
        if tnet.subnet_of(enet) or enet.subnet_of(tnet) or tnet.overlaps(enet):
            return True
    return False


def exclude_ports_arg(cfg: dict, tool: str) -> str:
    ports = [str(p).strip() for p in (cfg_get(cfg, "scope", "exclude_ports", default=[]) or [])
             if str(p).strip()]
    if not ports:
        return ""
    csv = ",".join(ports)
    if tool == "nmap":
        return f" --exclude-ports {csv}"
    if tool == "naabu":
        return f" -exclude-ports {csv}"
    if tool == "masscan":
        return f" --exclude-ports {csv}"
    return ""


def expand_targets(raw_list, target_file=None) -> list:
    """Domain/IP/CIDR karışık listeyi + -iL dosyasını tek listede normalize eder."""
    out = []

    def _add(x):
        x = (x or "").strip()
        if x and not x.startswith("#"):
            out.append(x)

    for it in (raw_list or []):
        _add(it)
    if target_file:
        tf = Path(target_file)
        if not tf.exists():
            err(f"Hedef listesi bulunamadı: {tf}")
            sys.exit(1)
        for ln in tf.read_text(errors="replace").splitlines():
            ln = ln.split("#", 1)[0].strip()
            for piece in re.split(r"[,\s]+", ln):
                _add(piece)
    return list(dict.fromkeys(out))


def expand_cidr_live(targets: list, cfg: dict, log=None) -> list:
    """CIDR hedeflerini nmap -sn ile canlı IP'lere genişletir (ölü IP taramamak için)."""
    max_hosts = int(cfg_get(cfg, "settings", "max_live_hosts", default=256))
    out = []
    for t in targets:
        if not is_cidr(t):
            out.append(t)
            continue
        net = str(as_network(t))
        if DRY_RUN:
            print(f"  {C.YELLOW}[DRY-RUN]{C.RESET} host-discovery: nmap -sn -n {net}")
            out.append(t)
            continue
        if not tool_exists("nmap"):
            warn(f"nmap yok — {net} host-discovery'siz taranacak")
            out.append(t)
            continue
        info(f"Host discovery (nmap -sn) → {net}")
        _, txt = run(f"nmap -sn -n -T4 {net} -oG -", timeout=1800, log=log,
                     label="host-discovery", silent=True)
        live = []
        for ln in (txt or "").splitlines():
            m = re.search(r"Host:\s+(\S+).*Status:\s+Up", ln)
            if m:
                live.append(m.group(1))
        live = list(dict.fromkeys(live))
        if not live:
            warn(f"{net}: canlı host yok — CIDR olduğu gibi işlenecek")
            out.append(t)
            continue
        if len(live) > max_hosts:
            warn(f"{net}: {len(live)} canlı host, ilk {max_hosts} alınacak")
            live = live[:max_hosts]
        ok(f"{net}: {len(live)} canlı host bulundu")
        out.extend(live)
    return list(dict.fromkeys(out))


def safe_name(s: str) -> str:
    return re.sub(r"[^0-9A-Za-z._-]", "_", s)


# ════════════════════════════════════════════════════════════════════════════
# Bulgu (Finding) modeli — rapor bunun üzerine kurulur
# ════════════════════════════════════════════════════════════════════════════
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_COLOR = {
    "critical": "#dc2626", "high": "#ea580c", "medium": "#d97706",
    "low": "#2563eb", "info": "#6b7280",
}
SEVERITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def cvss_to_severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


# ── Durum makineleri (PRD §2) ────────────────────────────────────────────────
class StepState:
    """Bir test adımının yaşam döngüsü."""
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"          # profil/kapsam gereği atlandı
    NOT_TESTED = "NOT_TESTED"    # araç yok → test YAPILMADI (asla NOT_VULNERABLE değil)
    INCONCLUSIVE = "INCONCLUSIVE"
    ALL = ["PENDING", "RUNNING", "COMPLETED", "FAILED", "SKIPPED",
           "NOT_TESTED", "INCONCLUSIVE"]


class FindingStatus:
    """Bir bulgunun doğrulama durumu (PRD §2)."""
    CONFIRMED = "CONFIRMED"
    POTENTIAL = "POTENTIAL"
    NOT_VULNERABLE = "NOT_VULNERABLE"
    INCONCLUSIVE = "INCONCLUSIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    REMEDIATED = "REMEDIATED"
    ALL = ["CONFIRMED", "POTENTIAL", "NOT_VULNERABLE", "INCONCLUSIVE",
           "FALSE_POSITIVE", "REMEDIATED"]


class RunProfile:
    """Çalışma profili — hangi risk seviyesindeki adımların çalışabileceğini belirler."""
    PASSIVE = "passive"             # hedefe istek yok (pasif kaynaklar)
    SAFE_ACTIVE = "safe-active"     # kontrollü, düşük etkili istekler
    AUTHENTICATED = "authenticated" # test hesaplarıyla kimlik doğrulamalı
    INTRUSIVE = "intrusive-opt-in"  # üretim etkisi olası — ayrı açık izin
    ALL = ["passive", "safe-active", "authenticated", "intrusive-opt-in"]
    RANK = {"passive": 0, "safe-active": 1, "authenticated": 2, "intrusive-opt-in": 3}

    @classmethod
    def allows(cls, profile: str, required: str) -> bool:
        """Aktif profil, 'required' risk seviyesindeki bir adıma izin veriyor mu?"""
        return cls.RANK.get(profile, 1) >= cls.RANK.get(required, 1)


# ── Gizli bilgi maskeleme (PRD §5/§6: log/rapora token sızmasın) ──────────────
_SECRET_RES = [
    (re.compile(r'(?i)\b(api[_-]?key|secret|token|passwd|password|pwd)\b(\s*[:=]\s*)(\S+)'),
     r'\1\2***'),
    (re.compile(r'(?i)(-p|--password|-w|--secret)(\s+)(\S+)'), r'\1\2***'),
    (re.compile(r'(?i)(authorization:\s*bearer\s+)(\S+)'), r'\1***'),
    (re.compile(r'AKIA[0-9A-Z]{16}'), '***AWS_KEY***'),
    (re.compile(r'eyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]*'),
     '***JWT***'),
    (re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----'), '***PRIVATE_KEY***'),
]


def mask_secrets(s: str) -> str:
    """Metindeki olası gizli bilgileri maskeler (log/rapor öncesi)."""
    out = str(s or "")
    for rx, repl in _SECRET_RES:
        out = rx.sub(repl, out)
    return out


@dataclass
class Finding:
    """Tek bir güvenlik bulgusu. Raporun temel birimi.
    PRD §5 ortak veri modeline uyumlu (geriye dönük: tüm yeni alanlar varsayılanlı)."""
    title: str
    severity: str = "info"            # critical/high/medium/low/info
    phase: str = "network"            # network/web/api/internal/segment/osint/dos
    category: str = ""                # örn. tls, smb, headers, exposure, authorization
    target: str = ""                  # host:port veya URL (affected_endpoint)
    description: str = ""
    evidence: str = ""
    tool: str = ""
    cve: str = ""
    cvss: float = 0.0
    remediation: str = ""
    references: list = field(default_factory=list)
    # ── PRD §2/§5 yeni alanlar ────────────────────────────────────────────
    status: str = "POTENTIAL"         # FindingStatus.*  (varsayılan: doğrulanmamış)
    confidence: str = "medium"        # low / medium / high
    step_state: str = "COMPLETED"     # StepState.*  (NOT_TESTED kapsam boşluğu için)
    cwe: str = ""                     # örn. CWE-284
    cvss_vector: str = ""
    cvss_version: str = ""            # "3.1" | "4.0"
    tool_version: str = ""
    manual_review_required: bool = False
    provenance: str = ""              # run id / kaynak izi (korele eden araçlar)
    retest_status: str = "NOT_TESTED" # NEW / PERSISTENT / REMEDIATED / NOT_TESTED
    sources: list = field(default_factory=list)  # korelasyonda birleşen araçlar

    def key(self):
        return (self.title.lower().strip(), self.target.lower().strip(),
                self.cve.upper().strip())

    def to_dict(self):
        return asdict(self)


class FindingStore:
    """Bulguları toplar, tekilleştirir, severity'ye göre sıralar/sayar."""

    def __init__(self):
        self._items: list = []
        self._seen: set = set()

    def add(self, f: Finding):
        if f.severity not in SEVERITY_ORDER:
            f.severity = "info"
        k = f.key()
        if k in self._seen:
            return
        self._seen.add(k)
        # Bilinen zafiyet için hazır remediation/metadata doldur
        _enrich_finding(f)
        self._items.append(f)
        self._emit(f)

    def add_many(self, items):
        for f in items:
            self.add(f)

    def set_items(self, items):
        """İç bulgu listesini verilen listeyle değiştirir (validation/correlation sonrası).
        Dedup indeksi yeniden kurulur. _emit yapılmaz (zaten gösterildi)."""
        self._items = list(items)
        self._seen = {f.key() for f in self._items}

    def _emit(self, f: Finding):
        col = {
            "critical": C.RED, "high": C.RED, "medium": C.YELLOW,
            "low": C.BLUE, "info": C.DIM,
        }.get(f.severity, C.DIM)
        tag = f.severity.upper().ljust(8)
        print(f"  {col}[{tag}]{C.RESET} {f.title}"
              f"{(' — ' + f.target) if f.target else ''}", flush=True)

    @property
    def items(self):
        return sorted(self._items,
                      key=lambda x: (-SEVERITY_WEIGHT.get(x.severity, 0), -x.cvss, x.phase))

    def by_severity(self) -> dict:
        d = {s: [] for s in SEVERITY_ORDER}
        for f in self._items:
            d.setdefault(f.severity, []).append(f)
        return d

    def counts(self) -> dict:
        c = {s: 0 for s in SEVERITY_ORDER}
        for f in self._items:
            c[f.severity] = c.get(f.severity, 0) + 1
        return c

    def by_phase(self, phase: str) -> list:
        return [f for f in self.items if f.phase == phase]

    def risk_score(self) -> int:
        """0-100 arası kaba risk puanı (kritik/yüksek ağırlıklı)."""
        c = self.counts()
        raw = c["critical"] * 40 + c["high"] * 15 + c["medium"] * 5 + c["low"] * 1
        return min(100, raw)

    def __len__(self):
        return len(self._items)


# ════════════════════════════════════════════════════════════════════════════
# Remediation / bilgi bankası — bulgu başlığına göre otomatik zenginleştirme
# ════════════════════════════════════════════════════════════════════════════
# Anahtar: başlıkta aranan küçük-harf alt dize → (remediation, references)
_REMEDIATION_DB = {
    "spf": ("Alan adı için geçerli bir SPF (v=spf1) TXT kaydı yayınlayın ve "
            "yetkisiz göndericileri -all ile reddedin.",
            ["https://datatracker.ietf.org/doc/html/rfc7208"]),
    "dmarc": ("_dmarc.<alan> altında p=quarantine veya p=reject politikalı bir "
              "DMARC kaydı yayınlayın.",
              ["https://datatracker.ietf.org/doc/html/rfc7489"]),
    "dkim": ("Giden e-posta için DKIM imzalama yapılandırın ve açık anahtarı "
             "DNS'te yayınlayın.", []),
    "zone transfer": ("DNS sunucusunda zone transfer'i (AXFR) yalnızca yetkili "
                      "ikincil sunucularla sınırlayın.", []),
    "smb signing": ("SMB imzalamayı zorunlu kılın (RequireSecuritySignature=1) — "
                    "relay/MITM saldırılarını engeller.", []),
    "null session": ("Anonim/null SMB oturumlarını devre dışı bırakın "
                     "(RestrictAnonymous).", []),
    "anonymous ftp": ("FTP anonim erişimini kapatın; gerekiyorsa SFTP/FTPS "
                      "kullanın.", []),
    "snmp": ("Varsayılan 'public/private' community string'lerini değiştirin, "
             "mümkünse SNMPv3 (auth+priv) kullanın.", []),
    "telnet": ("Telnet'i kapatıp SSH'a geçin — Telnet kimlik bilgilerini "
               "düz metin taşır.", []),
    "sslv": ("SSLv2/SSLv3'ü devre dışı bırakın; yalnızca TLS 1.2+ etkin olsun.", []),
    "tls 1.0": ("TLS 1.0/1.1'i kapatın; TLS 1.2 ve 1.3'ü etkinleştirin.", []),
    "tls 1.1": ("TLS 1.0/1.1'i kapatın; TLS 1.2 ve 1.3'ü etkinleştirin.", []),
    "weak cipher": ("Zayıf şifre takımlarını (RC4, 3DES, NULL, EXPORT) devre dışı "
                    "bırakın; modern AEAD şifrelerini tercih edin.", []),
    "expired cert": ("Süresi dolmuş sertifikayı geçerli bir sertifikayla "
                     "yenileyin.", []),
    "self-signed": ("Kendinden imzalı sertifika yerine güvenilir bir CA "
                    "sertifikası kullanın.", []),
    "heartbleed": ("OpenSSL'i yamalı bir sürüme güncelleyin ve etkilenen "
                   "anahtarları/ sertifikaları yenileyin (CVE-2014-0160).",
                   ["https://nvd.nist.gov/vuln/detail/CVE-2014-0160"]),
    "hsts": ("HTTP Strict-Transport-Security başlığını uzun max-age ve "
             "includeSubDomains ile ekleyin.", []),
    "content-security-policy": ("Sıkı bir Content-Security-Policy tanımlayarak "
                                "XSS ve veri enjeksiyonu riskini azaltın.", []),
    "x-frame-options": ("X-Frame-Options: DENY/SAMEORIGIN veya CSP frame-ancestors "
                        "ile clickjacking'i engelleyin.", []),
    "x-content-type-options": ("X-Content-Type-Options: nosniff ekleyerek MIME "
                               "sniffing'i kapatın.", []),
    "cors": ("Access-Control-Allow-Origin'i yansıtmayın; izinli origin'leri beyaz "
             "listeyle sınırlayın, credentials ile '*' kullanmayın.", []),
    "directory listing": ("Web sunucusunda dizin listelemeyi kapatın "
                          "(Options -Indexes).", []),
    "git": ("Açıkta kalan .git dizinini web kökünden kaldırın — kaynak kod "
            "sızıntısına yol açar.", []),
    "env file": ("Açıktaki .env dosyasını kaldırın; sızan tüm sırları/anahtarları "
                 "derhal döndürün (rotate).", []),
    "swagger": ("Üretimde Swagger/OpenAPI arayüzünü kapatın veya kimlik "
                "doğrulamasının arkasına alın.", []),
    "graphql introspection": ("Üretimde GraphQL introspection'ı kapatın — şema "
                              "sızıntısını önler.", []),
    "jwt": ("JWT için güçlü imzalama (RS256/ES256) kullanın, 'none' algoritmasını "
            "reddedin, kısa ömür + doğru doğrulama uygulayın.", []),
    "default credentials": ("Varsayılan kullanıcı adı/parolayı derhal değiştirin.", []),
    "default login": ("Varsayılan yönetim kimlik bilgilerini değiştirin ve paneli "
                      "erişim denetimiyle koruyun.", []),
    "subdomain takeover": ("Sarkan (dangling) DNS CNAME kaydını kaldırın veya ilgili "
                           "servisi yeniden sahiplenin.", []),
    "open redirect": ("Yönlendirme hedeflerini sunucu tarafında beyaz listeyle "
                      "doğrulayın.", []),
    "redis": ("Redis'i kimlik doğrulama (requirepass) ve bind adresi ile koruyun; "
              "dış ağa açmayın.", []),
    "mongodb": ("MongoDB'de kimlik doğrulamayı etkinleştirin ve dış ağa "
                "kapatın.", []),
    "elasticsearch": ("Elasticsearch'ü kimlik doğrulama (X-Pack/Security) ile "
                      "koruyun ve dış ağa kapatın.", []),
    "rdp": ("RDP'yi NLA ile koruyun, dış ağa açmayın (VPN arkasına alın), "
            "yamaları güncel tutun (örn. BlueKeep).", []),
}


def _enrich_finding(f: Finding):
    """Başlığa göre remediation/cvss severity doldurur (boşsa) + durum tutarlılığı."""
    if f.cvss and f.severity == "info":
        f.severity = cvss_to_severity(f.cvss)
    # NOT_TESTED kapsam boşluğu → zafiyet değildir, sonuçsuzdur
    if f.step_state == "NOT_TESTED":
        f.status = "INCONCLUSIVE"
        f.confidence = "low"
        f.severity = "info"
    # Otomatik doğrulanamayan kategoriler → insan incelemesi (PRD §3.3/§8)
    if f.category in ("authorization", "business-logic", "auth", "idor", "bola",
                      "bfla", "mass-assignment"):
        f.manual_review_required = True
        if f.confidence == "medium":
            f.confidence = "low"
    if not f.remediation or not f.references:
        t = (f.title + " " + f.category + " " + f.description).lower()
        for needle, (rem, refs) in _REMEDIATION_DB.items():
            if needle in t:
                if not f.remediation:
                    f.remediation = rem
                if not f.references and refs:
                    f.references = list(refs)
                break
    if f.cve and not f.references:
        f.references = [f"https://nvd.nist.gov/vuln/detail/{f.cve.upper()}"]


# ════════════════════════════════════════════════════════════════════════════
# HTTP yardımcıları (güvenlik başlığı analizi için — pasif, tek istek)
# ════════════════════════════════════════════════════════════════════════════
def http_fetch(url: str, cfg: dict, timeout=None, method="GET",
               headers=None, allow_redirects=True) -> dict:
    """Tek bir HTTP isteği atar; status, başlıklar ve gövde parçası döndürür.
    curl_cffi > requests > urllib sırasıyla dener. Hata tolere eder."""
    if DRY_RUN:
        print(f"  {C.YELLOW}[DRY-RUN]{C.RESET} {C.DIM}http:{C.RESET} {method} {url}")
        return {"ok": False, "dry": True, "url": url, "status": 0,
                "headers": {}, "body_snip": "", "server": "", "len": 0}
    # Kapsam zorlaması (PRD §2/§7): kapsam dışı URL'e İSTEK GÖNDERME
    if _ACTIVE_SCOPE is not None:
        try:
            if not _ACTIVE_SCOPE.in_scope_url(url):
                if VERBOSE:
                    warn(f"KAPSAM DIŞI — HTTP isteği engellendi: {url}")
                return {"ok": False, "out_of_scope": True, "url": url, "status": 0,
                        "headers": {}, "body_snip": "", "server": "", "len": 0}
        except Exception:
            pass
    _throttle(cfg)   # istemci-tarafı hız sınırı (safe-active düşük etki)
    timeout = timeout or int(cfg_get(cfg, "settings", "timeout", default=20))
    ua = cfg_get(cfg, "settings", "user_agent", default="Octoscan")
    proxy = (cfg_get(cfg, "settings", "proxy", default="") or "").strip()
    hdrs = {"User-Agent": ua, "Accept": "*/*"}
    if headers:
        hdrs.update(headers)
    impersonate = cfg_get(cfg, "settings", "curl_cffi_impersonate", default="chrome120")
    use_cf = bool(cfg_get(cfg, "settings", "use_curl_cffi", default=True))

    # 1) curl_cffi (Cloudflare dostu)
    if use_cf and _HAS_CF and _cf_requests is not None:
        try:
            kw = dict(timeout=timeout, headers=hdrs,
                      allow_redirects=allow_redirects, verify=False,
                      impersonate=impersonate)
            if proxy:
                kw["proxies"] = {"http": proxy, "https": proxy}
            r = _cf_requests.request(method, url, **kw)
            return _resp_to_dict(url, r.status_code, dict(r.headers),
                                 r.text, "curl_cffi")
        except Exception:
            pass
    # 2) requests
    if _HAS_REQUESTS and _requests is not None:
        try:
            kw = dict(timeout=timeout, headers=hdrs,
                      allow_redirects=allow_redirects, verify=False)
            if proxy:
                kw["proxies"] = {"http": proxy, "https": proxy}
            r = _requests.request(method, url, **kw)
            return _resp_to_dict(url, r.status_code, dict(r.headers),
                                 r.text, "requests")
        except Exception:
            pass
    # 3) urllib (stdlib)
    try:
        import urllib.request
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(url, headers=hdrs, method=method)
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read(200_000).decode("utf-8", errors="replace")
            return _resp_to_dict(url, resp.status, dict(resp.headers),
                                 body, "urllib")
    except Exception as e:
        return {"ok": False, "url": url, "error": str(e)}


def _resp_to_dict(url, status, headers, body, client) -> dict:
    hl = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    return {
        "ok": True, "url": url, "status": int(status or 0),
        "headers": hl, "server": hl.get("server", ""),
        "body_snip": (body or "")[:4000], "client": client,
        "len": len(body or ""),
    }
