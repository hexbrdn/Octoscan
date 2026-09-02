```
 ___             _   _   _   _             _
/ _ \ _ __   ___| | | | | |_| |_ __ _  ___| | __
| | | | '_ \ / _ \ | | | | __| __/ _` |/ __| |/ /
| |_| | | | |  __/ |_| | | |_| || (_| | (__|   <
 \___/|_| |_|\___|\___/  \__|\__\__,_|\___|_|\_\
```

# OneAttack

**OneAttack**, bug bounty ve yetkili sızma testleri için tasarlanmış, tek komutla çalışan otomatik recon framework'üdür. Subdomain keşfinden URL toplama ve kategorizasyonuna kadar tüm süreci aşamalı (staged) bir pipeline halinde yürütür ve JSON/HTML/Markdown/XML formatında rapor üretir.

> ⚠️ **Yasal Uyarı:** Bu araç yalnızca **açık yazılı izniniz olan** sistemlerde ve yetkili bug bounty programlarında kullanılmalıdır. İzinsiz tarama yapmak birçok ülkede suçtur. Sorumluluk tamamen kullanıcıya aittir.

---

## Özellikler
 
- 🌐 **Subdomain enumeration** — subfinder, amass, assetfinder, sublist3r, dnsx
- ✅ **Host doğrulama** — httpx ile canlı host tespiti
- 🕸️ **URL keşfi** — katana, gau, waybackurls, hakrawler
- 🧩 **URL kategorizasyonu** — parametre / JS / ilginç uç noktaların ayrıştırılması
- 🛰️ **Host discovery (dış ağ)** — CIDR verildiğinde nmap -sn ping sweep ile canlı IP tespiti, her biri ayrı taranır
- 🔌 **Port keşfi** — naabu ile tam TCP port taraması + nmap ile UDP top-ports (SNMP/DNS/NTP/IKE)
- 📊 **CVSS v3.1 zafiyet raporu (KATANA Faz 5)** — nmap NSE vulners ile CVE + CVSS skorlar, önem derecesi sıralanmış
- 🔬 **Derin servis taraması** — nmap -sV -sC -O + NSE vulners (CVSS v3.1), DNS/e-posta recon (SPF/DMARC), ASN/BGP
- 🔎 **Servise özel enumeration (14 modül)** — web (nikto/gobuster), SMB (enum4linux-ng/smbmap), SNMP (snmpwalk/onesixtyone), SSH (ssh-audit), FTP (anon), NFS (showmount), TLS (sslscan), IPSec/IKE (ike-scan), screenshot (gowitness)
- 🧨 **Exploit eşleme** — searchsploit Exploit-DB
- 🛡️ **Scope enforcement & dry-run** — out-of-scope IP/port + komut önizlemesi
- ☁️ **Cloudflare dostu HTTP** — `curl_cffi` ile tarayıcı taklidi (browser impersonation)
- 📊 **Raporlama** — JSON, HTML, Markdown ve XML çıktı ([report_builder.py](report_builder.py))
- 🔔 **Bildirimler** — Slack / Discord / Telegram webhook desteği

## Gereksinimler

- **İşletim sistemi:** Kali Linux 2023+, Debian 12+ veya Ubuntu 22+ (kurulum scripti Linux içindir)
- **Python:** 3.9+
- **Go:** 1.19+ (harici araçlar için, kurulum scripti otomatik kurar)
- Root yetkisi (kurulum için)

## Kurulum

Otomatik kurulum scripti gerekli sistem paketlerini, Python bağımlılıklarını ve Go tabanlı araçları (subfinder, httpx, katana, dnsx, ffuf, gau vb.) kurar:

```bash
git clone <repo-url> OneAttack
cd OneAttack
sudo bash install.sh
```

Kurulum bir Python sanal ortamı (`.venv`) oluşturur ve araçları `/usr/local/bin` altına yerleştirir. Sonunda bir kurulum özeti ve eksik araç raporu gösterir.

Yalnızca Python bağımlılıklarını manuel kurmak için:

```bash
pip install -r requirements.txt
```

## Kullanım

Kurulumdan sonra üretilen wrapper ile:

```bash
./oneattack -d hedef.com
```

### Örnekler

```bash
# Tam pipeline (tüm aşamalar)
./oneattack -d ornek.com

# Belirli aşamaları çalıştır
./oneattack -d ornek.com -s 2 3 4

# Tek aşama bayrağı
./oneattack -d ornek.com --stage5

# Dış ağ pentest — IP hedefinde tam servis enumeration
./oneattack -d 203.0.113.10

# CIDR — önce host discovery (canlı IP), sonra her biri ayrı taranır
./oneattack -t 203.0.113.0/28

# DRY-RUN: hiçbir tarama çalışmaz, sadece çalışacak komutları gösterir
./oneattack -t 203.0.113.0/28 --dry-run

# Kesintiye uğrayan taramayı sürdür
./oneattack -d ornek.com --resume

# Doğrudan URL'lerle (seed modu)
./oneattack -u https://ornek.com/path --single https://api.ornek.com
./oneattack -U urls.txt

# IP adresi hedefi (subdomain aşaması atlanır, IP doğrudan taranır)
./oneattack -d 203.0.113.10
./oneattack -d 203.0.113.0/24        # CIDR bloğu

# Birden fazla hedef (domain ve/veya IP karışık) — her biri sırayla taranır
./oneattack -t ornek.com 203.0.113.10 baska.com 198.51.100.0/24

# Dosyadan hedef listesi (nmap -iL tarzı; satır başına domain/IP/CIDR)
./oneattack -iL hedefler.txt

# Yalnızca belirli aşamaları çalıştır
./oneattack -d ornek.com -s 4 5
```

### Başlıca argümanlar

| Argüman | Açıklama |
|---|---|
| `-d, --domain` | Hedef alan adı veya IP/CIDR |
| `-t, --targets` | Birden fazla hedef (domain / IP / CIDR); her biri sırayla taranır |
| `-iL, --target-list` | Hedef listesi dosyası (nmap tarzı; satır başına domain/IP/CIDR) |
| `-u, --url` | Bir veya daha fazla hedef URL |
| `-U, --url-file` | URL listesi dosyası |
| `--single` | Tek hedef URL |
| `-s, --stages` | Çalıştırılacak aşama numaraları (1-6) |
| `--stage1 … --stage6` | Yalnızca ilgili aşamayı çalıştır |
| `--resume` | Önceki taramayı sürdür |
| `--dry-run` | Simülasyon: hiçbir araç çalıştırılmaz, sadece çalışacak komutları gösterir |
| `--no-host-discovery` | CIDR hedeflerini canlı host'lara genişletme (nmap -sn ping sweep'i atla) |
| `--config` | Config dosyası yolu (varsayılan `config.yaml`) |
| `--no-legal` | Yasal uyarıyı atla |

## Pipeline Aşamaları

| # | Aşama | İçerik |
|---|---|---|
| 1 | Initial Attack | İlk keşif ve hedef doğrulama |
| 2 | Subdomain Enumeration | Subdomain toplama |
| 3 | Host Validation | httpx ile canlı host tespiti |
| 4 | URL Discovery | URL toplama (katana, gau, wayback…) |
| 5 | URL Categorisation | URL'lerin sınıflandırılması |
| 6 | Port & Service Enum | *(sadece IP hedefleri, KATANA Faz 2-5)* host discovery (CIDR→canlı) → naabu TCP + nmap UDP → nmap derin servis/OS/NSE vulners (CVSS v3.1) → searchsploit → DNS/e-posta recon (SPF/DMARC/ASN) → servise özel enum (nikto/gobuster/enum4linux-ng/smbmap/snmpwalk/onesixtyone/ssh-audit/sslscan/ike-scan/gowitness/showmount) |

## Yapılandırma

Tüm ayarlar [config.yaml](config.yaml) üzerinden yönetilir: thread/rate limit, API anahtarları (Shodan, Censys, GitHub, VirusTotal, Chaos, Hunter), araç bayrakları, wordlist yolları, çıktı formatları, PostgreSQL/Redis ve webhook bildirimleri.

API anahtarlarınızı `providers:` bölümüne, bildirim webhook'larınızı `notifications:` bölümüne ekleyin.

### Scope Enforcement (dış ağ pentest)

`config.yaml` → `scope:` bölümü tarama kapsamını **koddan zorla** sınırlar:

```yaml
scope:
  out_of_scope_ips: ["203.0.113.5", "198.51.100.0/29"]  # bu IP/CIDR'ler asla taranmaz
  exclude_ports:    [3389, 445]                          # port taramalarından hariç
```

- **`out_of_scope_ips`** — listedeki IP/CIDR ile kesişen hedefler otomatik atlanır (uyarı verilir). Yanlışlıkla kapsam dışı sistem taramayı önler.
- **`exclude_ports`** — naabu ve nmap taramalarına `--exclude-ports` olarak uygulanır.

> 💡 Gerçek taramadan önce `--dry-run` ile hangi komutların hangi hedeflere çalışacağını doğrulayın — hiçbir tarama gerçekleşmez.

## Çıktılar

Sonuçlar `output/` altına hedef ve zaman damgasıyla adlandırılmış klasörlerde yazılır. Üretilen rapor formatları [config.yaml](config.yaml) `output.format` listesiyle belirlenir (varsayılan: `json`, `html`, `markdown`, `xml`):

- `SUMMARY.json` — yapılandırılmış özet (JSON)
- `report.html` / `oneattack_full_report.html` — etkileşimli HTML rapor
- `report.md` — Markdown rapor (özet + bulgu/host/subdomain tabloları)
- `report.xml` — makine-okunur XML rapor

## Lisans

[MIT License](LICENSE) — Copyright (c) 2026 Berdan
