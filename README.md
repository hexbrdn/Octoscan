```
 ___             _   _   _   _             _
/ _ \ _ __   ___| | | | | |_| |_ __ _  ___| | __
| | | | '_ \ / _ \ | | | | __| __/ _` |/ __| |/ /
| |_| | | | |  __/ |_| | | |_| || (_| | (__|   <
 \___/|_| |_|\___|\___/  \__|\__\__,_|\___|_|\_\
```

# OneAttack

**OneAttack**, bug bounty ve yetkili sızma testleri için tasarlanmış, tek komutla çalışan otomatik recon ve zafiyet tarama framework'üdür. Subdomain keşfinden URL toplamaya, XSS testinden Nuclei zafiyet taramasına kadar tüm süreci aşamalı (staged) bir pipeline halinde yürütür ve JSON/HTML/Markdown formatında rapor üretir.

> ⚠️ **Yasal Uyarı:** Bu araç yalnızca **açık yazılı izniniz olan** sistemlerde ve yetkili bug bounty programlarında kullanılmalıdır. İzinsiz tarama yapmak birçok ülkede suçtur. Sorumluluk tamamen kullanıcıya aittir.

---

## Özellikler

- 🔎 **Aşamalı pipeline** — 7 aşamalı recon → tarama akışı, tekil aşama çalıştırma ve `--resume` desteği
- 🌐 **Subdomain enumeration** — subfinder, amass, assetfinder, sublist3r, dnsx
- ✅ **Host doğrulama** — httpx ile canlı host tespiti
- 🕸️ **URL keşfi** — katana, gau, waybackurls, hakrawler
- 🧩 **URL kategorizasyonu** — parametre / JS / ilginç uç noktaların ayrıştırılması
- 💥 **XSS testi** — Dalfox ile katmanlı (tiered) test, blind XSS callback desteği
- 🛡️ **Zafiyet taraması** — Nuclei (severity filtresi ve özel template desteği)
- ☁️ **Cloudflare dostu HTTP** — `curl_cffi` ile tarayıcı taklidi (browser impersonation)
- 📊 **Raporlama** — JSON, HTML ve Markdown çıktı ([report_builder.py](report_builder.py))
- 🔔 **Bildirimler** — Slack / Discord / Telegram webhook desteği

## Gereksinimler

- **İşletim sistemi:** Kali Linux 2023+, Debian 12+ veya Ubuntu 22+ (kurulum scripti Linux içindir)
- **Python:** 3.9+
- **Go:** 1.19+ (harici araçlar için, kurulum scripti otomatik kurar)
- Root yetkisi (kurulum için)

## Kurulum

Otomatik kurulum scripti gerekli sistem paketlerini, Python bağımlılıklarını ve Go tabanlı araçları (subfinder, httpx, nuclei, katana, dnsx, ffuf, dalfox, gau vb.) kurar:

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
./oneattack -d ornek.com --stage6

# Kesintiye uğrayan taramayı sürdür
./oneattack -d ornek.com --resume

# Doğrudan URL'lerle (seed modu)
./oneattack -u https://ornek.com/path --single https://api.ornek.com
./oneattack -U urls.txt

# Nuclei ve XSS'i otomatik çalıştır
./oneattack -d ornek.com --auto-nuclei --auto-xss

# Nuclei özelleştirmesi
./oneattack -d ornek.com --severity critical,high --nuclei-templates /root/nuclei-templates

# Blind XSS callback (Dalfox)
./oneattack -d ornek.com --auto-xss --blind https://your.interact.sh
```

### Başlıca argümanlar

| Argüman | Açıklama |
|---|---|
| `-d, --domain` | Hedef alan adı |
| `-u, --url` | Bir veya daha fazla hedef URL |
| `-U, --url-file` | URL listesi dosyası |
| `--single` | Tek hedef URL |
| `-s, --stages` | Çalıştırılacak aşama numaraları (1-7) |
| `--stage1 … --stage7` | Yalnızca ilgili aşamayı çalıştır |
| `--resume` | Önceki taramayı sürdür |
| `--auto-nuclei` | Nuclei taramasını otomatik çalıştır |
| `--auto-xss` | Dalfox XSS testini otomatik çalıştır |
| `--severity` | Nuclei severity filtresi |
| `--nuclei-templates` | Özel nuclei template yolu |
| `--blind` | Dalfox blind XSS callback URL'i |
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
| 6 | XSS Testing | Dalfox ile katmanlı XSS testi |
| 7 | Nuclei Scanning | Zafiyet taraması ve raporlama |

## Yapılandırma

Tüm ayarlar [config.yaml](config.yaml) üzerinden yönetilir: thread/rate limit, API anahtarları (Shodan, Censys, GitHub, VirusTotal, Chaos, Hunter), araç bayrakları, nuclei severity, wordlist yolları, çıktı formatları, PostgreSQL/Redis ve webhook bildirimleri.

API anahtarlarınızı `providers:` bölümüne, bildirim webhook'larınızı `notifications:` bölümüne ekleyin.

## Çıktılar

Sonuçlar `results/` (veya config'teki `output.directory`) altına zaman damgalı olarak JSON, HTML ve Markdown formatında yazılır.

## Lisans

[MIT License](LICENSE) — Copyright (c) 2026 Berdan
