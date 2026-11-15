# Octoscan

**Metodoloji odaklı, bulgu-güdümlü otomatik sızma testi orkestratörü.** Çalışınca
sana **"ne tür pentest?"** diye sorar, seçtiğin türün **yol haritasını** çıkarır ve
adımları seçtiğin **çalışma modunda** (otomatik / manuel / hibrit) Kali araçlarıyla
yürütür. Sonunda **risk puanlı HTML + Markdown + JSON** rapor üretir.

"**Güvenli tespit**" modunda çalışır: zafiyetleri bulur ve doğrular; **sömürü,
flood ve credential-harvest yapmaz.**

> ⚠️ **Yasal:** Yalnızca **açık yazılı izniniz** olan sistemlerde kullanın.
> İzinsiz tarama birçok ülkede suçtur. Tüm sorumluluk kullanıcıya aittir.

---

## Çalışma akışı

```
1) Menü:  "Ne tür pentest yapmak istiyorsun?"   (8 seçenek)
2) Hedef: domain / IP / CIDR
3) Mod:   Hibrit / Manuel / Otomatik
4) Yol haritası gösterilir → onayla
5) Çalışır → HTML + MD + JSON rapor
```

## Pentest türleri (menü)

| # | Tür (`--type`) | Ne yapar | Ana araçlar |
|---|---|---|---|
| 1 | **Dış Ağ** `external` | port/servis/CVE + servise özel kontroller | naabu, masscan, nmap+NSE, searchsploit |
| 2 | **İç Ağ / AD** `internal` | ağ keşfi + AD enum + LLMNR analizi | netexec/crackmapexec, enum4linux-ng, responder (-A), kerbrute, ldapdomaindump, bloodhound-python |
| 3 | **Web Uygulama** `web` | nuclei, içerik keşfi, header/CORS, exposed (soft-404 ayrımlı), JS secret, takeover, **ZAP baseline**, **arjun**, **kimlikli+IDOR/BOLA**, opt-in dalfox/sqlmap | httpx, nuclei, feroxbuster, katana, wpscan, subzy, gowitness, zaproxy, arjun, (dalfox/sqlmap) |
| 4 | **API** `api` | Swagger/OpenAPI, GraphQL introspection, JWT, **Schemathesis**, **kimlikli+BOLA/BFLA** | httpx, nuclei, ffuf, schemathesis |
| 5 | **Segmentasyon** `segment` | segment/VLAN izolasyon (erişilebilirlik matrisi) | nmap |
| 6 | **Sosyal Müh. / OSINT** `osint` | e-posta/isim toplama, typosquat, spoofability | theHarvester, dnstwist, dig |
| 7 | **DoS/DDoS Dayanıklılık** `dos` | amplifikasyon + rate-limit + WAF/CDN **kontrolü** | nmap NSE, wafw00f |
| 8 | **Tam Kapsamlı** `full` | Dış Ağ + Web + API | hepsi |

### Red team sınırları (yetkili pentest etiği)
- **DoS/DDoS** = gerçek flood/saldırı **yok**; sadece DoS'a açık yapılandırma kontrolü.
- **Sosyal Müh.** = kimlik-çalan phishing kiti **üretilmez**; sadece OSINT + spoofability.
  Yetkili kampanya için GoPhish (açık kaynak) önerilir.
- Tüm türlerde sömürü/brute-force yok (güvenli tespit).

## Çalışma modları (`--mode`)

| Mod | Davranış |
|---|---|
| **hybrid** (varsayılan) | Pasif adımlar otomatik; agresif/gürültülü adımlar onay sorar |
| **manual** | Her adımdan önce "çalıştırayım mı?" diye sorar — tam kontrol |
| **auto** | Hiç sormadan tüm adımları çalıştırır — hızlı, gürültülü |

## Risk profilleri (`--profile`) — PRD P0

Profil, bir adımın **risk tavanını** belirler (mod ise onay davranışı).

| Profil | Davranış |
|---|---|
| **safe-active** (varsayılan) | Kontrollü, düşük etkili istekler |
| **passive** | Hedefe **aktif istek yok** — yalnız pasif kaynaklar (agresif adımlar atlanır) |
| **authenticated** | Sağlanan test hesaplarıyla kimlikli testler (`auth.accounts`) |
| **intrusive-opt-in** | Üretim etkisi olası (dalfox/sqlmap) — **ayrı açık izin** gerektirir |

## Kimlikli tarama & yetki testi (IDOR/BOLA/BFLA) — PRD P1

`pro_config.yaml → auth.accounts` altında **en az 2 test hesabı** tanımlarsanız,
Web ve API fazları iki hesabı (+anonim) karşılaştırarak **yatay yetki ihlali (IDOR/BOLA)**,
**kimlik doğrulama eksikliği** ve **fonksiyon-seviyesi yetki ihlali (BFLA)** tespiti yapar.
Tüm yetki bulguları `POTENTIAL` + **manuel doğrulama gerekli** olarak işaretlenir (PRD gereği).
Hesap yoksa bu kontrol `NOT_TESTED` olarak rapora düşer — asla "güvenli" sayılmaz.

### Durum modeli (PRD)
- **Adım durumları:** PENDING/RUNNING/COMPLETED/FAILED/SKIPPED/**NOT_TESTED**/INCONCLUSIVE
- **Bulgu durumları:** CONFIRMED/POTENTIAL/NOT_VULNERABLE/INCONCLUSIVE/FALSE_POSITIVE/REMEDIATED
- **Araç kurulu değilse → NOT_TESTED** (asla NOT_VULNERABLE). Kapsam dışı hedefe istek atılmaz.
- Sırlar/token'lar log ve raporda maskelenir.

## Doğrulama & Korelasyon (PRD P2)

Her tarama sonunda bulgular **doğrulama motorundan** geçer:
- **Korelasyon:** Aynı sorunu birden çok araç bulduysa tek bulguda birleşir; kaynaklar
  (tool'lar) ve kanıtlar toplanır. 2+ bağımsız araç doğrularsa → `CONFIRMED` + yüksek güven.
- **FP ayıklama / confidence:** Deterministik gözlemler (eksik header, SPF/DMARC, zayıf TLS)
  `CONFIRMED`; tek-sinyal (sürüm/200/Swagger/GraphQL introspection) → `POTENTIAL` + düşük güven;
  otomatik doğrulanamayan (IDOR/BOLA/BFLA/iş-mantığı) asla auto-`CONFIRMED` olmaz, **manuel
  kuyruğa** alınır.
- **Retest:** Aynı tür+hedef için önceki çalışma otomatik bulunur (ya da `--baseline <findings.json>`);
  bulgular **NEW / PERSISTENT** işaretlenir, kaybolanlar **REMEDIATED** olarak raporlanır.

Raporda: CONFIRMED / Manuel Kuyruk / NOT_TESTED / Korelasyon / REMEDIATED sayıları, bulgu
başına durum+güven+retest rozetleri, kaynak listesi ve ayrı **Manuel Doğrulama Kuyruğu** bölümü.

## Envanter & derinleştirmeler (PRD P3)

- **Asset Inventory:** domain↔IP↔servis↔subdomain↔cert ilişkileri, provenance ve dedup ile
  `inventory.json`'a yazılır; raporda özet panel.
- **External:** pasif **TLS sertifika/SAN envanteri** (SAN'daki alan adları envantere girer,
  dolmuş/yaklaşan sertifika bulgusu), **DNS wildcard** tespiti, **amass** pasif + **crt.sh** CT
  logları ile subdomain zenginleştirme.
- **Nessus import:** `--import-nessus scan.nessus` (veya `.csv`) — bulgular korelasyona katılır
  (aynı CVE'yi nmap/nuclei de bulduysa **birleşir → CONFIRMED**).
- **Segment:** kaynak × hedef × servis × **beklenen politika** × sonuç matrisi;
  `open` → ihlal, `filtered`/`open|filtered` → **belirsiz** (ACL/firewall farkı). Config
  `segmentation.expected` ile beklenti tanımlanır.
- **OSINT:** SPF/DMARC **hizalama** (sadece varlık değil — `~all`/`?all`, `p=none`, `pct<100`
  zayıflıkları); e-posta PII **maskeli** raporlanır; typosquat (dnstwist).
- **Internal:** **Certipy** (AD CS ESC yanlış yapılandırma, kimlikle), **ldapsearch** rootDSE.

---

## Kurulum (Kali / Debian / Ubuntu)

```bash
sudo bash install.sh
```

Tüm araçları (nuclei, httpx, naabu, netexec, responder, kerbrute, dnstwist,
theHarvester, feroxbuster, subzy, gowitness…), nuclei şablonlarını ve Python
bağımlılıklarını kurar; sonunda eksik araç raporu verir.

---

## Kullanım

```bash
# Etkileşimli (menü açılır — tür + hedef + mod sorar)
python3 octoscan.py

# Doğrudan (menüyü atla)
python3 octoscan.py -t example.com --type external --mode hybrid

# İç ağ / AD (CIDR)
python3 octoscan.py -t 10.0.0.0/24 --type internal

# Web + mod otomatik
python3 octoscan.py -t example.com --type web --mode auto

# Segmentasyon (config'teki ek segmentlerle birlikte)
python3 octoscan.py -t 10.0.0.0/24 --type segment

# OSINT / sosyal mühendislik yüzeyi
python3 octoscan.py -t example.com --type osint

# DoS/DDoS dayanıklılık kontrolü
python3 octoscan.py -t example.com --type dos

# Tam kapsamlı
python3 octoscan.py -t example.com --type full

# Simülasyon — hiçbir tarama çalışmaz, komut planını gösterir
python3 octoscan.py -t 203.0.113.10 --type full --dry-run
```

### Argümanlar

| Argüman | Açıklama |
|---|---|
| `-t, --targets` | Bir/çok hedef (domain / IP / CIDR) |
| `-d, --domain` | Tek hedef kısayolu |
| `-iL, --target-list` | Hedef listesi dosyası |
| `--type` | Pentest türü (verilmezse menü açılır): external, internal, web, api, segment, osint, dos, full |
| `--mode` | Çalışma modu: hybrid / manual / auto (verilmezse sorulur) |
| `--profile` | Risk profili: safe-active / passive / authenticated / intrusive-opt-in |
| `--baseline` | Retest için önceki `findings.json` yolu (verilmezse otomatik bulunur) |
| `--import-nessus` | Nessus `.nessus`/`.csv` dosyasını içe aktar (korelasyona katılır) |
| `--resume` | Önceki çalışmada TAM tamamlanan hedefleri atla (çoklu hedef sürdürme) |
| `--doctor` | Araç varlık/sürüm sağlık kontrolü yapıp çıkar (tarama yok) |
| `--history` | Geçmiş çalışmaları karşılaştır (`history.html` üret) ve çık |
| `--config` | Config yolu (varsayılan `pro_config.yaml`) |
| `--output` | Çıktı kök dizini |
| `--dry-run` | Simülasyon — komutları gösterir, çalıştırmaz |
| `--no-host-discovery` | CIDR'leri canlı host'lara genişletme |
| `--no-legal` | Yasal onayı atla |
| `--yes` | Yol haritası onayını atla (otomasyon için) |
| `-v, --verbose` | Ayrıntılı çıktı |

---

## Yapılandırma (`pro_config.yaml`)

Tüm anahtarlar koddaki anahtarlarla **birebir** aynıdır — yazdığınız her değer uygulanır.

- `settings.*` — threads, rate_limit, full_port_scan, proxy (Burp), nuclei ayarları
- `scope.out_of_scope_ips` / `exclude_ports` — kapsam koruması
- `tools.wordlist_*` — wordlist yolları
- `providers.*` — opsiyonel API anahtarları
- **`internal.*`** — iç ağ: domain, username, password, userlist (kimlikli AD enum için)
- **`segmentation.segments`** — segmentasyon testinde ek segmentler
- `notifications.*` — Slack/Discord/Telegram bildirim

---

## Operasyon (PRD P4)

```bash
python3 octoscan.py --doctor                       # araç sağlık kontrolü
python3 octoscan.py --history --type web -t site   # geçmiş trend dashboard
```
- **Doctor:** her aracın kurulu/sürüm durumunu segment segment raporlar; eksikler NOT_TESTED üretir.
- **History:** aynı tür+hedef için risk/severity trendini + NEW/REMEDIATED deltasını `history.html`'de gösterir.
- **PDF:** `output.formats`'a `pdf` eklenirse (varsayılan açık) weasyprint/wkhtmltopdf varsa `report.pdf` üretilir.
- **Audit:** her çalışma `run_meta.json` (kapsam, profil, süre, doğrulama özeti) yazar.
- **CI:** `.github/workflows/ci.yml` — 3 Python sürümünde `py_compile` + `pytest` (59 test).

Ayrıntı: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/SECURITY.md](docs/SECURITY.md)

## Çıktı

`output_pro/<tür>_<hedef>_<zaman>/` altında:

- **`report.html`** — risk puanlı, severity/faz filtreli, arama kutulu dashboard
- **`report.md`** — yönetici özeti + bulgu detayları
- **`report.pdf`** — PDF rapor (converter kuruluysa)
- **`findings.json`** — makine-okunur tam döküm
- **`inventory.json`** — varlık envanteri · **`run_meta.json`** — çalışma metadata'sı
- `01_network/`, `02_web/`, `03_api/`, `internal/`, `segmentation/`, `dos/`, `osint/` — ham araç çıktıları
- `pro.log` — çalıştırılan tüm komutların kaydı

---

## Mimari

```
octoscan.py        → CLI + interaktif menü + orkestratör
pro_core.py             → config, komut çalıştırma, hedef işleme, Finding modeli, HTTP, menü yardımcıları
pro_methodologies.py    → 8 pentest türü (metodoloji): yol haritası + çalıştırıcı
pro_phases.py           → düşük seviye tarama blokları (NetworkPhase/WebPhase/ApiPhase) + mod kapıları
pro_report.py           → HTML + Markdown + JSON üreticiler
pro_config.yaml         → yapılandırma
install.sh          → araç kurulumu
```

## Notlar

- **Root önerilir:** naabu/masscan SYN, nmap `-sU`/`-O`, responder root ister (Kali'de genelde root).
- Araç yoksa ilgili adım **zarifçe atlanır** — eksik araçlar başta raporlanır.
- Her bulgu otomatik üretilir ve **manuel doğrulanmalıdır**.
- `Ctrl+C` bir kez: mevcut aracı durdurur · iki kez: çıkar (yine de rapor üretilir).

_Octoscan — yetkili güvenlik testleri içindir._
