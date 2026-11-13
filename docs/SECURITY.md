# Octoscan — Güvenlik & Etik Sınırlar

Bu araç yalnızca **açık yazılı izniniz olan** sistemlerde ve yetkili sızma testi /
bug bounty kapsamında kullanılır. İzinsiz tarama birçok ülkede suçtur.

## Yerleşik güvenlik kontrolleri

- **Kapsam zorlaması (Scope Manager):** Hedef dışına **HTTP/DNS/port isteği gönderilmez**.
  Keşfedilen her varlık (subdomain, CNAME, redirect hedefi, API referansı) `in_scope()`
  ile yeniden denetlenir → kör kapsam genişlemesi engellenir. `scope.out_of_scope_ips`,
  `allowed_ports`, `exclude_ports`, `request_budget`, `time_window` koddan zorlanır.
- **Risk profilleri:** Varsayılan `safe-active`. Üretim etkisi olası adımlar
  (`dalfox`, `sqlmap`) yalnızca **`intrusive-opt-in`** profili + açık onayla çalışır.
  `passive` profilde hedefe aktif istek gönderilmez.
- **Sömürü yok:** `sqlmap` yalnızca tespit modunda (`--batch --level 1 --risk 1`,
  `--dump`/`--os-shell` **yok**). `searchsploit` eşleşmesi tek başına sömürülebilirlik
  kanıtı sayılmaz (POTENTIAL/düşük güven).
- **Brute-force / flood yok:** DoS segmenti gerçek flood **yapmaz** — yalnızca
  amplifikasyon yüzeyi, rate-limit sinyali ve WAF/CDN kontrolü. Credential spraying/relay/
  otomatik post-exploitation varsayılan akışta yoktur. Responder yalnız **analiz (-A)** modunda.
- **Sır maskeleme:** Token, parola, API anahtarı, JWT, özel anahtarlar log ve raporda
  `mask_secrets()` ile maskelenir.
- **Kişisel veri (PII):** OSINT'te toplanan e-postalar rapora **maskeli** ve örnekle yazılır;
  tam liste yalnız ham çıktıda kalır.
- **Araç yok ≠ güvenli:** Eksik araç **NOT_TESTED** üretir, asla NOT_VULNERABLE.
- **Otomatik doğrulanamayan bulgular:** Yetkilendirme (IDOR/BOLA/BFLA), iş mantığı vb.
  asla otomatik `CONFIRMED` yapılmaz; **manuel doğrulama kuyruğuna** alınır.

## Kimlik bilgileri (test hesapları)

`auth.accounts` ve `internal.username/password` config'te tutulur. Üretim ortamında bu
dosyayı sürüm kontrolüne koymayın; `.gitignore` çıktı ve logları dışlar. Kimlikler
log/rapora maskelenir.

## Girişken (intrusive) adımlar için ön koşul

`intrusive-opt-in` profili seçildiğinde araç ayrı açık izin + bakım penceresi + durdurma
koşulu olduğunu teyit eder. Yük araçları (k6/Locust vb.) bu araç tarafından çalıştırılmaz;
yalnızca ayrı, onaylı, staging ortamında manuel kullanılmalıdır.

## Sorumluluk

Tüm sorumluluk kullanıcıya aittir. Hedef kapsamını ve yasal izni çalıştırmadan önce
`--dry-run` ile ve `scope` ayarlarıyla doğrulayın.
