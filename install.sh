#!/usr/bin/env bash
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║   Octoscan — Kurulum Scripti                                          ║
# ║   Kali Linux 2023+ / Debian 12+ / Ubuntu 22+                               ║
# ║   3 fazın (Dış Ağ · Web · API) tüm araçlarını kurar.                      ║
# ╚══════════════════════════════════════════════════════════════════════════╝
set -uo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; NC='\033[0m'; BOLD='\033[1m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG="$SCRIPT_DIR/install.log"
GLOBAL_BIN="/usr/local/bin"
export GOPATH="${GOPATH:-/root/go}"
export PATH="$PATH:/usr/local/go/bin:$GOPATH/bin:$GLOBAL_BIN"

info(){ echo -e "${GREEN}[+]${NC} $1" | tee -a "$LOG"; }
warn(){ echo -e "${YELLOW}[!]${NC} $1" | tee -a "$LOG"; }
err(){  echo -e "${RED}[✗]${NC} $1" | tee -a "$LOG"; }
ok(){   echo -e "${GREEN}[✓]${NC} $1" | tee -a "$LOG"; }
sec(){  echo -e "\n${CYAN}${BOLD}══ $1 ══${NC}" | tee -a "$LOG"; }

echo -e "${CYAN}${BOLD}"
cat << 'EOF'
  Octoscan — Kurulum
  Dış Ağ · Web · API  (güvenli tespit modu)
EOF
echo -e "${NC}"
date > "$LOG"

if [[ $EUID -ne 0 ]]; then
  err "Root olarak çalıştırın:  sudo bash install.sh"; exit 1
fi

# ── OS ─────────────────────────────────────────────────────────────────────
sec "OS Tespiti"
if   [[ -f /etc/kali_version ]];   then info "Kali Linux";
elif [[ -f /etc/debian_version ]]; then info "Debian/Ubuntu";
else warn "Bilinmeyen OS — Debian varsayılıyor"; fi

# ── APT paketleri ──────────────────────────────────────────────────────────
sec "Sistem Paketleri (apt)"
apt-get update -qq 2>&1 | tail -2 | tee -a "$LOG"

APT_PKGS=(
  git curl wget unzip p7zip-full jq
  python3 python3-pip python3-venv python3-dev
  golang-go
  nmap masscan whois dnsutils fping
  exploitdb
  nikto smbmap enum4linux enum4linux-ng snmp onesixtyone nfs-common
  ssh-audit sslscan ike-scan testssl.sh
  wpscan
  feroxbuster
  chromium
  seclists wordlists
  libpcap-dev build-essential libssl-dev libffi-dev
  # İç ağ / AD + OSINT + segmentasyon araçları
  crackmapexec responder arp-scan dnstwist theharvester ldap-utils
  # Web/API (P1): ZAP, sqlmap
  zaproxy sqlmap
  # Rapor PDF (P4) — wkhtmltopdf fallback
  wkhtmltopdf
)
for pkg in "${APT_PKGS[@]}"; do
  if dpkg -l "$pkg" &>/dev/null; then
    ok "  $pkg (zaten kurulu)"
  elif apt-get install -y -q "$pkg" >>"$LOG" 2>&1; then
    ok "  $pkg"
  else
    warn "  $pkg kurulamadı (devam)"
  fi
done
# chromium fallback
command -v chromium &>/dev/null || command -v chromium-browser &>/dev/null || \
  apt-get install -y -q chromium-browser >>"$LOG" 2>&1 || warn "chromium yok (gowitness etkilenebilir)"

# ── Go ─────────────────────────────────────────────────────────────────────
sec "Go Kontrolü"
if command -v go &>/dev/null; then
  ok "Go: $(go version)"
else
  warn "Go bulunamadı — 1.22.4 indiriliyor..."
  wget -q "https://go.dev/dl/go1.22.4.linux-amd64.tar.gz" -O /tmp/go.tar.gz >>"$LOG" 2>&1 \
    && rm -rf /usr/local/go && tar -C /usr/local -xzf /tmp/go.tar.gz >>"$LOG" 2>&1 \
    && export PATH="$PATH:/usr/local/go/bin" && ok "Go kuruldu" || err "Go kurulamadı"
fi

# ── Go araçları ────────────────────────────────────────────────────────────
sec "Go Araçları (ProjectDiscovery + diğerleri)"
go_install(){
  local pkg="$1"; local name; name="$(basename "${pkg%%@*}")"
  if command -v "$name" &>/dev/null; then ok "  $name (zaten var)"; return 0; fi
  info "  Kuruluyor: $name"
  if GOPATH="$GOPATH" go install "$pkg" >>"$LOG" 2>&1; then
    [[ -f "$GOPATH/bin/$name" ]] && cp -f "$GOPATH/bin/$name" "$GLOBAL_BIN/$name" \
      && chmod +x "$GLOBAL_BIN/$name" && ok "  $name" || warn "  $name binary bulunamadı"
  else
    err "  $name kurulamadı (tail -50 $LOG)"
  fi
}
go_install "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
go_install "github.com/projectdiscovery/httpx/cmd/httpx@latest"
go_install "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
go_install "github.com/projectdiscovery/katana/cmd/katana@latest"
go_install "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
go_install "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
go_install "github.com/sensepost/gowitness@latest"
go_install "github.com/tomnomnom/assetfinder@latest"
go_install "github.com/tomnomnom/waybackurls@latest"
go_install "github.com/lc/gau/v2/cmd/gau@latest"
go_install "github.com/ffuf/ffuf/v2@latest"
go_install "github.com/LukaSikic/subzy@latest"
go_install "github.com/ropnop/kerbrute@latest"
go_install "github.com/hahwul/dalfox/v2@latest"
go_install "github.com/trufflesecurity/trufflehog/v3@latest"

# GOPATH/bin → global (kaçanları topla)
if [[ -d "$GOPATH/bin" ]]; then
  for b in "$GOPATH/bin"/*; do
    [[ -f "$b" && -x "$b" ]] && cp -f "$b" "$GLOBAL_BIN/$(basename "$b")" 2>/dev/null \
      && chmod +x "$GLOBAL_BIN/$(basename "$b")" 2>/dev/null || true
  done
fi

# ── nuclei şablonları ──────────────────────────────────────────────────────
sec "nuclei Şablonları"
if command -v nuclei &>/dev/null; then
  nuclei -update-templates >>"$LOG" 2>&1 && ok "nuclei şablonları güncellendi" \
    || warn "nuclei şablon güncellemesi başarısız"
fi

# ── Python bağımlılıkları ──────────────────────────────────────────────────
sec "Python Paketleri"
PIPBREAK=""
pip3 install --help 2>/dev/null | grep -q -- "--break-system-packages" && PIPBREAK="--break-system-packages"
pip3 install $PIPBREAK -q pyyaml requests >>"$LOG" 2>&1 && ok "pyyaml, requests" \
  || warn "pyyaml/requests kurulamadı"
pip3 install $PIPBREAK -q "curl_cffi>=0.6.0" >>"$LOG" 2>&1 && ok "curl_cffi (Cloudflare dostu)" \
  || warn "curl_cffi kurulamadı (opsiyonel — urllib fallback kullanılır)"

# İç ağ / AD araçları (pip/pipx)
sec "İç Ağ / AD Python Araçları"
# netexec (crackmapexec'in modern halefi) — pipx tercih
if command -v pipx &>/dev/null || apt-get install -y -q pipx >>"$LOG" 2>&1; then
  pipx install netexec >>"$LOG" 2>&1 && ok "netexec (nxc)" || warn "netexec kurulamadı (crackmapexec apt'den gelir)"
  pipx install bloodhound >>"$LOG" 2>&1 && ok "bloodhound-python" || warn "bloodhound-python kurulamadı"
fi
pip3 install $PIPBREAK -q ldapdomaindump >>"$LOG" 2>&1 && ok "ldapdomaindump" \
  || warn "ldapdomaindump kurulamadı"
pip3 install $PIPBREAK -q certipy-ad >>"$LOG" 2>&1 && ok "certipy-ad (AD CS)" \
  || warn "certipy-ad kurulamadı"
pip3 install $PIPBREAK -q cryptography >>"$LOG" 2>&1 && ok "cryptography (TLS cert envanteri)" \
  || warn "cryptography kurulamadı"
# Rapor PDF çıktısı (opsiyonel)
pip3 install $PIPBREAK -q weasyprint >>"$LOG" 2>&1 && ok "weasyprint (PDF rapor)" \
  || warn "weasyprint kurulamadı (wkhtmltopdf fallback denenecek)"

# Web/API (P1) Python araçları
sec "Web/API Python Araçları (P1)"
pip3 install $PIPBREAK -q arjun >>"$LOG" 2>&1 && ok "arjun" || warn "arjun kurulamadı"
pip3 install $PIPBREAK -q schemathesis >>"$LOG" 2>&1 && ok "schemathesis" \
  || warn "schemathesis kurulamadı"

# ── searchsploit db güncelle ───────────────────────────────────────────────
command -v searchsploit &>/dev/null && { searchsploit -u >>"$LOG" 2>&1 || true; }

# ── Özet ───────────────────────────────────────────────────────────────────
sec "Kurulum Özeti"
TOOLS=(nmap masscan naabu nuclei httpx subfinder assetfinder katana dnsx gau
       waybackurls ffuf feroxbuster gobuster searchsploit nikto smbmap
       enum4linux-ng snmpwalk onesixtyone ssh-audit sslscan testssl.sh ike-scan
       showmount whois dig wafw00f gowitness wpscan subzy
       netexec crackmapexec responder arp-scan kerbrute dnstwist theHarvester
       arjun schemathesis dalfox sqlmap trufflehog zaproxy
       amass dnsx certipy ldapsearch)
okc=0; miss=()
for t in $(printf "%s\n" "${TOOLS[@]}" | sort); do
  if command -v "$t" &>/dev/null; then
    echo -e "  ${GREEN}✓${NC} $t"; ((okc++)) || true
  else
    echo -e "  ${RED}✗${NC} $t"; miss+=("$t")
  fi
done
echo ""
echo -e "  ${GREEN}Hazır: $okc${NC} / ${#TOOLS[@]}   ${RED}Eksik: ${#miss[@]}${NC}"
[[ ${#miss[@]} -gt 0 ]] && echo -e "  ${YELLOW}Eksik:${NC} ${miss[*]}"
echo -e "  ${CYAN}Log:${NC} $LOG"
echo ""
echo -e "${GREEN}${BOLD}  ✅ Octoscan kurulumu tamamlandı.${NC}"
echo -e "  Çalıştır:  ${YELLOW}python3 octoscan.py -t hedef.com${NC}"
echo -e "  Dene:      ${YELLOW}python3 octoscan.py -t 203.0.113.10 --dry-run${NC}"
echo ""
