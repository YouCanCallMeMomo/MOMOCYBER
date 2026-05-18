#!/bin/bash
# ============================================================
# MOMOCYBER - Setup Script (macOS / Linux)
# ============================================================
set -e

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

echo -e "${CYAN}"
echo "  __  __  ___  __  __  ___   ___ _   _ ___ ___ ___ "
echo " |  \/  |/ _ \|  \/  |/ _ \ / __| | | | _ ) __| _ \\"
echo " | |\/| | (_) | |\/| | (_) | (__| |_| | _ \ _||   /"
echo " |_|  |_|\___/|_|  |_|\___/ \___|\__, |___/___|_|_\\"
echo "                                  |___/              "
echo -e "${NC}"
echo -e "${CYAN}[*] MOMOCYBER Setup Script${NC}"
echo ""

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
WORDLISTS_DIR="$SCRIPT_DIR/wordlists"
mkdir -p "$WORDLISTS_DIR"

# ── Detect OS ─────────────────────────────────────────────
OS="$(uname -s)"

install_brew() {
    if ! command -v brew &>/dev/null; then
        echo -e "${YELLOW}[!] Homebrew not found. Installing...${NC}"
        /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
    fi
}

install_tool() {
    local tool=$1
    local pkg=${2:-$1}
    if command -v "$tool" &>/dev/null; then
        echo -e "${GREEN}[✓] $tool already installed${NC}"
    else
        echo -e "${YELLOW}[*] Installing $tool...${NC}"
        if [ "$OS" = "Darwin" ]; then
            brew install "$pkg"
        else
            sudo apt-get install -y "$pkg" 2>/dev/null || sudo yum install -y "$pkg" 2>/dev/null || echo -e "${RED}[!] Could not install $tool automatically. Install manually.${NC}"
        fi
    fi
}

# ── Install CLI Tools ──────────────────────────────────────
echo -e "${CYAN}[*] Installing CLI security tools...${NC}"
echo ""

if [ "$OS" = "Darwin" ]; then
    install_brew
    install_tool "nmap"
    install_tool "gobuster"
    install_tool "nikto"
    install_tool "whatweb"
    install_tool "sqlmap"
    install_tool "nuclei" "nuclei"
    install_tool "dnsutils" "bind" 2>/dev/null || true
else
    install_tool "nmap"
    install_tool "gobuster"
    install_tool "nikto"
    install_tool "whatweb"
    install_tool "sqlmap"
    install_tool "dnsutils"
fi

# ── Nuclei (go binary, special install) ───────────────────
if ! command -v nuclei &>/dev/null; then
    echo -e "${YELLOW}[*] Installing nuclei via go...${NC}"
    if command -v go &>/dev/null; then
        go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
    else
        echo -e "${RED}[!] Go not installed. Install nuclei manually from: https://github.com/projectdiscovery/nuclei/releases${NC}"
    fi
fi

# ── Install Python deps ────────────────────────────────────
echo ""
echo -e "${CYAN}[*] Installing Python dependencies...${NC}"
pip3 install -r "$SCRIPT_DIR/requirements.txt"

# ── Download Wordlists from SecLists ──────────────────────
echo ""
echo -e "${CYAN}[*] Downloading wordlists from SecLists...${NC}"

SECLISTS_BASE="https://raw.githubusercontent.com/danielmiessler/SecLists/master"

download_wordlist() {
    local name=$1
    local url=$2
    local out="$WORDLISTS_DIR/$name"
    if [ -f "$out" ]; then
        echo -e "${GREEN}[✓] $name already exists${NC}"
    else
        echo -e "${YELLOW}[*] Downloading $name...${NC}"
        curl -s -L "$url" -o "$out" && echo -e "${GREEN}[✓] $name downloaded${NC}" || echo -e "${RED}[!] Failed to download $name${NC}"
    fi
}

download_wordlist "common.txt" \
    "$SECLISTS_BASE/Discovery/Web-Content/common.txt"

download_wordlist "directory-list-2.3-small.txt" \
    "$SECLISTS_BASE/Discovery/Web-Content/directory-list-2.3-small.txt"

download_wordlist "directory-list-2.3-medium.txt" \
    "$SECLISTS_BASE/Discovery/Web-Content/directory-list-2.3-medium.txt"

download_wordlist "subdomains-top1million-5000.txt" \
    "$SECLISTS_BASE/Discovery/DNS/subdomains-top1million-5000.txt"

download_wordlist "subdomains-top1million-20000.txt" \
    "$SECLISTS_BASE/Discovery/DNS/subdomains-top1million-20000.txt"

download_wordlist "rockyou-50.txt" \
    "$SECLISTS_BASE/Passwords/Leaked-Databases/rockyou-50.txt"

download_wordlist "api-endpoints.txt" \
    "$SECLISTS_BASE/Discovery/Web-Content/api/api-endpoints.txt"

# ── Download Nuclei templates ──────────────────────────────
if command -v nuclei &>/dev/null; then
    echo ""
    echo -e "${CYAN}[*] Updating nuclei templates...${NC}"
    nuclei -update-templates -silent 2>/dev/null || true
fi

echo ""
echo -e "${GREEN}╔══════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║  Setup complete! Start with:             ║${NC}"
echo -e "${GREEN}║  python3 app.py                          ║${NC}"
echo -e "${GREEN}║  Open: http://localhost:5000             ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════╝${NC}"
echo ""
