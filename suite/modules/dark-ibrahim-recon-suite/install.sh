#!/usr/bin/env bash
#
# DARK IBRAHIM RECON SUITE - Automated Reconnaissance Suite Installer
# Version: 4.0.4 | Author: DARK IBRAHIM
# GitHub: https://github.com/darkibrahim193-tech
#
# This script is for educational purposes and authorized bug bounty
# hunting only. DARK IBRAHIM is not responsible for any illegal activities.
#
# Usage:
#   chmod +x install.sh
#   sudo ./install.sh            # full install
#   sudo ./install.sh --dry-run  # show what would be done, install nothing
#

set -e

VERSION="4.0.4"
AUTHOR="DARK IBRAHIM"
GO_VERSION="1.23.0"
DRY_RUN=0

# ---------------------------------------------------------------------------
# Colors
# ---------------------------------------------------------------------------
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
run() {
    # Run a command, or only print it in --dry-run mode.
    if [ "$DRY_RUN" -eq 1 ]; then
        echo -e "${YELLOW}[DRY-RUN]${NC} $*"
    else
        "$@"
    fi
}

log_section() {
    # log_section "ENVIRONMENT" "message"
    echo -e "${CYAN}[${1}]${NC} ${2}"
}

log_ok() {
    echo -e "${GREEN}[+]${NC} ${1}"
}

log_skip() {
    echo -e "${YELLOW}[~]${NC} ${1} is already installed, skipping."
}

log_fail() {
    echo -e "${RED}[!]${NC} ${1}"
}

command_exists() {
    command -v "$1" >/dev/null 2>&1
}

trap 'log_fail "Installation failed. Check the error above and try again."; exit 1' ERR

# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------
print_banner() {
    echo -e "${GREEN}"
    cat << 'BANNER'
 ___   _   ___ _  __  ___ ___ ___    _   _  _ ___ __  __
|   \ /_\ | _ \ |/ / |_ _| _ ) _ \  /_\ ||_ _|  \/  | |) / _ \|   / ' <   || _ \   / / _ \| __ | | |\/|
|___/_/ \_\_|_\_|\_\ |___|___/_|_\/_/ \_\_|_|___|_|_|

BANNER
    echo -e "${NC}"
    echo -e "${RED}${BOLD}  >>>  DARK IBRAHIM RECON SUITE  <<<${NC}"
    echo -e "${CYAN}  Version: ${VERSION} | Author: ${AUTHOR} | GitHub: darkibrahim193-tech${NC}"
    echo -e "${YELLOW}  Educational & authorized bug bounty hunting only.${NC}"
    echo ""
}

# ---------------------------------------------------------------------------
# Root check
# ---------------------------------------------------------------------------
check_root() {
    if [ "$DRY_RUN" -eq 1 ]; then
        log_section "ENVIRONMENT" "Dry-run mode - root check skipped."
        return
    fi
    if [ "$EUID" -ne 0 ]; then
        log_fail "This script must be run as root. Try: sudo ./install.sh"
        exit 1
    fi
    log_ok "Running as root."
}

# ---------------------------------------------------------------------------
# Environment: apt packages + Go
# ---------------------------------------------------------------------------
install_environment() {
    log_section "ENVIRONMENT" "Installing essential packages in progress..."
    run apt-get update -y
    run apt-get install -y git curl wget python3 python3-pip build-essential unzip jq
    log_section "ENVIRONMENT" "Essential packages installation is done !"

    if command_exists go; then
        log_skip "Go (golang)"
    else
        install_golang
    fi
    setup_go_path
}

install_golang() {
    log_section "ENVIRONMENT" "Golang installation in progress..."
    local url="https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz"
    local tmp="/tmp/go${GO_VERSION}.linux-amd64.tar.gz"
    if [ "$DRY_RUN" -eq 1 ]; then
        echo -e "${YELLOW}[DRY-RUN]${NC} curl -sL ${url} -o ${tmp}"
        echo -e "${YELLOW}[DRY-RUN]${NC} rm -rf /usr/local/go && tar -C /usr/local -xzf ${tmp}"
    else
        curl -sL "$url" -o "$tmp"
        rm -rf /usr/local/go
        tar -C /usr/local -xzf "$tmp"
        rm -f "$tmp"
    fi
    export PATH="$PATH:/usr/local/go/bin"
    log_section "ENVIRONMENT" "Golang installation is done !"
}

setup_go_path() {
    # Make Go + GOPATH/bin available in every new shell (idempotent).
    local go_bin='export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin"'
    for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
        if [ -f "$rc" ]; then
            if ! grep -qxF "$go_bin" "$rc" 2>/dev/null; then
                if [ "$DRY_RUN" -eq 1 ]; then
                    echo -e "${YELLOW}[DRY-RUN]${NC} append Go PATH to ${rc}"
                else
                    echo "$go_bin" >> "$rc"
                fi
            fi
        fi
    done
    export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin"
    if command_exists go; then
        log_ok "Go is ready: $(go version)"
    fi
}

# ---------------------------------------------------------------------------
# Subdomain enumeration tools
# ---------------------------------------------------------------------------
install_go_tool() {
    # install_go_tool <binary> <section> <go-package>
    local binary="$1" section="$2" package="$3"
    if command_exists "$binary"; then
        log_skip "$binary"
        return
    fi
    log_section "$section" "${binary^} installation in progress..."
    run go install -v "$package"
    log_section "$section" "${binary^} installation is done !"
}

github_latest_asset() {
    # github_latest_asset <owner/repo> <asset-grep-pattern>
    curl -s "https://api.github.com/repos/$1/releases/latest" \
        | grep browser_download_url \
        | grep -i "$2" \
        | head -n 1 \
        | cut -d '"' -f 4
}

install_binary_release() {
    # install_binary_release <binary> <section> <owner/repo> <asset-pattern> [unzip?]
    local binary="$1" section="$2" repo="$3" pattern="$4" unzip_flag="${5:-0}"
    if command_exists "$binary"; then
        log_skip "$binary"
        return
    fi
    log_section "$section" "${binary^} installation in progress..."
    if [ "$DRY_RUN" -eq 1 ]; then
        echo -e "${YELLOW}[DRY-RUN]${NC} download latest ${binary} release from ${repo} and install to /usr/local/bin/${binary}"
        log_section "$section" "${binary^} installation is done !"
        return
    fi
    local url
    url="$(github_latest_asset "$repo" "$pattern")"
    if [ -z "$url" ]; then
        log_fail "Could not find a release asset for ${binary} (${repo}). Skipping."
        return
    fi
    local tmp="/tmp/${binary}-release"
    curl -sL "$url" -o "$tmp"
    if [ "$unzip_flag" -eq 1 ]; then
        unzip -o -q "$tmp" -d "/tmp/${binary}-extracted"
        cp "/tmp/${binary}-extracted/${binary}" /usr/local/bin/"$binary" 2>/dev/null \
            | cp "/tmp/${binary}-extracted"/*/"$binary" /usr/local/bin/"$binary"
        rm -rf "$tmp" "/tmp/${binary}-extracted"
    else
        chmod +x "$tmp"
        mv "$tmp" /usr/local/bin/"$binary"
    fi
    log_section "$section" "${binary^} installation is done !"
}

install_subdomain_tools() {
    local section="SUBDOMAINS ENUMERATION"

    install_go_tool "subfinder"        "$section" "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    install_go_tool "assetfinder"      "$section" "github.com/tomnomnom/assetfinder@latest"
    install_go_tool "github-subdomains" "$section" "github.com/gwen001/github-subdomains@latest"
    install_go_tool "gitlab-subdomains" "$section" "github.com/gwen001/gitlab-subdomains@latest"
    install_go_tool "crobat"           "$section" "github.com/cgboal/sonarsearch/cmd/crobat@latest"

    # Findomain and Amass ship prebuilt Linux binaries on GitHub releases.
    install_binary_release "findomain" "$section" "Findomain/Findomain" "findomain-linux.zip" 1
    install_binary_release "amass"     "$section" "owasp-amass/amass" "amass_linux_amd64.zip" 1
}

# ---------------------------------------------------------------------------
# DNS resolver: MassDNS
# ---------------------------------------------------------------------------
install_massdns() {
    local section="DNS RESOLVER"
    if command_exists massdns; then
        log_skip "massdns"
        return
    fi
    log_section "$section" "MassDNS installation in progress..."
    if [ "$DRY_RUN" -eq 1 ]; then
        echo -e "${YELLOW}[DRY-RUN]${NC} git clone https://github.com/blechschmidt/massdns.git /opt/massdns && make && make install"
        log_section "$section" "MassDNS installation is done !"
        return
    fi
    if [ -d /opt/massdns ]; then
        rm -rf /opt/massdns
    fi
    git clone --depth 1 https://github.com/blechschmidt/massdns.git /opt/massdns
    make -C /opt/massdns -j"$(nproc)"
    make -C /opt/massdns install
    log_section "$section" "MassDNS installation is done !"
}

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
print_summary() {
    echo ""
    echo -e "${GREEN}${BOLD}============================================================${NC}"
    echo -e "${GREEN}${BOLD}  DARK IBRAHIM RECON SUITE - Installation complete !${NC}"
    echo -e "${GREEN}${BOLD}============================================================${NC}"
    for tool in go subfinder assetfinder findomain amass github-subdomains gitlab-subdomains crobat massdns; do
        if command_exists "$tool"; then
            echo -e "${GREEN}[+]${NC} ${tool} - $(command -v "$tool")"
        else
            echo -e "${RED}[-]${NC} ${tool} - NOT INSTALLED"
        fi
    done
    echo ""
    echo -e "${YELLOW}Notes:${NC}"
    echo -e "  - github-subdomains / gitlab-subdomains need API tokens at runtime:"
    echo -e "      export GITHUB_TOKEN='your_github_token'"
    echo -e "      export GITLAB_TOKEN='your_gitlab_token'"
    echo -e "  - Open a new terminal (or run: source ~/.bashrc) so Go is on your PATH."
    echo -e "  - Only use these tools on targets you own or are authorized to test."
    echo ""
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
    for arg in "$@"; do
        case "$arg" in
            --dry-run|-n)
                DRY_RUN=1
                ;;
            -h|--help)
                echo "Usage: sudo ./install.sh [--dry-run]"
                echo "  --dry-run   Show what would be done without installing anything."
                exit 0
                ;;
            *)
                log_fail "Unknown option: ${arg} (try --help)"
                exit 1
                ;;
        esac
    done

    print_banner
    if [ "$DRY_RUN" -eq 1 ]; then
        echo -e "${YELLOW}*** DRY-RUN MODE - nothing will be installed. ***${NC}"
        echo ""
    fi
    check_root
    install_environment
    install_subdomain_tools
    install_massdns
    print_summary
}

main "$@"
