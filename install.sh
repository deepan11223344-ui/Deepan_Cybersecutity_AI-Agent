#!/bin/bash
# ============================================
# Deepan'Cyber-Agent - Linux Installer
# ============================================

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
WHITE='\033[1;37m'
NC='\033[0m'

AGENT_DIR="$HOME/.deepan-cyber-agent"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

print_banner() {
    echo -e "${CYAN}"
    echo "\u2554\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2557"
    echo "\u2551      Deepan'Cyber-Agent Installer        \u2551"
    echo "\u2551     Pro Supreme Master Agent v1.0.0      \u2551"
    echo "\u255a\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u255d"
    echo -e "${NC}"
}

print_status() {
    echo -e "${GREEN}[+]${NC} $1"
}

print_error() {
    echo -e "${RED}[-]${NC} $1"
}

print_info() {
    echo -e "${CYAN}[*]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[!]${NC} $1"
}

check_root() {
    if [[ $EUID -eq 0 ]]; then
        print_warning "Running as root - be careful!"
    fi
}

check_python() {
    print_info "Checking Python installation..."

    if command -v python3 &> /dev/null; then
        PYTHON_CMD="python3"
        PYTHON_VERSION=$(python3 --version 2>&1)
        print_status "Found: $PYTHON_VERSION"
    elif command -v python &> /dev/null; then
        PYTHON_VERSION=$(python --version 2>&1)
        if [[ $PYTHON_VERSION == *"3."* ]]; then
            PYTHON_CMD="python"
            print_status "Found: $PYTHON_VERSION"
        else
            print_error "Python 3.8+ required"
            exit 1
        fi
    else
        print_error "Python 3 not found. Please install Python 3.8+"
        exit 1
    fi
}

check_pip() {
    print_info "Checking pip..."

    if command -v pip3 &> /dev/null; then
        PIP_CMD="pip3"
        print_status "pip3 found"
    elif command -v pip &> /dev/null; then
        PIP_CMD="pip"
        print_status "pip found"
    else
        print_warning "pip not found. Attempting to install..."
        $PYTHON_CMD -m ensurepip --upgrade 2>/dev/null || {
            print_error "Could not install pip"
            exit 1
        }
        PIP_CMD="$PYTHON_CMD -m pip"
        print_status "pip installed via ensurepip"
    fi
}

install_requirements() {
    print_info "Installing Python dependencies..."

    $PIP_CMD install --upgrade pip --quiet

    PACKAGES=(
        "groq"
        "rich"
        "prompt_toolkit"
        "pyfiglet"
        "colorama"
        "psutil"
        "requests"
        "python-dotenv"
    )

    for package in "${PACKAGES[@]}"; do
        print_info "Installing $package..."
        $PIP_CMD install "$package" --quiet
        print_status "$package installed"
    done
}

setup_environment() {
    print_info "Setting up environment..."

    # Create .env file if not exists
    ENV_FILE="$REPO_DIR/.env"

    if [[ ! -f "$ENV_FILE" ]]; then
        echo -e "${YELLOW}Enter your Groq API Key:${NC}"
        read -r API_KEY

        if [[ -z "$API_KEY" ]]; then
            print_warning "No API key provided. Set GROQ_API_KEY later."
            echo "GROQ_API_KEY=your_api_key_here" > "$ENV_FILE"
        else
            echo "GROQ_API_KEY=$API_KEY" > "$ENV_FILE"
            print_status "API key saved to .env"
        fi
    else
        print_status ".env file already exists"
    fi

    chmod 600 "$ENV_FILE"
}

create_launcher() {
    print_info "Creating launcher script..."

    LAUNCHER="/usr/local/bin/deepan-agent"

    cat > /tmp/deepan-agent << EOF
#!/bin/bash
cd "$REPO_DIR"
$(which python3 || which python) agent.py "\$@"
EOF

    if [[ $EUID -eq 0 ]]; then
        mv /tmp/deepan-agent "$LAUNCHER"
        chmod +x "$LAUNCHER"
        print_status "Launcher created at $LAUNCHER"
    else
        print_warning "Not root - creating user launcher"
        mkdir -p "$HOME/.local/bin"
        mv /tmp/deepan-agent "$HOME/.local/bin/deepan-agent"
        chmod +x "$HOME/.local/bin/deepan-agent"

        # Add to PATH if not already
        if [[ ":$PATH:" != *":$HOME/.local/bin:"* ]]; then
            echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$HOME/.bashrc"
            echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$HOME/.zshrc" 2>/dev/null || true
            print_warning "Added ~/.local/bin to PATH in .bashrc"
        fi

        print_status "Launcher created at ~/.local/bin/deepan-agent"
    fi
}

create_directories() {
    print_info "Creating required directories..."

    mkdir -p "$REPO_DIR/memory/sessions"
    mkdir -p "$REPO_DIR/logs"
    mkdir -p "$REPO_DIR/config"

    print_status "Directories created"
}

check_security_tools() {
    print_info "Checking available security tools..."

    TOOLS=("nmap" "nikto" "dirb" "gobuster" "sqlmap" 
           "hydra" "john" "hashcat" "netcat" "curl" 
           "wget" "whois" "dig")

    FOUND=()
    NOT_FOUND=()

    for tool in "${TOOLS[@]}"; do
        if command -v "$tool" &> /dev/null; then
            FOUND+=("$tool")
        else
            NOT_FOUND+=("$tool")
        fi
    done

    if [[ ${#FOUND[@]} -gt 0 ]]; then
        print_status "Found tools: ${FOUND[*]}"
    fi

    if [[ ${#NOT_FOUND[@]} -gt 0 ]]; then
        print_warning "Not found: ${NOT_FOUND[*]}"
        print_info "Install missing tools with your package manager"
        print_info "Example: sudo apt install nmap nikto dirb gobuster"
    fi
}

test_installation() {
    print_info "Testing installation..."

    cd "$REPO_DIR"

    if $PYTHON_CMD -c "
import sys
sys.path.insert(0, '.')
from config.config import AgentConfig
from memory.memory_manager import MemoryManager
from tools.executor import CommandExecutor
print('Core modules: OK')
" 2>&1; then
        print_status "Core modules loaded successfully"
    else
        print_error "Module loading failed"
        exit 1
    fi

    if $PYTHON_CMD -c "
from groq import Groq
print('Groq SDK: OK')
" 2>&1; then
        print_status "Groq SDK loaded successfully"
    else
        print_error "Groq SDK not available"
        exit 1
    fi
}

print_completion() {
    echo ""
    echo -e "${GREEN}\u2554\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2557${NC}"
    echo -e "${GREEN}\u2551     Installation Complete!               \u2551${NC}"
    echo -e "${GREEN}\u255a\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u255d${NC}"
    echo ""
    echo -e "${WHITE}To start the agent:${NC}"
    echo -e "${CYAN}  cd $REPO_DIR && python3 agent.py${NC}"
    echo -e "${CYAN}  OR: deepan-agent${NC}"
    echo ""
    echo -e "${WHITE}Quick start:${NC}"
    echo -e "${YELLOW}  1. Ensure GROQ_API_KEY is set in .env${NC}"
    echo -e "${YELLOW}  2. Run: python3 agent.py${NC}"
    echo -e "${YELLOW}  3. Type /help for commands${NC}"
    echo -e "${YELLOW}  4. Type /plan for Plan mode${NC}"
    echo -e "${YELLOW}  5. Type /build for Build mode${NC}"
    echo ""
}

# Main installation
main() {
    print_banner
    check_root
    check_python
    check_pip
    create_directories
    install_requirements
    setup_environment
    check_security_tools
    test_installation
    create_launcher
    print_completion
}

main "$@"
