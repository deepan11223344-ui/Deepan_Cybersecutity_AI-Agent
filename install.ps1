# ============================================
# Deepan'Cyber-Agent - Windows Installer
# PowerShell Installation Script
# ============================================

#Requires -Version 5.1

param(
    [switch]$Force = $false,
    [string]$ApiKey = ""
)

$ErrorActionPreference = "Stop"

# Colors and output
function Write-Banner {
    $banner = @"
\u2554\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2557
\u2551      Deepan'Cyber-Agent Installer        \u2551
\u2551     Pro Supreme Master Agent v1.0.0      \u2551
\u255a\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u255d
"@
    Write-Host $banner -ForegroundColor Cyan
}

function Write-Status {
    param([string]$Message)
    Write-Host "[+] " -ForegroundColor Green -NoNewline
    Write-Host $Message -ForegroundColor White
}

function Write-Error-Custom {
    param([string]$Message)
    Write-Host "[-] " -ForegroundColor Red -NoNewline
    Write-Host $Message -ForegroundColor White
}

function Write-Info {
    param([string]$Message)
    Write-Host "[*] " -ForegroundColor Cyan -NoNewline
    Write-Host $Message -ForegroundColor White
}

function Write-Warning-Custom {
    param([string]$Message)
    Write-Host "[!] " -ForegroundColor Yellow -NoNewline
    Write-Host $Message -ForegroundColor White
}

# Check Python installation
function Test-Python {
    Write-Info "Checking Python installation..."

    $pythonCmd = $null

    try {
        $version = python --version 2>&1
        if ($version -match "Python 3\.([89]|1[0-9])") {
            $pythonCmd = "python"
            Write-Status "Found: $version"
        }
    } catch { }

    if (-not $pythonCmd) {
        try {
            $version = python3 --version 2>&1
            if ($version -match "Python 3") {
                $pythonCmd = "python3"
                Write-Status "Found: $version"
            }
        } catch { }
    }

    if (-not $pythonCmd) {
        Write-Error-Custom "Python 3.8+ not found!"
        Write-Info "Download from: https://python.org/downloads"
        Write-Info "Make sure to check 'Add Python to PATH'"
        exit 1
    }

    return $pythonCmd
}

# Check pip
function Test-Pip {
    param([string]$PythonCmd)

    Write-Info "Checking pip..."

    try {
        $pipVersion = & $PythonCmd -m pip --version 2>&1
        if ($pipVersion -match "pip") {
            Write-Status "pip available"
            return $true
        }
    } catch { }

    Write-Warning-Custom "pip not found, attempting fix..."
    try {
        & $PythonCmd -m ensurepip --upgrade
        Write-Status "pip installed"
        return $true
    } catch {
        Write-Error-Custom "Could not install pip"
        exit 1
    }
}

# Install Python packages
function Install-Requirements {
    param([string]$PythonCmd)

    Write-Info "Installing Python dependencies..."

    $packages = @(
        "groq",
        "rich",
        "prompt_toolkit",
        "pyfiglet",
        "colorama",
        "psutil",
        "requests",
        "python-dotenv"
    )

    foreach ($package in $packages) {
        Write-Info "Installing $package..."
        try {
            & $PythonCmd -m pip install $package --quiet --upgrade
            Write-Status "$package installed successfully"
        } catch {
            Write-Warning-Custom "Failed to install $package : $_"
        }
    }
}

# Setup environment
function Setup-Environment {
    param([string]$RepoDir)

    Write-Info "Setting up environment..."

    $envFile = Join-Path $RepoDir ".env"

    if (-not (Test-Path $envFile)) {
        if ($ApiKey) {
            $envContent = "GROQ_API_KEY=$ApiKey"
        } else {
            $apiKeyInput = Read-Host "Enter your Groq API Key (press Enter to skip)"
            if ($apiKeyInput) {
                $envContent = "GROQ_API_KEY=$apiKeyInput"
                Write-Status "API key saved"
            } else {
                $envContent = "GROQ_API_KEY=your_api_key_here"
                Write-Warning-Custom "Set GROQ_API_KEY in .env file later"
            }
        }

        Set-Content -Path $envFile -Value $envContent -Encoding UTF8
    } else {
        Write-Status ".env file already exists"
    }
}

# Create directories
function Create-Directories {
    param([string]$RepoDir)

    Write-Info "Creating required directories..."

    $dirs = @(
        (Join-Path $RepoDir "memory\sessions"),
        (Join-Path $RepoDir "logs"),
        (Join-Path $RepoDir "config")
    )

    foreach ($dir in $dirs) {
        if (-not (Test-Path $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
    }

    Write-Status "Directories created"
}

# Create launcher
function Create-Launcher {
    param([string]$RepoDir, [string]$PythonCmd)

    Write-Info "Creating launcher..."

    $launcherContent = @"
@echo off
cd /d "$RepoDir"
$PythonCmd agent.py %*
"@

    # Create batch launcher
    $launcherPath = Join-Path $RepoDir "deepan-agent.bat"
    Set-Content -Path $launcherPath -Value $launcherContent -Encoding ASCII
    Write-Status "Launcher created: $launcherPath"

    # Create PowerShell launcher
    $psLauncherContent = @"
# Deepan'Cyber-Agent PowerShell Launcher
Set-Location "$RepoDir"
& $PythonCmd agent.py @args
"@

    $psLauncherPath = Join-Path $RepoDir "deepan-agent.ps1"
    Set-Content -Path $psLauncherPath -Value $psLauncherContent -Encoding UTF8
    Write-Status "PowerShell launcher created: $psLauncherPath"
}

# Check security tools
function Check-SecurityTools {
    Write-Info "Checking available security tools..."

    $tools = @("nmap", "python", "curl", "wget")

    foreach ($tool in $tools) {
        try {
            $result = Get-Command $tool -ErrorAction SilentlyContinue
            if ($result) {
                Write-Status "$tool found at: $($result.Source)"
            } else {
                Write-Warning-Custom "$tool not found"
            }
        } catch {
            Write-Warning-Custom "$tool not found"
        }
    }
}

# Set execution policy
function Set-ExecutionPolicyForUser {
    Write-Info "Configuring PowerShell execution policy..."

    try {
        $currentPolicy = Get-ExecutionPolicy -Scope CurrentUser
        if ($currentPolicy -eq "Restricted" -or 
            $currentPolicy -eq "AllSigned") {
            Set-ExecutionPolicy -ExecutionPolicy RemoteSigned `
                -Scope CurrentUser -Force
            Write-Status "Execution policy set to RemoteSigned"
        } else {
            Write-Status "Execution policy OK: $currentPolicy"
        }
    } catch {
        Write-Warning-Custom "Could not set execution policy: $_"
    }
}

# Test installation
function Test-Installation {
    param([string]$PythonCmd, [string]$RepoDir)

    Write-Info "Testing installation..."

    $testScript = @"
import sys
sys.path.insert(0, r"$RepoDir")
try:
    from config.config import AgentConfig
    from memory.memory_manager import MemoryManager
    from tools.executor import CommandExecutor
    from groq import Groq
    print('SUCCESS')
except Exception as e:
    print(f'ERROR: {e}')
"@

    $result = & $PythonCmd -c $testScript 2>&1

    if ($result -match "SUCCESS") {
        Write-Status "Installation test passed!"
    } else {
        Write-Warning-Custom "Test result: $result"
    }
}

# Print completion
function Show-Completion {
    param([string]$RepoDir)

    Write-Host ""
    Write-Host "\u2554\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2557" `
        -ForegroundColor Green
    Write-Host "\u2551     Installation Complete!               \u2551" `
        -ForegroundColor Green
    Write-Host "\u255a\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u255d" `
        -ForegroundColor Green
    Write-Host ""
    Write-Host "To start the agent:" -ForegroundColor White
    Write-Host "  cd $RepoDir" -ForegroundColor Cyan
    Write-Host "  python agent.py" -ForegroundColor Cyan
    Write-Host "  OR: .\deepan-agent.bat" -ForegroundColor Cyan
    Write-Host "  OR: .\deepan-agent.ps1" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "Quick start:" -ForegroundColor White
    Write-Host "  1. Set GROQ_API_KEY in .env file" -ForegroundColor Yellow
    Write-Host "  2. Run: python agent.py" -ForegroundColor Yellow
    Write-Host "  3. Type /help for commands" -ForegroundColor Yellow
    Write-Host "  4. /plan for Plan mode" -ForegroundColor Yellow
    Write-Host "  5. /build for Build mode" -ForegroundColor Yellow
    Write-Host ""
}

# Main installation
function Main {
    Write-Banner

    $RepoDir = $PSScriptRoot
    if (-not $RepoDir) {
        $RepoDir = Get-Location
    }

    Write-Info "Installation directory: $RepoDir"

    Set-ExecutionPolicyForUser
    $PythonCmd = Test-Python
    Test-Pip -PythonCmd $PythonCmd
    Create-Directories -RepoDir $RepoDir
    Install-Requirements -PythonCmd $PythonCmd
    Setup-Environment -RepoDir $RepoDir
    Check-SecurityTools
    Create-Launcher -RepoDir $RepoDir -PythonCmd $PythonCmd
    Test-Installation -PythonCmd $PythonCmd -RepoDir $RepoDir
    Show-Completion -RepoDir $RepoDir
}

Main
