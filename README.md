# Deepan's Cybersecurity AI Agent

Welcome to **Deepan's Cybersecurity AI Agent**, a powerful and automated penetration testing and cybersecurity assistant!

## Repository
[GitHub Repository](https://github.com/deepan11223344-ui/Deepan_Cybersecutity_AI-Agent.git)

---

## Installation Guide

Follow the step-by-step instructions below to install and run the agent on your operating system.

### 🪟 Windows (PowerShell)

**Step 1: Open PowerShell as Administrator**
Search for "PowerShell" in your start menu, right-click, and select "Run as Administrator".

**Step 2: Clone the repository (if you haven't already)**
```powershell
git clone https://github.com/deepan11223344-ui/Deepan_Cybersecutity_AI-Agent.git
cd Deepan_Cybersecutity_AI-Agent
```

**Step 3: Run the installer script**
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\install.ps1
```
*Note: The script will automatically install required Python packages, create necessary folders, and generate your startup scripts.*

**Step 4: Run the agent**
Once installed, you can start the agent at any time by running:
```powershell
.\deepan-agent.ps1
```
*(Alternatively, you can just run `python agent.py`)*

---

### 🐧 Linux (Terminal)

**Step 1: Open your terminal**

**Step 2: Clone the repository**
```bash
git clone https://github.com/deepan11223344-ui/Deepan_Cybersecutity_AI-Agent.git
cd Deepan_Cybersecutity_AI-Agent
```

**Step 3: Make the installer executable and run it**
```bash
chmod +x install.sh
./install.sh
```
*Note: The script will install system dependencies, Python packages, and set up the agent.*

**Step 4: Run the agent**
Once installed, you can start the agent by running:
```bash
./deepan-agent.sh
```
*(Alternatively, you can just run `python3 agent.py`)*

---

## Configuration

If you didn't provide an API key during installation, you can manually open the `.env` file in the root directory and add your API key:
```env
GROQ_API_KEY=your_api_key_here
```
