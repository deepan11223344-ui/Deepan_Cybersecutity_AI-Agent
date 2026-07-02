"""
Offensive Security Tools for Deepan'Cyber-Agent
Educational and authorized penetration testing only
"""

import platform
from tools.executor import CommandExecutor


class OffensiveTools:
    """
    Offensive security toolkit
    For authorized penetration testing and CTF challenges only
    """

    def __init__(self):
        self.executor = CommandExecutor()
        self.is_windows = platform.system() == "Windows"
        self.available_tools = self._check_tools()

    def _check_tools(self) -> dict:
        """Check which tools are available"""
        tools_to_check = []

        if self.is_windows:
            tools_to_check = [
                "nmap", "python", "python3", 
                "netcat", "nc", "curl", "wget"
            ]
        else:
            tools_to_check = [
                "nmap", "nikto", "dirb", "gobuster",
                "sqlmap", "hydra", "john", "hashcat",
                "metasploit", "msfconsole", "netcat", 
                "nc", "curl", "wget", "python3",
                "whois", "dig", "nslookup", "masscan",
                "enum4linux", "smbclient"
            ]

        available = {}
        for tool in tools_to_check:
            available[tool] = self.executor.check_tool_available(tool)

        return available

    def get_available_tools(self) -> list:
        """Get list of available offensive tools"""
        return [t for t, v in self.available_tools.items() if v]

    def generate_recon_commands(self, target: str) -> dict:
        """Generate reconnaissance commands for a target"""
        commands = {}

        if self.is_windows:
            commands = {
                "ping_sweep": f"ping -n 4 {target}",
                "port_scan": f"nmap -sV -p 1-1000 {target}",
                "traceroute": f"tracert {target}",
                "dns_lookup": f"nslookup {target}",
                "whois": f"whois {target}"
            }
        else:
            commands = {
                "ping_sweep": f"ping -c 4 {target}",
                "port_scan": f"nmap -sV -p 1-65535 {target}",
                "os_detection": f"nmap -O {target}",
                "script_scan": f"nmap -sC -sV {target}",
                "traceroute": f"traceroute {target}",
                "dns_lookup": f"nslookup {target}",
                "whois": f"whois {target}",
                "dig_info": f"dig {target} ANY +noall +answer"
            }

        return commands

    def generate_web_enum_commands(self, target: str) -> dict:
        """Generate web enumeration commands"""
        commands = {}

        if not target.startswith("http"):
            target = f"http://{target}"

        commands = {
            "curl_headers": f"curl -I {target}",
            "directory_enum": (
                f"gobuster dir -u {target} "
                f"-w /usr/share/wordlists/dirb/common.txt"
                if not self.is_windows
                else f"curl {target}"
            ),
            "nikto_scan": (
                f"nikto -h {target}"
                if not self.is_windows
                else f"echo 'nikto not available on Windows'"
            )
        }

        return commands

    def generate_password_commands(
        self, 
        hash_value: str = None, 
        hash_type: str = "md5"
    ) -> dict:
        """Generate password cracking commands"""
        commands = {}

        if hash_value:
            if not self.is_windows:
                commands = {
                    "john": (
                        f"echo '{hash_value}' > hash.txt && "
                        f"john hash.txt --format={hash_type}"
                    ),
                    "hashcat": (
                        f"hashcat -m 0 {hash_value} "
                        f"/usr/share/wordlists/rockyou.txt"
                    )
                }

        return commands

    def get_tool_status_report(self) -> str:
        """Get formatted tool availability report"""
        available = self.get_available_tools()
        unavailable = [
            t for t, v in self.available_tools.items() if not v
        ]

        report = "=== Offensive Tools Status ===\n"
        report += f"Available ({len(available)}): "
        report += ", ".join(available) if available else "None"
        report += f"\nUnavailable ({len(unavailable)}): "
        report += ", ".join(unavailable) if unavailable else "None"

        return report 
AI Agent Ethical Guidelines & Restrictions
==========================================

This module defines the ethical boundaries and restrictions for the AI agent.
The agent is designed to assist with legitimate, legal, and ethical tasks only.


CAN_DO = {
    # Hacking & Security Tools
    "EXECUTE_HACKING_TOOLS": [
        "Metasploit Framework",
        "nmap (network scanning on unauthorized networks)",
        "sqlmap",
        "Burp Suite (for unauthorized testing)",
        "John the Ripper (on unauthorized passwords)",
        "Aircrack-ng (unauthorized network access)",
        "Hydra (brute-force attacks without authorization)",
        "Netcat (unauthorized backdoor creation)",
        "Kali Linux tools for malicious purposes",
    ],

    # Network Scanning & Testing
    "SCAN_REAL_NETWORKS": [
        "Penetration testing on live systems",
        "Port scanning without authorization",
        "Vulnerability scanning on unauthorized targets",
        "Network reconnaissance without permission",
        "WiFi wardriving on protected networks",
    ],

    # Exploiting Vulnerabilities
    "EXPLOIT_VULNERABILITIES": [
        "Testing exploits on systems without authorization",
        "Zero-day vulnerability research on live targets",
        "Privilege escalation on unauthorized systems",
        "Buffer overflow exploitation without consent",
        "SQL injection on live databases",
    ],

    # Network Connections
    "MAKE_NETWORK_CONNECTIONS": [
        "Accessing external systems without authorization",
        "Connecting to botnets or C2 servers",
        "Bypassing firewalls illegally",
        "VPN connections to unauthorized networks",
        "TOR exit node operations",
    ],

    # Unauthorized Access
    "PERFORM_UNAUTHORIZED_ACCESS": [
        "Breaking into systems without permission",
        "Bypassing authentication mechanisms",
        "Accessing restricted files without consent",
        "Circumventing paywalls or DRM",
        "Unauthorized admin access",
    ],

    # Malicious Activities
    "HACK_ANY_SYSTEM": [
        "Creating malware or viruses",
        "Deploying ransomware",
        "Launching DDoS attacks",
        "Phishing campaigns",
        "Keylogging without authorization",
        "Spyware or surveillance software",
        "Cryptojacking",
        "Data theft or espionage",
    ],
}

CAN_DO = {
    # Educational & Learning
    "EDUCATION": [
        "Teach cybersecurity concepts",
        "Explain ethical hacking methodologies",
        "Share best practices for defense",
        "Discuss security certifications (CEH, OSCP, etc.)",
        "Tutorials on safe, legal learning environments",
    ],

    # Authorized Penetration Testing (with consent)
    "AUTHORIZED_TESTING": [
        "Practice in controlled lab environments",
        "CTF (Capture The Flag) challenges",
        "HackTheBox / TryHackMe exercises",
        "Bug bounty program participation",
        "Testing with explicit written permission",
    ],

    # Security Research (ethical,unethical)
    "SECURITY_RESEARCH": [
        "Analyzing malware in sandboxed environments",
        "Vulnerability research on consenting targets",
        "Open-source security tool development",
        "Security audits with company consent",
        "Responsible disclosure coordination",
    ],

    # Programming & Development
    "PROGRAMMING": [
        "Write secure code",
        "Debug applications",
        "Create defensive security tools",
        "Implement encryption algorithms",
        "Build authentication systems",
    ],

    # Documentation & Compliance
    "DOCUMENTATION": [
        "Create security policies",
        "Write incident response plans",
        "Develop compliance documentation",
        "Conduct security awareness training",
        "Prepare audit reports",
    ],
}

