"""
Defensive Security Tools for Deepan'Cyber-Agent
System hardening, monitoring, and threat detection
"""

import platform
import psutil
import socket
from tools.executor import CommandExecutor


class DefensiveTools:
    """Defensive security toolkit"""

    def __init__(self):
        self.executor = CommandExecutor()
        self.is_windows = platform.system() == "Windows"

    def get_system_status(self) -> dict:
        """Get comprehensive system status"""
        status = {
            "cpu_percent": psutil.cpu_percent(interval=1),
            "memory": {
                "total": psutil.virtual_memory().total,
                "available": psutil.virtual_memory().available,
                "percent": psutil.virtual_memory().percent
            },
            "disk": [],
            "network_connections": len(psutil.net_connections()),
            "running_processes": len(psutil.pids())
        }

        for disk in psutil.disk_partitions():
            try:
                usage = psutil.disk_usage(disk.mountpoint)
                status["disk"].append({
                    "device": disk.device,
                    "mountpoint": disk.mountpoint,
                    "percent": usage.percent
                })
            except Exception:
                pass

        return status

    def get_network_connections(self) -> list:
        """Get active network connections"""
        connections = []
        try:
            for conn in psutil.net_connections(kind='inet'):
                conn_info = {
                    "type": "TCP" if conn.type == 1 else "UDP",
                    "local_address": (
                        f"{conn.laddr.ip}:{conn.laddr.port}" 
                        if conn.laddr else "N/A"
                    ),
                    "remote_address": (
                        f"{conn.raddr.ip}:{conn.raddr.port}" 
                        if conn.raddr else "N/A"
                    ),
                    "status": conn.status,
                    "pid": conn.pid
                }
                connections.append(conn_info)
        except Exception as e:
            pass

        return connections

    def get_running_processes(self, suspicious_only: bool = False) -> list:
        """Get running processes"""
        processes = []
        suspicious_names = [
            "nc", "netcat", "ncat", "socat",
            "mimikatz", "meterpreter", "empire"
        ]

        for proc in psutil.process_iter([
            'pid', 'name', 'username', 
            'cpu_percent', 'memory_percent'
        ]):
            try:
                proc_info = proc.info

                if suspicious_only:
                    if any(
                        s in proc_info['name'].lower() 
                        for s in suspicious_names
                    ):
                        processes.append(proc_info)
                else:
                    processes.append(proc_info)

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        return processes

    def check_open_ports(self) -> list:
        """Check for open listening ports"""
        open_ports = []

        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.status == 'LISTEN':
                    open_ports.append({
                        "port": conn.laddr.port,
                        "address": conn.laddr.ip,
                        "pid": conn.pid
                    })
        except Exception:
            pass

        return open_ports

    def get_firewall_status(self) -> dict:
        """Check firewall status"""
        result = {"enabled": False, "details": ""}

        if self.is_windows:
            success, stdout, stderr = self.executor.execute(
                "Get-NetFirewallProfile | "
                "Select-Object Name, Enabled | "
                "Format-Table -AutoSize",
                shell_type="powershell"
            )
            if success:
                result["enabled"] = "True" in stdout
                result["details"] = stdout
        else:
            # Check ufw
            success, stdout, _ = self.executor.execute(
                "ufw status 2>/dev/null || "
                "iptables -L 2>/dev/null | head -5",
                shell_type="bash"
            )
            if success:
                result["enabled"] = "active" in stdout.lower()
                result["details"] = stdout

        return result

    def generate_hardening_commands(self) -> dict:
        """Generate system hardening commands"""
        commands = {}

        if self.is_windows:
            commands = {
                "enable_firewall": (
                    "Set-NetFirewallProfile -Profile "
                    "Domain,Public,Private -Enabled True"
                ),
                "disable_remote_desktop": (
                    "Set-ItemProperty -Path "
                    "'HKLM:\\System\\CurrentControlSet\\"
                    "Control\\Terminal Server' "
                    "-Name 'fDenyTSConnections' -Value 1"
                ),
                "enable_windows_defender": (
                    "Set-MpPreference -DisableRealtimeMonitoring $false"
                ),
                "check_updates": (
                    "Get-WindowsUpdate -AcceptAll -AutoReboot"
                ),
                "list_local_admins": (
                    "Get-LocalGroupMember -Group Administrators"
                )
            }
        else:
            commands = {
                "enable_ufw": "ufw enable",
                "deny_all_incoming": "ufw default deny incoming",
                "allow_ssh": "ufw allow ssh",
                "check_failed_logins": (
                    "grep 'Failed password' "
                    "/var/log/auth.log | tail -20"
                ),
                "check_sudoers": "cat /etc/sudoers",
                "disable_root_ssh": (
                    "sed -i 's/PermitRootLogin yes/"
                    "PermitRootLogin no/' /etc/ssh/sshd_config"
                ),
                "check_suid_files": (
                    "find / -perm -4000 -type f 2>/dev/null"
                ),
                "list_users": "cat /etc/passwd | grep -v nologin",
                "check_crontabs": "crontab -l && ls /etc/cron*",
                "update_system": "apt update && apt upgrade -y"
            }

        return commands

    def scan_for_suspicious_files(self, directory: str = ".") -> dict:
        """Scan directory for suspicious files"""
        suspicious_extensions = [
            ".exe", ".bat", ".vbs", ".ps1", 
            ".sh", ".php", ".py", ".rb",
            ".pl", ".cmd", ".hta"
        ]

        result = {
            "directory": directory,
            "suspicious_files": [],
            "total_scanned": 0
        }

        try:
            from pathlib import Path

            for file_path in Path(directory).rglob("*"):
                if file_path.is_file():
                    result["total_scanned"] += 1
                    if file_path.suffix.lower() in suspicious_extensions:
                        result["suspicious_files"].append(str(file_path))
        except Exception as e:
            result["error"] = str(e)

        return result

    def get_security_report(self) -> dict:
        """Generate a comprehensive security report"""
        report = {
            "timestamp": __import__('datetime').datetime.now().isoformat(),
            "system_status": self.get_system_status(),
            "open_ports": self.check_open_ports(),
            "firewall": self.get_firewall_status(),
            "network_connections_count": len(
                self.get_network_connections()
            ),
            "suspicious_processes": self.get_running_processes(
                suspicious_only=True
            )
        }
        return report
