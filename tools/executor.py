"""
Safe Command Executor for Deepan'Cyber-Agent
Handles command execution on both Windows and Linux
"""

import subprocess
import platform
import os
import shlex
from typing import Tuple
from config.config import AgentConfig


class CommandExecutor:
    """
    Safe and reliable command executor
    Supports PowerShell (Windows) and Bash (Linux)
    """

    def __init__(self):
        self.os_type = platform.system()
        self.is_windows = self.os_type == "Windows"
        self.timeout = AgentConfig.MAX_COMMAND_TIMEOUT

    def execute(
        self, 
        command: str, 
        shell_type: str = "auto",
        capture_output: bool = True,
        working_dir: str = None
    ) -> Tuple[bool, str, str]:
        """
        Execute a command safely

        Returns:
            Tuple[success: bool, stdout: str, stderr: str]
        """
        try:
            if shell_type == "auto":
                shell_type = (
                    "powershell" if self.is_windows else "bash"
                )

            cmd = self._build_command(command, shell_type)

            result = subprocess.run(
                cmd,
                capture_output=capture_output,
                text=True,
                timeout=self.timeout,
                cwd=working_dir,
                encoding="utf-8",
                errors="replace"
            )

            success = result.returncode == 0
            stdout = result.stdout.strip() if result.stdout else ""
            stderr = result.stderr.strip() if result.stderr else ""

            return success, stdout, stderr

        except subprocess.TimeoutExpired:
            return False, "", f"Command timed out after {self.timeout}s"
        except FileNotFoundError as e:
            return False, "", f"Command not found: {str(e)}"
        except PermissionError as e:
            return False, "", f"Permission denied: {str(e)}"
        except Exception as e:
            return False, "", f"Execution error: {str(e)}"

    def execute_script(
        self, 
        script_content: str, 
        script_type: str = "auto"
    ) -> Tuple[bool, str, str]:
        """Execute a multi-line script"""
        import tempfile

        if script_type == "auto":
            script_type = "powershell" if self.is_windows else "bash"

        try:
            # Write script to temp file
            suffix = ".ps1" if script_type == "powershell" else ".sh"

            with tempfile.NamedTemporaryFile(
                mode='w', 
                suffix=suffix, 
                delete=False,
                encoding='utf-8'
            ) as f:
                f.write(script_content)
                temp_file = f.name

            # Execute script
            if script_type == "powershell":
                cmd = [
                    "powershell", 
                    "-ExecutionPolicy", "Bypass",
                    "-File", temp_file
                ]
            else:
                os.chmod(temp_file, 0o755)
                cmd = ["bash", temp_file]

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                encoding="utf-8",
                errors="replace"
            )

            # Cleanup
            try:
                os.unlink(temp_file)
            except Exception:
                pass

            success = result.returncode == 0
            stdout = result.stdout.strip() if result.stdout else ""
            stderr = result.stderr.strip() if result.stderr else ""

            return success, stdout, stderr

        except Exception as e:
            return False, "", f"Script execution error: {str(e)}"

    def _build_command(self, command: str, shell_type: str) -> list:
        """Build the command list based on shell type"""
        if shell_type == "powershell":
            return [
                "powershell", 
                "-ExecutionPolicy", "Bypass",
                "-NoProfile",
                "-Command", command
            ]
        elif shell_type == "cmd":
            return ["cmd", "/c", command]
        elif shell_type == "bash":
            return ["bash", "-c", command]
        elif shell_type == "sh":
            return ["sh", "-c", command]
        else:
            if self.is_windows:
                return [
                    "powershell", 
                    "-ExecutionPolicy", "Bypass",
                    "-Command", command
                ]
            else:
                return ["bash", "-c", command]

    def check_tool_available(self, tool_name: str) -> bool:
        """Check if a tool/command is available"""
        if self.is_windows:
            success, _, _ = self.execute(
                f"Get-Command {tool_name} -ErrorAction SilentlyContinue",
                shell_type="powershell"
            )
        else:
            success, _, _ = self.execute(
                f"which {tool_name} 2>/dev/null",
                shell_type="bash"
            )
        return success

    def get_system_info(self) -> dict:
        """Get current system information"""
        info = {
            "os": self.os_type,
            "platform": platform.platform(),
            "architecture": platform.machine(),
            "python_version": platform.python_version()
        }

        if self.is_windows:
            success, stdout, _ = self.execute(
                "$env:COMPUTERNAME",
                shell_type="powershell"
            )
            if success:
                info["hostname"] = stdout
        else:
            success, stdout, _ = self.execute(
                "hostname",
                shell_type="bash"
            )
            if success:
                info["hostname"] = stdout

        return info
