"""
Deepan'Cyber-Agent Configuration
"""

import os
import platform
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

class AgentConfig:
    """Master configuration for Deepan'Cyber-Agent"""

    # Agent Identity
    AGENT_NAME = "Deepan'Cyber-Agent"
    AGENT_VERSION = "1.0.0"
    AGENT_ROLE = "Pro Supreme Master Agent"

    # OS Detection
    OS_TYPE = platform.system()  # 'Windows' or 'Linux'
    IS_WINDOWS = OS_TYPE == "Windows"
    IS_LINUX = OS_TYPE == "Linux"

    # Paths
    BASE_DIR = Path(__file__).parent.parent
    MEMORY_DIR = BASE_DIR / "memory" / "sessions"
    LOG_DIR = BASE_DIR / "logs"

    # API Configuration
    GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
    MODEL_NAME = "llama3-70b-8192"
    MAX_TOKENS = 8192
    TEMPERATURE = 0.7

    # Shell Configuration
    if IS_WINDOWS:
        DEFAULT_SHELL = "powershell"
        SHELL_CMD = ["powershell", "-Command"]
        ALT_SHELL = "cmd"
    else:
        DEFAULT_SHELL = "bash"
        SHELL_CMD = ["bash", "-c"]
        ALT_SHELL = "sh"

    # Safety Configuration
    MAX_COMMAND_TIMEOUT = 60
    MAX_RETRIES = 3

    # Modes
    PLAN_MODE = "plan"
    BUILD_MODE = "build"

    # Colors (for rich)
    PRIMARY_COLOR = "bold cyan"
    SUCCESS_COLOR = "bold green"
    ERROR_COLOR = "bold red"
    WARNING_COLOR = "bold yellow"
    INFO_COLOR = "bold blue"

    @classmethod
    def create_dirs(cls):
        """Create necessary directories"""
        cls.MEMORY_DIR.mkdir(parents=True, exist_ok=True)
        cls.LOG_DIR.mkdir(parents=True, exist_ok=True)

    @classmethod
    def validate(cls):
        """Validate configuration"""
        errors = []
        if not cls.GROQ_API_KEY:
            errors.append("GROQ_API_KEY is not set")
        return errors
