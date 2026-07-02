"""
Terminal UI for Deepan'Cyber-Agent
Beautiful, responsive terminal interface
"""

import platform
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import (
    Progress, SpinnerColumn, 
    TextColumn, BarColumn, TaskProgressColumn
)
from rich.syntax import Syntax
from rich.markdown import Markdown
from rich.columns import Columns
from rich import box
from rich.text import Text
from rich.align import Align
import pyfiglet


console = Console()


class TerminalUI:
    """Handles all terminal UI rendering"""

    def __init__(self):
        self.is_windows = platform.system() == "Windows"
        self.current_mode = "plan"

    def show_banner(self):
        """Display the main banner"""
        console.clear()

        try:
            ascii_art = pyfiglet.figlet_format(
                "Deepan Cyber", 
                font="slant"
            )
        except Exception:
            ascii_art = "=== Deepan'Cyber-Agent ==="

        console.print(
            f"[bold cyan]{ascii_art}[/bold cyan]"
        )

        # Sub-banner
        sub_text = Text()
        sub_text.append("  \u2554\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2557\n", 
                        style="bold cyan")
        sub_text.append("  \u2551  ", style="bold cyan")
        sub_text.append("Deepan'Cyber-Agent", style="bold white")
        sub_text.append("  v1.0.0              \u2551\n", style="bold cyan")
        sub_text.append("  \u2551  ", style="bold cyan")
        sub_text.append("Pro Supreme Master Agent", style="bold yellow")
        sub_text.append("            \u2551\n", style="bold cyan")
        sub_text.append("  \u2551  ", style="bold cyan")
        sub_text.append("[ Offensive & Defensive ]", style="bold green")
        sub_text.append("           \u2551\n", style="bold cyan")
        sub_text.append("  \u255a\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u255d", 
                        style="bold cyan")

        console.print(sub_text)
        console.print()

        # OS Info
        os_name = platform.system()
        shell = "PowerShell" if self.is_windows else "Bash/Zsh"

        info_table = Table(show_header=False, box=box.SIMPLE)
        info_table.add_column(style="bold cyan", width=15)
        info_table.add_column(style="bold white")
        info_table.add_row("OS:", f"{os_name} {platform.release()}")
        info_table.add_row("Shell:", shell)
        info_table.add_row("Architecture:", platform.machine())
        info_table.add_row("Mode:", "PLAN MODE (default)")

        console.print(info_table)
        console.print()

    def show_help(self):
        """Display help information"""
        help_table = Table(
            title="[bold cyan]Available Commands[/bold cyan]",
            box=box.ROUNDED,
            border_style="cyan"
        )

        help_table.add_column(
            "Command", style="bold yellow", width=20
        )
        help_table.add_column(
            "Description", style="white", width=50
        )

        commands = [
            ("/plan", "Switch to PLAN mode (analysis & strategy)"),
            ("/build", "Switch to BUILD mode (auto-execution)"),
            ("/mode", "Show current mode"),
            ("/tools", "Show available security tools"),
            ("/system", "Show system security status"),
            ("/history", "Show conversation history"),
            ("/clear", "Clear the screen"),
            ("/reset", "Reset conversation memory"),
            ("/help", "Show this help menu"),
            ("/exit", "Exit the agent"),
        ]

        for cmd, desc in commands:
            help_table.add_row(cmd, desc)

        console.print(help_table)
        console.print()

        # Mode descriptions
        modes_table = Table(
            title="[bold cyan]Agent Modes[/bold cyan]",
            box=box.ROUNDED,
            border_style="cyan"
        )
        modes_table.add_column(
            "Mode", style="bold yellow", width=15
        )
        modes_table.add_column(
            "Description", style="white", width=55
        )

        modes_table.add_row(
            "\U0001F4CB PLAN Mode",
            "Analyzes tasks, creates detailed execution plans, "
            "provides strategy and recommendations"
        )
        modes_table.add_row(
            "\U0001F528 BUILD Mode",
            "Autonomously executes commands, handles errors, "
            "verifies results, and auto-fixes issues"
        )

        console.print(modes_table)
        console.print()

    def show_mode_banner(self, mode: str):
        """Show current mode banner"""
        if mode == "plan":
            console.print(
                Panel(
                    "[bold white]\U0001F4CB PLAN MODE ACTIVE[/bold white]\n"
                    "[cyan]Analyzing, strategizing, and planning...[/cyan]",
                    border_style="cyan",
                    expand=False
                )
            )
        else:
            console.print(
                Panel(
                    "[bold white]\U0001F528 BUILD MODE ACTIVE[/bold white]\n"
                    "[green]Executing, building, and deploying...[/green]",
                    border_style="green",
                    expand=False
                )
            )
        console.print()

    def show_plan(self, plan: dict):
        """Display a formatted execution plan"""
        if not plan:
            return

        # Plan header
        console.print(
            Panel(
                f"[bold cyan]\U0001F4CB EXECUTION PLAN[/bold cyan]\n\n"
                f"[bold white]Task:[/bold white] "
                f"{plan.get('task_name', 'N/A')}\n"
                f"[bold white]Category:[/bold white] "
                f"{plan.get('category', 'N/A').upper()}\n"
                f"[bold white]Complexity:[/bold white] "
                f"{plan.get('complexity', 'N/A')}\n"
                f"[bold white]Risk Level:[/bold white] "
                f"{plan.get('risk_level', 'N/A')}\n"
                f"[bold white]Est. Time:[/bold white] "
                f"{plan.get('estimated_time', 'N/A')}",
                border_style="cyan",
                title="[bold cyan]PLAN DETAILS[/bold cyan]"
            )
        )

        # Prerequisites
        prereqs = plan.get("prerequisites", [])
        if prereqs:
            console.print(
                f"[bold yellow]\U0001F4E6 Prerequisites:[/bold yellow] "
                f"{', '.join(prereqs)}"
            )
            console.print()

        # Steps
        steps = plan.get("steps", [])
        for step in steps:
            step_panel = (
                f"[bold white]{step.get('description', '')}[/bold white]\n\n"
            )

            commands = step.get("commands", [])
            if commands:
                step_panel += "[bold yellow]Commands:[/bold yellow]\n"
                for cmd in commands:
                    step_panel += f"[cyan]  $ {cmd}[/cyan]\n"
                step_panel += "\n"

            expected = step.get("expected_output", "")
            if expected:
                step_panel += (
                    f"[bold green]Expected:[/bold green] "
                    f"[white]{expected}[/white]\n"
                )

            verify = step.get("verify", "")
            if verify:
                step_panel += (
                    f"[bold blue]Verify:[/bold blue] "
                    f"[white]{verify}[/white]\n"
                )

            notes = step.get("notes", "")
            if notes:
                step_panel += (
                    f"[bold yellow]\u26a0 Notes:[/bold yellow] "
                    f"[white]{notes}[/white]"
                )

            console.print(
                Panel(
                    step_panel,
                    title=(
                        f"[bold cyan]Step "
                        f"{step.get('step_number', '?')}: "
                        f"{step.get('title', '')}[/bold cyan]"
                    ),
                    border_style="blue"
                )
            )

        # Safety notes
        safety = plan.get("safety_notes", "")
        if safety:
            console.print(
                Panel(
                    f"[bold red]{safety}[/bold red]",
                    title="[bold red]\u26a0 SAFETY NOTES[/bold red]",
                    border_style="red"
                )
            )

        console.print()

    def show_build_progress(
        self, 
        step_title: str, 
        step_num: int, 
        total: int
    ):
        """Show build progress"""
        console.print(
            f"[bold cyan]"
            f"[{step_num}/{total}] "
            f"\u2699  Executing: "
            f"[/bold cyan]"
            f"[white]{step_title}[/white]"
        )

    def show_step_result(
        self, 
        success: bool, 
        output: str, 
        error: str = None
    ):
        """Show step execution result"""
        if success:
            console.print(
                f"[bold green]  \u2713 SUCCESS[/bold green]"
            )
            if output:
                console.print(
                    Panel(
                        f"[white]{output[:500]}[/white]",
                        border_style="green",
                        title="[green]Output[/green]",
                        expand=False
                    )
                )
        else:
            console.print(
                f"[bold red]  \u2717 FAILED[/bold red]"
            )
            if error:
                console.print(
                    Panel(
                        f"[red]{error[:300]}[/red]",
                        border_style="red",
                        title="[red]Error[/red]",
                        expand=False
                    )
                )

    def show_build_summary(self, results: dict):
        """Show build execution summary"""
        completed = results.get("steps_completed", [])
        failed = results.get("steps_failed", [])
        total = len(completed) + len(failed)

        status_color = "green" if results.get("success") else "red"
        status_text = "\u2713 SUCCESS" if results.get("success") else "\u2717 PARTIAL/FAILED"

        console.print(
            Panel(
                f"[bold {status_color}]{status_text}[/bold {status_color}]\n\n"
                f"[bold white]Total Steps:[/bold white] {total}\n"
                f"[bold green]Completed:[/bold green] {len(completed)}\n"
                f"[bold red]Failed:[/bold red] {len(failed)}",
                title="[bold cyan]BUILD SUMMARY[/bold cyan]",
                border_style=status_color
            )
        )

    def show_system_status(self, status: dict):
        """Display system security status"""
        table = Table(
            title="[bold cyan]System Security Status[/bold cyan]",
            box=box.ROUNDED,
            border_style="cyan"
        )

        table.add_column("Metric", style="bold yellow")
        table.add_column("Value", style="white")
        table.add_column("Status", style="bold")

        # CPU
        cpu = status.get("cpu_percent", 0)
        cpu_status = "OK" if cpu < 80 else "HIGH"
        cpu_style = "green" if cpu < 80 else "red"
        table.add_row(
            "CPU Usage", 
            f"{cpu}%", 
            f"[{cpu_style}]{cpu_status}[/{cpu_style}]"
        )

        # Memory
        mem = status.get("memory", {})
        mem_pct = mem.get("percent", 0)
        mem_status = "OK" if mem_pct < 85 else "HIGH"
        mem_style = "green" if mem_pct < 85 else "red"
        table.add_row(
            "Memory Usage",
            f"{mem_pct}%",
            f"[{mem_style}]{mem_status}[/{mem_style}]"
        )

        # Connections
        conns = status.get("network_connections", 0)
        table.add_row(
            "Network Connections",
            str(conns),
            "[cyan]INFO[/cyan]"
        )

        # Processes
        procs = status.get("running_processes", 0)
        table.add_row(
            "Running Processes",
            str(procs),
            "[cyan]INFO[/cyan]"
        )

        console.print(table)
        console.print()

    def show_tools_status(self, available: list, unavailable: list):
        """Show tool availability status"""
        table = Table(
            title="[bold cyan]Security Tools Status[/bold cyan]",
            box=box.ROUNDED,
            border_style="cyan"
        )

        table.add_column("Tool", style="bold white", width=20)
        table.add_column("Status", style="bold", width=15)

        for tool in available:
            table.add_row(tool, "[bold green]\u2713 Available[/bold green]")

        for tool in unavailable:
            table.add_row(tool, "[bold red]\u2717 Not Found[/bold red]")

        console.print(table)
        console.print()

    def get_prompt(self, mode: str, session_id: str) -> str:
        """Get the input prompt string"""
        mode_symbol = "\U0001F4CB" if mode == "plan" else "\U0001F528"
        mode_name = "PLAN" if mode == "plan" else "BUILD"
        return f"{mode_symbol} [{mode_name}]({session_id}) \u276f "

    def show_response(self, response: str, mode: str):
        """Display agent response"""
        mode_color = "cyan" if mode == "plan" else "green"
        mode_name = "PLAN" if mode == "plan" else "BUILD"

        # Try to render as markdown
        try:
            md = Markdown(response)
            console.print(
                Panel(
                    md,
                    title=(
                        f"[bold {mode_color}]"
                        f"\U0001F916 {mode_name} RESPONSE"
                        f"[/bold {mode_color}]"
                    ),
                    border_style=mode_color
                )
            )
        except Exception:
            console.print(
                Panel(
                    response,
                    title=(
                        f"[bold {mode_color}]"
                        f"\U0001F916 {mode_name} RESPONSE"
                        f"[/bold {mode_color}]"
                    ),
                    border_style=mode_color
                )
            )

        console.print()

    def show_error(self, error: str):
        """Display error message"""
        console.print(
            Panel(
                f"[bold red]{error}[/bold red]",
                title="[bold red]ERROR[/bold red]",
                border_style="red"
            )
        )

    def show_success(self, message: str):
        """Display success message"""
        console.print(f"[bold green]\u2713 {message}[/bold green]")

    def show_info(self, message: str):
        """Display info message"""
        console.print(f"[bold cyan]\u2139 {message}[/bold cyan]")

    def show_warning(self, message: str):
        """Display warning message"""
        console.print(f"[bold yellow]\u26a0 {message}[/bold yellow]")

    def show_thinking(self):
        """Show thinking indicator"""
        console.print("[bold cyan]\U0001F9E0 Agent thinking...[/bold cyan]")

    def show_executing(self):
        """Show executing indicator"""
        console.print("[bold green]\u2699  Agent executing...[/bold green]")
