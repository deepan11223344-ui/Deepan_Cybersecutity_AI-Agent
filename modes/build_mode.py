"""
Build Mode for Deepan'Cyber-Agent
Executes planned tasks automatically with error handling
"""

import json
import time
import platform
from groq import Groq
from rich.console import Console
from rich.progress import (
    Progress, SpinnerColumn, 
    TextColumn, BarColumn, TaskProgressColumn
)
from config.config import AgentConfig
from memory.memory_manager import MemoryManager
from tools.executor import CommandExecutor


console = Console()


class BuildMode:
    """
    Build Mode: Executes tasks automatically
    Plans, executes, verifies, and fixes errors autonomously
    """

    def __init__(self, memory: MemoryManager):
        self.memory = memory
        self.client = Groq(api_key=AgentConfig.GROQ_API_KEY)
        self.executor = CommandExecutor()
        self.is_windows = platform.system() == "Windows"
        self.os_name = platform.system()
        self.max_retries = AgentConfig.MAX_RETRIES

    def get_system_prompt(self) -> str:
        """Get system prompt for build mode"""
        shell_type = "PowerShell" if self.is_windows else "Bash"

        return f"""You are {AgentConfig.AGENT_NAME} operating in BUILD MODE.
Role: {AgentConfig.AGENT_ROLE} - Autonomous Execution Engine

Operating System: {self.os_name}
Primary Shell: {shell_type}

In BUILD MODE you:
1. Execute commands directly and autonomously
2. Handle errors and retry with fixes automatically
3. Verify each step before proceeding
4. Report results clearly and precisely
5. Adapt commands based on actual system state

EXECUTION RULES:
- Always verify prerequisites before executing
- Handle errors gracefully with automatic fixes
- Use OS-appropriate commands for {self.os_name}
- Report success/failure for each step
- If a command fails, analyze the error and provide a fix

When asked to execute, respond with:
```json
{{
  "action": "execute",
  "commands": ["command1", "command2"],
  "explanation": "What these commands do",
  "verify_command": "command to verify success",
  "rollback_command": "command to undo if needed"
}}
```
For analysis/results, respond with:

```json
{{
  "action": "report",
  "status": "success/failure/partial",
  "findings": "What was found/done",
  "next_action": "What to do next"
}}
```
Be decisive, efficient, and thorough.
Always prioritize system safety and authorization."""

    def execute_task(self, task: str, plan: dict = None) -> dict:
        """
        Execute a task autonomously

        Args:
            task: Task description
            plan: Optional pre-created plan

        Returns:
            dict with execution results
        """
        results = {
            "task": task,
            "success": False,
            "steps_completed": [],
            "steps_failed": [],
            "output": "",
            "errors": []
        }

        if plan and plan.get("steps"):
            # Execute from plan
            results = self._execute_from_plan(plan, results)
        else:
            # Generate and execute
            results = self._generate_and_execute(task, results)

        return results

    def _execute_from_plan(
        self, 
        plan: dict, 
        results: dict
    ) -> dict:
        """Execute steps from a pre-created plan"""
        steps = plan.get("steps", [])

        for i, step in enumerate(steps):
            step_result = self._execute_step(step, i)

            if step_result["success"]:
                results["steps_completed"].append({
                    "step": i + 1,
                    "title": step.get("title", f"Step {i+1}"),
                    "output": step_result["output"]
                })
                self.memory.mark_step_complete(
                    i, step_result["output"]
                )
            else:
                # Try to fix the error
                fixed = self._attempt_fix(
                    step, step_result["error"], i
                )

                if fixed["success"]:
                    results["steps_completed"].append({
                        "step": i + 1,
                        "title": step.get("title", f"Step {i+1}"),
                        "output": fixed["output"],
                        "note": "Fixed automatically"
                    })
                else:
                    results["steps_failed"].append({
                        "step": i + 1,
                        "title": step.get("title", f"Step {i+1}"),
                        "error": step_result["error"]
                    })
                    results["errors"].append(step_result["error"])
                    self.memory.mark_step_failed(
                        i, step_result["error"]
                    )

        total = len(steps)
        completed = len(results["steps_completed"])
        results["success"] = completed == total
        results["output"] = (
            f"Completed {completed}/{total} steps successfully"
        )

        return results

    def _execute_step(self, step: dict, index: int) -> dict:
        """Execute a single plan step"""
        commands = step.get("commands", [])

        if not commands:
            return {
                "success": True,
                "output": "No commands to execute",
                "error": None
            }

        all_output = []

        for command in commands:
            if not command.strip():
                continue

            shell_type = (
                "powershell" if self.is_windows else "bash"
            )

            success, stdout, stderr = self.executor.execute(
                command, 
                shell_type=shell_type
            )

            if success:
                all_output.append(stdout)
            else:
                return {
                    "success": False,
                    "output": "\n".join(all_output),
                    "error": stderr or f"Command failed: {command}"
                }

        return {
            "success": True,
            "output": "\n".join(filter(None, all_output)),
            "error": None
        }

    def _attempt_fix(
        self, 
        step: dict, 
        error: str, 
        step_index: int
    ) -> dict:
        """Attempt to fix a failed step using AI"""

        fix_prompt = f"""A command failed during execution.
Failed Step: {step.get('title', f'Step {step_index + 1}')}
Commands attempted: {step.get('commands', [])}
Error received: {error}
OS: {self.os_name}

Provide a fix in JSON format:

```json
{{
  "fixed_commands": ["fixed_command1"],
  "explanation": "What was wrong and how it's fixed"
}}
```"""

        try:
            response = self.client.chat.completions.create(
                model=AgentConfig.MODEL_NAME,
                messages=[
                    {
                        "role": "system", 
                        "content": self.get_system_prompt()
                    },
                    {
                        "role": "user", 
                        "content": fix_prompt
                    }
                ],
                max_tokens=2048,
                temperature=0.3
            )

            fix_response = response.choices[0].message.content

            # Extract fixed commands
            import re
            json_pattern = r'```json\s*([\s\S]*?)\s*```'
            matches = re.findall(json_pattern, fix_response)

            if matches:
                fix_data = json.loads(matches[0])
                fixed_commands = fix_data.get("fixed_commands", [])

                # Execute fixed commands
                for cmd in fixed_commands:
                    shell_type = (
                        "powershell" if self.is_windows else "bash"
                    )
                    success, stdout, stderr = self.executor.execute(
                        cmd, shell_type=shell_type
                    )

                    if success:
                        return {
                            "success": True,
                            "output": stdout,
                            "fix_explanation": fix_data.get(
                                "explanation", ""
                            )
                        }
                    else:
                        return {
                            "success": False,
                            "output": "",
                            "error": stderr
                        }

        except Exception as e:
            pass

        return {
            "success": False,
            "output": "",
            "error": f"Could not fix: {error}"
        }

    def _generate_and_execute(
        self, 
        task: str, 
        results: dict
    ) -> dict:
        """Generate commands from AI and execute them"""

        self.memory.add_message("user", f"BUILD MODE - Execute: {task}")

        messages = [
            {
                "role": "system", 
                "content": self.get_system_prompt()
            }
        ] + self.memory.get_history(max_messages=8)

        try:
            response = self.client.chat.completions.create(
                model=AgentConfig.MODEL_NAME,
                messages=messages,
                max_tokens=4096,
                temperature=0.3
            )

            ai_response = response.choices[0].message.content
            self.memory.add_message("assistant", ai_response)

            # Extract and execute commands
            import re
            json_pattern = r'```json\s*([\s\S]*?)\s*```'
            matches = re.findall(json_pattern, ai_response)

            executed_any = False

            for match in matches:
                try:
                    action_data = json.loads(match)
                    action = action_data.get("action", "")

                    if action == "execute":
                        commands = action_data.get("commands", [])

                        for cmd in commands:
                            shell_type = (
                                "powershell" if self.is_windows 
                                else "bash"
                            )
                            success, stdout, stderr = (
                                self.executor.execute(
                                    cmd, shell_type=shell_type
                                )
                            )

                            if success:
                                results["steps_completed"].append({
                                    "command": cmd,
                                    "output": stdout
                                })
                            else:
                                results["steps_failed"].append({
                                    "command": cmd,
                                    "error": stderr
                                })

                        executed_any = True

                except json.JSONDecodeError:
                    pass

            results["success"] = (
                len(results["steps_failed"]) == 0 and executed_any
            )
            results["output"] = ai_response

        except Exception as e:
            results["error"] = str(e)
            results["output"] = f"Build error: {str(e)}"

        return results

    def get_ai_analysis(self, prompt: str) -> str:
        """Get AI analysis for any query in build mode"""
        self.memory.add_message("user", prompt)

        messages = [
            {
                "role": "system", 
                "content": self.get_system_prompt()
            }
        ] + self.memory.get_history(max_messages=10)

        try:
            response = self.client.chat.completions.create(
                model=AgentConfig.MODEL_NAME,
                messages=messages,
                max_tokens=AgentConfig.MAX_TOKENS,
                temperature=AgentConfig.TEMPERATURE
            )

            ai_response = response.choices[0].message.content
            self.memory.add_message("assistant", ai_response)
            return ai_response

        except Exception as e:
            return f"Analysis error: {str(e)}"
