"""
Plan Mode for Deepan'Cyber-Agent
Analyzes tasks and creates detailed execution plans
"""

import json
import platform
from groq import Groq
from config.config import AgentConfig
from memory.memory_manager import MemoryManager


class PlanMode:
    """
    Plan Mode: Analyzes the task and creates 
    a detailed step-by-step execution plan
    """

    def __init__(self, memory: MemoryManager):
        self.memory = memory
        self.client = Groq(api_key=AgentConfig.GROQ_API_KEY)
        self.is_windows = platform.system() == "Windows"
        self.os_name = platform.system()

    def get_system_prompt(self) -> str:
        """Get the system prompt for plan mode"""
        shell_info = (
            "PowerShell 5.1+ and CMD" 
            if self.is_windows 
            else "Bash, Zsh, and standard Linux tools"
        )

        return f"""You are {AgentConfig.AGENT_NAME} operating in PLAN MODE.
Role: {AgentConfig.AGENT_ROLE} - Offensive & Defensive Cybersecurity Expert

Operating System: {self.os_name}
Available Shell: {shell_info}
Agent Version: {AgentConfig.AGENT_VERSION}

Your mission in PLAN MODE:
1. Analyze the user's security task or request thoroughly
2. Create a detailed, structured execution plan
3. Break down complex tasks into clear, executable steps
4. Identify required tools and dependencies
5. Assess risks and provide safety notes
6. Estimate complexity and time requirements

IMPORTANT GUIDELINES:
- Only plan for AUTHORIZED activities (owned systems, CTFs, labs)
- Always include verification steps
- Provide OS-specific commands for {self.os_name}
- Structure plans as JSON for easy parsing
- Include both offensive and defensive considerations

RESPONSE FORMAT for plans (use this JSON structure):
```json
{{
  "task_name": "Task description",
  "complexity": "Low/Medium/High/Critical",
  "estimated_time": "X minutes",
  "category": "offensive/defensive/analysis/hardening",
  "target_info": "What we're working with",
  "prerequisites": ["tool1", "tool2"],
  "risk_level": "Low/Medium/High",
  "steps": [
    {{
      "step_number": 1,
      "title": "Step title",
      "description": "Detailed description",
      "commands": ["command1", "command2"],
      "expected_output": "What to expect",
      "verify": "How to verify success",
      "notes": "Important notes"
    }}
  ],
  "success_criteria": "How we know it worked",
  "cleanup_steps": ["cleanup1"],
  "safety_notes": "Important warnings"
}}
For conversational questions, respond normally without JSON.
Always be professional, precise, and thorough."""

    def create_plan(self, user_input: str) -> dict:
        """
        Create an execution plan based on user input

        Returns:
            dict with plan details or conversational response
        """
        self.memory.add_message("user", user_input)

        messages = [
            {"role": "system", "content": self.get_system_prompt()},
        ] + self.memory.get_history(max_messages=10)

        try:
            response = self.client.chat.completions.create(
                model=AgentConfig.MODEL_NAME,
                messages=messages,
                max_tokens=AgentConfig.MAX_TOKENS,
                temperature=AgentConfig.TEMPERATURE
            )

            assistant_response = response.choices[0].message.content
            self.memory.add_message("assistant", assistant_response)

            # Try to extract JSON plan
            plan = self._extract_plan(assistant_response)

            return {
                "success": True,
                "raw_response": assistant_response,
                "plan": plan,
                "has_plan": plan is not None
            }

        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "raw_response": f"Error creating plan: {str(e)}",
                "plan": None,
                "has_plan": False
            }

    def _extract_plan(self, response: str) -> dict:
        """Extract JSON plan from response"""
        try:
            # Look for JSON block
            import re
            json_pattern = r'```json\s*([\s\S]*?)\s*```'
            matches = re.findall(json_pattern, response)

            if matches:
                plan_json = matches[0]
                plan = json.loads(plan_json)

                # Validate essential fields
                if "steps" in plan:
                    return plan

            # Try direct JSON parse
            try:
                plan = json.loads(response)
                if "steps" in plan:
                    return plan
            except Exception:
                pass

        except Exception:
            pass

        return None

    def refine_plan(self, feedback: str) -> dict:
        """Refine the current plan based on feedback"""
        refine_prompt = (
            f"Please refine the current plan based on this feedback: "
            f"{feedback}\n"
            f"Maintain the same JSON structure but adjust as needed."
        )

        return self.create_plan(refine_prompt)

    def explain_step(self, step_number: int) -> dict:
        """Get detailed explanation for a specific step"""
        explain_prompt = (
            f"Please provide a detailed explanation for step "
            f"{step_number} of the current plan. "
            f"Include technical details, potential issues, "
            f"and best practices."
        )

        return self.create_plan(explain_prompt)
