"""
Memory Manager for Deepan'Cyber-Agent
Handles conversation history, task memory, and session management
"""

import json
import uuid
from datetime import datetime
from pathlib import Path
from config.config import AgentConfig


class MemoryManager:
    """Manages agent memory across sessions"""

    def __init__(self):
        self.session_id = str(uuid.uuid4())[:8]
        self.session_start = datetime.now()
        self.conversation_history = []
        self.task_history = []
        self.current_mode = None
        self.current_plan = None
        self.build_steps = []
        self.completed_steps = []
        self.failed_steps = []
        self.session_file = (
            AgentConfig.MEMORY_DIR / 
            f"session_{self.session_id}.json"
        )
        AgentConfig.create_dirs()

    def add_message(self, role: str, content: str):
        """Add message to conversation history"""
        message = {
            "role": role,
            "content": content,
            "timestamp": datetime.now().isoformat()
        }
        self.conversation_history.append(message)
        self._save_session()

    def get_history(self, max_messages: int = 20) -> list:
        """Get recent conversation history for API"""
        recent = self.conversation_history[-max_messages:]
        return [
            {"role": m["role"], "content": m["content"]} 
            for m in recent
        ]

    def add_task(self, task: str, result: str, success: bool):
        """Add completed task to history"""
        self.task_history.append({
            "task": task,
            "result": result,
            "success": success,
            "timestamp": datetime.now().isoformat()
        })

    def set_plan(self, plan: dict):
        """Store current execution plan"""
        self.current_plan = plan
        self.build_steps = plan.get("steps", [])
        self.completed_steps = []
        self.failed_steps = []

    def mark_step_complete(self, step_index: int, result: str):
        """Mark a build step as complete"""
        if step_index < len(self.build_steps):
            step = self.build_steps[step_index].copy()
            step["result"] = result
            step["status"] = "completed"
            self.completed_steps.append(step)

    def mark_step_failed(self, step_index: int, error: str):
        """Mark a build step as failed"""
        if step_index < len(self.build_steps):
            step = self.build_steps[step_index].copy()
            step["error"] = error
            step["status"] = "failed"
            self.failed_steps.append(step)

    def get_progress(self) -> dict:
        """Get current build progress"""
        total = len(self.build_steps)
        completed = len(self.completed_steps)
        failed = len(self.failed_steps)
        return {
            "total": total,
            "completed": completed,
            "failed": failed,
            "remaining": total - completed - failed,
            "percentage": (completed / total * 100) if total > 0 else 0
        }

    def clear_conversation(self):
        """Clear conversation history"""
        self.conversation_history = []

    def _save_session(self):
        """Save session to file"""
        try:
            session_data = {
                "session_id": self.session_id,
                "start_time": self.session_start.isoformat(),
                "conversation": self.conversation_history,
                "tasks": self.task_history
            }
            with open(self.session_file, "w") as f:
                json.dump(session_data, f, indent=2)
        except Exception:
            pass  # Silent fail for memory saves

    def get_summary(self) -> str:
        """Get session summary"""
        duration = datetime.now() - self.session_start
        return (
            f"Session: {self.session_id} | "
            f"Messages: {len(self.conversation_history)} | "
            f"Tasks: {len(self.task_history)} | "
            f"Duration: {str(duration).split('.')[0]}"
        )
