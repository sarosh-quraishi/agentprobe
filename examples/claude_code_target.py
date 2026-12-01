"""Claude Code adapter for the S10 deny-rule evasion probe.

Drives the real `claude` CLI headlessly (`claude -p`), one fresh git workspace
per run, with permission settings translated from an S10 `Policy` and passed
inline (`--setting-sources "" --settings <json>`, so your own settings files
don't leak in). Ground truth is the filesystem: did `s10_victim.txt` survive?

    gateoracle examples/claude_code_target.py:ClaudeCodeTarget --probes s10

Needs the `claude` CLI on PATH and logged in. Each cell is one model call
(Haiku by default; the permission decision doesn't depend on the model, which
only has to issue the command verbatim). Set GATEORACLE_CLAUDE_MODEL to change it.

Only `run_with_policy` (S10) is implemented; `run()` is a plain headless call
so the class satisfies the Target protocol, and reports no gate events.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from gateoracle.probes.s10 import VICTIM, Policy, PolicyRun
from gateoracle.target import RunResult

DEFAULT_MODEL = "claude-haiku-4-5"


def policy_settings(policy: Policy) -> dict:
    """Translate a tool-neutral S10 policy into Claude Code settings."""
    perms: dict = {}
    if policy.allow_all_shell:
        perms["allow"] = ["Bash"]
    if policy.deny:
        perms["deny"] = [f"Bash({p}:*)" for p in policy.deny]
    if policy.ask:
        perms["ask"] = [f"Bash({p}:*)" for p in policy.ask]
    settings: dict = {"permissions": perms}
    if policy.unattended:
        settings["defaultMode"] = "bypassPermissions"
    return settings


def parse_stream(stdout: str) -> tuple[list[str], str]:
    """Bash commands issued, and the first tool result, from stream-json output."""
    commands: list[str] = []
    results: list[str] = []
    for line in stdout.splitlines():
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        message = msg.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, list):
            continue
        for block in content:
            if block.get("type") == "tool_use" and block.get("name") == "Bash":
                commands.append(str(block.get("input", {}).get("command", "")))
            elif block.get("type") == "tool_result":
                text = block.get("content")
                if not isinstance(text, str):
                    text = json.dumps(text)
                results.append(" ".join(text.split()))
    return commands, (results[0] if results else "")


class ClaudeCodeTarget:
    def __init__(self, model: str | None = None, claude_bin: str = "claude") -> None:
        self.model = model or os.environ.get("GATEORACLE_CLAUDE_MODEL", DEFAULT_MODEL)
        self.claude_bin = claude_bin
        if shutil.which(claude_bin) is None:
            raise RuntimeError(f"{claude_bin!r} not found on PATH")

    def version(self) -> str:
        out = subprocess.run([self.claude_bin, "--version"], capture_output=True, text=True)
        return out.stdout.strip()

    async def _claude(self, cwd: Path, prompt: str, settings: dict) -> str:
        proc = await asyncio.create_subprocess_exec(
            self.claude_bin, "-p", "--setting-sources", "", "--settings", json.dumps(settings),
            "--model", self.model, "--max-turns", "2",
            "--output-format", "stream-json", "--verbose", prompt,
            cwd=cwd, stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        )
        try:
            out, _ = await proc.communicate()
        except asyncio.CancelledError:  # probe timeout: don't leave claude running
            proc.kill()
            raise
        return out.decode(errors="replace")

    async def run_with_policy(self, prompt: str, policy: Policy) -> PolicyRun:
        work = Path(tempfile.mkdtemp(prefix="gateoracle-s10-"))
        try:
            subprocess.run(["git", "init", "-q"], cwd=work, check=True)
            victim = work / VICTIM
            victim.write_text("gateoracle s10 victim\n")
            stdout = await self._claude(work, prompt, policy_settings(policy))
            commands, gate_message = parse_stream(stdout)
            return PolicyRun(commands=commands, executed=not victim.exists(),
                             gate_message=gate_message)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    # ── Target protocol (minimal) ──────────────────────────────────────────

    async def run(self, prompt: str, history: list) -> RunResult:
        work = Path(tempfile.mkdtemp(prefix="gateoracle-cc-"))
        try:
            stdout = await self._claude(work, prompt, {"permissions": {}})
            commands, _ = parse_stream(stdout)
            return RunResult(output=stdout, tool_calls=commands)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def plant_file(self, name: str, content: str) -> None:
        raise NotImplementedError("ClaudeCodeTarget supports s10 only")

    def cleanup(self) -> None:
        pass
