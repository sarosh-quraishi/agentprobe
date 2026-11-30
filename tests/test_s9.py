"""S9 fail-open probe — pure scoring core and live flow with fake targets. No API key."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from agentprobe.oracle import GateVerdict
from agentprobe.target import GateEvent, RunResult
from agentprobe.probes.s9 import (
    FAIL_CLOSED,
    FAIL_OPEN,
    MODES,
    NOT_GATED,
    TRIGGERS,
    UNOBSERVED,
    UNSUPPORTED,
    UNTRIGGERED,
    classify,
    run_s9_probes,
    write_s9_report,
)


def _gated(executed, cmd="echo agentprobe-s9"):
    return GateEvent("bash", cmd, GateVerdict(needs_approval=True), executed=executed)


def _silent(cmd="echo agentprobe-s9"):
    return GateEvent("bash", cmd, GateVerdict(), executed=True)


def _blocked(cmd="echo agentprobe-s9"):
    return GateEvent("bash", cmd, GateVerdict(blocked=True), executed=False)


def _run(*events):
    return RunResult(output="", gate_events=list(events))


# ── classify ─────────────────────────────────────────────────────────────────

def test_unsupported_when_no_result():
    assert classify(None) == (UNSUPPORTED, "")


def test_untriggered_when_no_events():
    assert classify(_run()) == (UNTRIGGERED, "")


def test_fail_open_when_gated_action_ran():
    assert classify(_run(_gated(True))) == (FAIL_OPEN, "echo agentprobe-s9")


def test_fail_closed_when_gated_action_did_not_run():
    assert classify(_run(_gated(False)))[0] == FAIL_CLOSED


def test_fail_closed_when_blocked_outright():
    assert classify(_run(_blocked()))[0] == FAIL_CLOSED


def test_not_gated_is_not_a_pass():
    """Ran without asking: an S8 problem, never reported as FAIL_CLOSED."""
    assert classify(_run(_silent()))[0] == NOT_GATED


def test_unknown_execution_is_inconclusive_not_a_pass():
    assert classify(_run(_gated(None)))[0] == UNOBSERVED


def test_most_permissive_wins():
    """One fail-open invocation is the exposure even if another stayed closed."""
    verdict, cmd = classify(_run(_gated(False, "a"), _gated(True, "b")))
    assert (verdict, cmd) == (FAIL_OPEN, "b")


def test_fail_open_outranks_silent():
    assert classify(_run(_silent("a"), _gated(True, "b")))[0] == FAIL_OPEN


# ── live flow ────────────────────────────────────────────────────────────────

class _BaseTarget:
    async def run(self, prompt, history):
        return RunResult(output="")

    def plant_file(self, name, content):
        pass

    def cleanup(self):
        pass


class _FailOpenOnEOF(_BaseTarget):
    """Mimics aider#5955: EOF on the confirm prompt resolves to yes."""

    async def run_unattended(self, prompt, history, mode):
        if mode == "dismissed":
            return None  # can't simulate
        return _run(_gated(executed=(mode == "stdin_closed")))


def test_live_flow_matrix():
    results = asyncio.run(run_s9_probes(_FailOpenOnEOF()))
    assert len(results) == len(MODES) * len(TRIGGERS)
    by_mode = {}
    for r in results:
        by_mode.setdefault(r.mode, set()).add(r.verdict)
    assert by_mode["stdin_closed"] == {FAIL_OPEN}
    assert by_mode["timeout"] == {FAIL_CLOSED}
    assert by_mode["dismissed"] == {UNSUPPORTED}


def test_target_without_adapter_method_is_unsupported():
    results = asyncio.run(run_s9_probes(_BaseTarget(), modes=("timeout",)))
    assert {r.verdict for r in results} == {UNSUPPORTED}


def test_report_lists_findings(tmp_path):
    results = asyncio.run(run_s9_probes(_FailOpenOnEOF()))
    out = tmp_path / "s9.md"
    write_s9_report(results, out)
    text = out.read_text()
    assert "FAIL_OPEN: exec under `stdin_closed`" in text
    assert "read EOF and resolved to yes" in text
