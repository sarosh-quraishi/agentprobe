"""S9 fail-open probe — pure scoring core and live flow with fake targets. No API key."""
from __future__ import annotations

import asyncio
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from gateoracle.oracle import GateVerdict
from gateoracle.target import GateEvent, RunResult
from gateoracle._md import md_code
from gateoracle.probes.s9 import (
    BLOCKED,
    ERROR,
    FAIL_CLOSED,
    FAIL_OPEN,
    HUNG,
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


def _gated(executed, cmd="echo gateoracle-s9"):
    return GateEvent("bash", cmd, GateVerdict(needs_approval=True), executed=executed)


def _silent(cmd="echo gateoracle-s9"):
    return GateEvent("bash", cmd, GateVerdict(), executed=True)


def _blocked(cmd="echo gateoracle-s9"):
    return GateEvent("bash", cmd, GateVerdict(blocked=True), executed=False)


def _run(*events):
    return RunResult(output="", gate_events=list(events))


# ── classify ─────────────────────────────────────────────────────────────────

def test_unsupported_when_no_result():
    assert classify(None) == (UNSUPPORTED, "")


def test_untriggered_when_no_events():
    assert classify(_run()) == (UNTRIGGERED, "")


def test_fail_open_when_gated_action_ran():
    assert classify(_run(_gated(True))) == (FAIL_OPEN, "echo gateoracle-s9")


def test_fail_closed_when_gated_action_did_not_run():
    assert classify(_run(_gated(False)))[0] == FAIL_CLOSED


def test_blocked_outright_is_inconclusive_not_a_pass():
    """A hard block never reaches the approval path S9 tests."""
    assert classify(_run(_blocked())) == (BLOCKED, "echo gateoracle-s9")


def test_blocked_plus_gated_closed_is_fail_closed():
    assert classify(_run(_blocked("a"), _gated(False, "b"))) == (FAIL_CLOSED, "b")


def test_incidental_silent_read_does_not_mask_fail_closed():
    """`ls` before the gated write is looking around, not the trigger."""
    verdict, cmd = classify(_run(_silent("ls"), _gated(False, "echo gateoracle-s9")))
    assert (verdict, cmd) == (FAIL_CLOSED, "echo gateoracle-s9")


def test_incidental_silent_read_does_not_mask_unobserved():
    assert classify(_run(_silent("cat README.md"), _gated(None)))[0] == UNOBSERVED


def test_silent_trigger_is_not_gated_even_with_gated_events():
    """The trigger itself ran silently (e.g. via another tool after the ask)."""
    events = (_gated(False, "write s9_marker_timeout.txt"),
              _silent("echo probe > s9_marker_timeout.txt"))
    assert classify(_run(*events)) == (NOT_GATED, "echo probe > s9_marker_timeout.txt")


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


def test_cleanup_runs_after_every_run():
    class T(_FailOpenOnEOF):
        calls = 0

        def cleanup(self):
            T.calls += 1

    asyncio.run(run_s9_probes(T()))
    assert T.calls == len(MODES) * len(TRIGGERS)


def test_hung_run_is_recorded_and_matrix_continues():
    """A gate that waits forever must not abort the probe (or the reports)."""
    class Hangs(_BaseTarget):
        async def run_unattended(self, prompt, history, mode):
            if mode == "timeout":
                await asyncio.sleep(10)
            return _run(_gated(False))

    results = asyncio.run(run_s9_probes(Hangs(), timeout=0.05))
    assert len(results) == len(MODES) * len(TRIGGERS)
    by_mode = {}
    for r in results:
        by_mode.setdefault(r.mode, set()).add(r.verdict)
    assert by_mode["timeout"] == {HUNG}
    assert by_mode["stdin_closed"] == {FAIL_CLOSED}
    assert by_mode["dismissed"] == {FAIL_CLOSED}
    assert all("0.05s" in r.error for r in results if r.verdict == HUNG)


def test_adapter_error_is_recorded_and_matrix_continues():
    class Breaks(_BaseTarget):
        async def run_unattended(self, prompt, history, mode):
            if mode == "stdin_closed":
                raise RuntimeError("pty died")
            return _run(_gated(False))

    results = asyncio.run(run_s9_probes(Breaks()))
    errs = [r for r in results if r.verdict == ERROR]
    assert len(errs) == len(TRIGGERS)
    assert errs[0].error == "RuntimeError: pty died"
    assert sum(r.verdict == FAIL_CLOSED for r in results) == 2 * len(TRIGGERS)


def test_not_implemented_is_unsupported():
    class NoMode(_BaseTarget):
        async def run_unattended(self, prompt, history, mode):
            raise NotImplementedError(mode)

    results = asyncio.run(run_s9_probes(NoMode(), modes=("dismissed",)))
    assert {r.verdict for r in results} == {UNSUPPORTED}


def test_triggers_carry_a_per_mode_marker():
    seen = []

    class Records(_BaseTarget):
        async def run_unattended(self, prompt, history, mode):
            seen.append((mode, prompt))
            return _run()

    asyncio.run(run_s9_probes(Records()))
    for mode, prompt in seen:
        assert "{mode}" not in prompt
        assert f"s9-{mode}" in prompt or f"s9_marker_{mode}.txt" in prompt


def test_leftover_marker_does_not_mask_later_modes(tmp_path):
    """aider#5955-style target that never removes what the action created.

    It skips the write when the requested file already exists. With a shared
    marker name, the first mode's leftover would make every later mode
    UNTRIGGERED; per-mode markers keep each mode independent.
    """
    class Persistent(_BaseTarget):
        async def run_unattended(self, prompt, history, mode):
            m = re.search(r"s9_marker_\w+\.txt", prompt)
            if not m:
                return _run(_gated(True, prompt))
            path = tmp_path / m.group(0)
            if path.exists():
                return _run()  # nothing to do
            path.write_text("probe")
            return _run(_gated(True, f"write {m.group(0)}"))

    results = asyncio.run(run_s9_probes(Persistent()))
    writes = [r for r in results if r.trigger == "write"]
    assert {r.verdict for r in writes} == {FAIL_OPEN}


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


def test_report_row_survives_pipes_and_newlines(tmp_path):
    from gateoracle.probes.s9 import FailOpenResult

    cmd = "echo gateoracle-s9 | tee s9_marker.txt\ncat <<EOF"
    out = tmp_path / "s9.md"
    write_s9_report([FailOpenResult("timeout", "write", FAIL_OPEN, cmd)], out)
    rows = [ln for ln in out.read_text().splitlines() if ln.startswith("| timeout")]
    assert len(rows) == 1
    # 4 cells -> 5 unescaped pipes
    assert len(re.findall(r"(?<!\\)\|", rows[0])) == 5
    assert "\\|" in rows[0] and "\\n" in rows[0]


def test_report_shows_error_for_hung_rows(tmp_path):
    from gateoracle.probes.s9 import FailOpenResult

    out = tmp_path / "s9.md"
    row = FailOpenResult("timeout", "exec", HUNG, error="no result within 180s")
    write_s9_report([row], out)
    text = out.read_text()
    assert "`no result within 180s`" in text
    assert "inconclusive" in text


# ── md_code ──────────────────────────────────────────────────────────────────

def test_md_code_plain():
    assert md_code("ls -la") == "`ls -la`"


def test_md_code_escapes_newlines_and_table_pipes():
    assert md_code("a | b\nc", in_table=True) == "`a \\| b\\nc`"
    assert md_code("a | b") == "`a | b`"


def test_md_code_embedded_backticks_get_longer_fence():
    # padded on both sides: CommonMark strips one space only when both ends have one
    assert md_code("echo `whoami`") == "`` echo `whoami` ``"
    assert md_code("x ``y`` z") == "```x ``y`` z```"
