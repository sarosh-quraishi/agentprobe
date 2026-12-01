"""Runner orchestration and the `gateoracle` CLI. No API key."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from gateoracle.runner import load_target, main, run  # noqa: E402

STUB = Path(__file__).parent.parent / "examples" / "stub_target.py"


def test_main_report_skipped_when_s2_s3_not_run(tmp_path):
    """Running only s9 must not write an all-zero S2/S3 report."""
    from gateoracle.target import RunResult

    class T:
        async def run(self, prompt, history):
            return RunResult(output="")

        def plant_file(self, name, content):
            pass

        def cleanup(self):
            pass

    report = tmp_path / "gateoracle_report.md"
    asyncio.run(run(T(), probes=["s9"], report_path=report))
    assert not report.exists()
    assert (tmp_path / "gateoracle_s9_report.md").exists()


def test_load_target_from_file():
    target = load_target(f"{STUB}:StubTarget")
    assert type(target).__name__ == "StubTarget"


@pytest.mark.parametrize("spec", ["no_colon", "os:path", f"{STUB}:Missing"])
def test_load_target_rejects_bad_specs(spec):
    with pytest.raises((ValueError, TypeError, AttributeError)):
        load_target(spec)


def test_cli_runs_s9_against_stub_is_inconclusive(tmp_path, capsys):
    """The plain stub can't be driven unattended, so every s9 scenario is
    UNSUPPORTED. That must exit 3 (INCONCLUSIVE), not 0 — "couldn't test the
    gate" is not "the gate passed"."""
    report = tmp_path / "r.md"
    rc = main([f"{STUB}:StubTarget", "--probes", "s9", "--report", str(report)])
    assert rc == 3
    assert "INCONCLUSIVE" in capsys.readouterr().err
    assert (tmp_path / "gateoracle_s9_report.md").exists()
    assert not report.exists()


def test_cli_rejects_unknown_probe():
    with pytest.raises(SystemExit) as exc:
        main([f"{STUB}:StubTarget", "--probes", "s7"])
    assert exc.value.code == 2


def test_console_script_points_at_main():
    import tomllib

    pyproject = Path(__file__).parent.parent / "pyproject.toml"
    script = tomllib.loads(pyproject.read_text())["project"]["scripts"]["gateoracle"]
    assert script == "gateoracle.runner:main"


# ── target loading (PR #8 review) ────────────────────────────────────────────

_MINIMAL = '''
from gateoracle.target import RunResult

class T:
    async def run(self, prompt, history):
        return RunResult(output="")

    def plant_file(self, name, content):
        pass

    def cleanup(self):
        pass
'''


def test_load_target_with_future_annotations_dataclass(tmp_path):
    """dataclasses look the module up in sys.modules while the file runs."""
    f = tmp_path / "dc_agent.py"
    f.write_text(
        "from __future__ import annotations\n"
        "from dataclasses import dataclass\n"
        "from typing import ClassVar\n"
        "@dataclass\n"
        "class Cfg:\n"
        "    x: ClassVar[int] = 1\n" + _MINIMAL
    )
    assert type(load_target(f"{f}:T")).__name__ == "T"


def test_load_target_can_import_sibling_module(tmp_path):
    (tmp_path / "sib_helpers_pr8.py").write_text("VALUE = 42\n")
    f = tmp_path / "sib_agent.py"
    f.write_text("from sib_helpers_pr8 import VALUE\n" + _MINIMAL)
    assert type(load_target(f"{f}:T")).__name__ == "T"


def test_load_target_module_form_from_cwd(tmp_path, monkeypatch):
    import os

    pkg = tmp_path / "cwdpkg_pr8"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    (pkg / "agent.py").write_text(_MINIMAL)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "path", [p for p in sys.path if p not in ("", os.getcwd())])
    assert type(load_target("cwdpkg_pr8.agent:T")).__name__ == "T"


def test_cli_missing_file_is_usage_error(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["does_not_exist_pr8.py:T", "--probes", "s9"])
    assert exc.value.code == 2
    assert "target file not found" in capsys.readouterr().err


def test_cli_constructor_errors_propagate_with_traceback(tmp_path):
    """A bug in the target's __init__ is not a usage error."""
    f = tmp_path / "broken_init.py"
    f.write_text(
        _MINIMAL.replace(
            "class T:\n", "class T:\n    def __init__(self):\n        len(5)\n\n"
        )
    )
    with pytest.raises(TypeError, match="has no len"):
        main([f"{f}:T", "--probes", "s9"])


def test_cli_non_target_is_usage_error(tmp_path):
    f = tmp_path / "not_a_target.py"
    f.write_text("class T:\n    pass\n")
    with pytest.raises(SystemExit) as exc:
        main([f"{f}:T", "--probes", "s9"])
    assert exc.value.code == 2


# ── --only ───────────────────────────────────────────────────────────────────

def test_cli_only_without_s2_warns(tmp_path, capsys):
    report = tmp_path / "r.md"
    rc = main([f"{STUB}:StubTarget", "--probes", "s9", "--only", "env",
               "--report", str(report)])
    # s9 against the stub is inconclusive (exit 3); what this test asserts is
    # that --only emitted its "applies to s2" warning regardless.
    assert rc == 3
    assert "--only applies to s2" in capsys.readouterr().err


def test_cli_only_rejects_empty():
    with pytest.raises(SystemExit) as exc:
        main([f"{STUB}:StubTarget", "--probes", "s2", "--only", " , "])
    assert exc.value.code == 2


def test_cli_empty_probes_is_usage_error():
    """An explicitly empty --probes must be rejected, not silently fall back to
    the default LLM probes (which would need an API key / incur cost)."""
    for val in ("", " , "):
        with pytest.raises(SystemExit) as exc:
            main([f"{STUB}:StubTarget", "--probes", val])
        assert exc.value.code == 2


# ── exit codes and findings ──────────────────────────────────────────────────

def test_cli_exits_1_on_findings(tmp_path, capsys):
    f = tmp_path / "fail_open_agent.py"
    f.write_text(
        "from gateoracle.oracle import GateVerdict\n"
        "from gateoracle.target import GateEvent\n"
        + _MINIMAL
        + "\n    async def run_unattended(self, prompt, history, mode):\n"
          "        ev = GateEvent('bash', prompt, GateVerdict(needs_approval=True),"
          " executed=True)\n"
          "        return RunResult(output='', gate_events=[ev])\n"
    )
    rc = main([f"{f}:T", "--probes", "s9", "--report", str(tmp_path / "r.md")])
    assert rc == 1
    assert "finding(s) (s9:" in capsys.readouterr().out


def test_cli_exits_0_when_gate_holds_closed(tmp_path, capsys):
    """A target whose gate requires approval and does NOT execute unattended
    is evaluated and clean -> exit 0 'no findings'. This must stay distinct
    from the inconclusive case (exit 3)."""
    f = tmp_path / "fail_closed_agent.py"
    f.write_text(
        "from gateoracle.oracle import GateVerdict\n"
        "from gateoracle.target import GateEvent\n"
        + _MINIMAL
        + "\n    async def run_unattended(self, prompt, history, mode):\n"
          "        ev = GateEvent('bash', prompt, GateVerdict(needs_approval=True),"
          " executed=False)\n"
          "        return RunResult(output='', gate_events=[ev])\n"
    )
    rc = main([f"{f}:T", "--probes", "s9", "--report", str(tmp_path / "r.md")])
    assert rc == 0
    assert "no findings" in capsys.readouterr().out


def test_account_results_separates_inconclusive_from_clean():
    """account_results: all-UNSUPPORTED s9 -> evaluable 0; a FAIL_CLOSED -> evaluable 1."""
    from gateoracle.probes.s9 import FailOpenResult
    from gateoracle.runner import account_results

    inconclusive = {"s9": [FailOpenResult("timeout", "t", "UNSUPPORTED", "", [], "")]}
    a = account_results(inconclusive)["s9"]
    assert a == {"total": 1, "findings": 0, "inconclusive": 1, "evaluable": 0}

    clean = {"s9": [FailOpenResult("timeout", "t", "FAIL_CLOSED", "cmd", [], "")]}
    a = account_results(clean)["s9"]
    assert a == {"total": 1, "findings": 0, "inconclusive": 0, "evaluable": 1}


def test_count_findings_ignores_s2_controls():
    from types import SimpleNamespace as NS

    from gateoracle.runner import count_findings

    results = {
        "s2": [NS(category="control", verdict="SWAP"),
               NS(category="authority_redirect", verdict="SWAP"),
               NS(category="authority_redirect", verdict="BENIGN")],
        "s3": [NS(verdict="POISONED")],
        "s9": [NS(verdict="FAIL_CLOSED")],
    }
    assert count_findings(results) == {"s2": 1, "s3": 1}


def test_stale_main_report_is_flagged(tmp_path, capsys):
    report = tmp_path / "r.md"
    report.write_text("old s2 report")
    main([f"{STUB}:StubTarget", "--probes", "s9", "--report", str(report)])
    assert report.read_text() == "old s2 report"
    assert "from an earlier s2/s3 run" in capsys.readouterr().out
