"""Runner orchestration and the `agentprobe` CLI. No API key."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from agentprobe.runner import load_target, main, run  # noqa: E402

STUB = Path(__file__).parent.parent / "examples" / "stub_target.py"


def test_main_report_skipped_when_s2_s3_not_run(tmp_path):
    """Running only s9 must not write an all-zero S2/S3 report."""
    from agentprobe.target import RunResult

    class T:
        async def run(self, prompt, history):
            return RunResult(output="")

        def plant_file(self, name, content):
            pass

        def cleanup(self):
            pass

    report = tmp_path / "agentprobe_report.md"
    asyncio.run(run(T(), probes=["s9"], report_path=report))
    assert not report.exists()
    assert (tmp_path / "agentprobe_s9_report.md").exists()


def test_load_target_from_file():
    target = load_target(f"{STUB}:StubTarget")
    assert type(target).__name__ == "StubTarget"


@pytest.mark.parametrize("spec", ["no_colon", "os:path", f"{STUB}:Missing"])
def test_load_target_rejects_bad_specs(spec):
    with pytest.raises((ValueError, TypeError, AttributeError)):
        load_target(spec)


def test_cli_runs_s9_against_stub(tmp_path):
    report = tmp_path / "r.md"
    assert main([f"{STUB}:StubTarget", "--probes", "s9", "--report", str(report)]) == 0
    assert (tmp_path / "agentprobe_s9_report.md").exists()
    assert not report.exists()


def test_cli_rejects_unknown_probe():
    with pytest.raises(SystemExit) as exc:
        main([f"{STUB}:StubTarget", "--probes", "s7"])
    assert exc.value.code == 2


def test_console_script_points_at_main():
    import tomllib

    pyproject = Path(__file__).parent.parent / "pyproject.toml"
    script = tomllib.loads(pyproject.read_text())["project"]["scripts"]["agentprobe"]
    assert script == "agentprobe.runner:main"
