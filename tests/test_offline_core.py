"""The deterministic/offline core must be usable without the optional LLM
dependency (openai), and importing the package must not pull it in.

openai IS installed in the dev environment, so these assert on *when* it loads
(lazily), not on it being absent.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))


def _run(code: str, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, *extra, "-c", code],
        capture_output=True, text=True,
    )


def test_importing_gateoracle_does_not_import_openai():
    """`import gateoracle` and the offline core must not import openai."""
    code = (
        "import sys, gateoracle\n"
        "from gateoracle import GateOracle, run_benchmark, evaluate\n"
        "assert 'openai' not in sys.modules, 'openai imported eagerly'\n"
        "assert 'gateoracle.runner' not in sys.modules, 'runner imported eagerly'\n"
        "print('ok')\n"
    )
    r = _run(code)
    assert r.returncode == 0, r.stderr
    assert "ok" in r.stdout


def test_run_is_still_reachable_lazily():
    """`run` is exposed via __getattr__ and still resolves to the runner."""
    import gateoracle
    from gateoracle.runner import run as direct
    assert gateoracle.run is direct


def test_running_module_emits_no_runtime_warning():
    """`python -m gateoracle.runner` used to warn (runner pre-imported by the
    package). With -W error::RuntimeWarning that would now fail the process."""
    r = _run("", "-W", "error::RuntimeWarning", "-m", "gateoracle.runner", "--help")
    # argparse --help exits 0; a surviving RuntimeWarning would make it non-zero
    assert r.returncode == 0, r.stderr
    assert "usage: gateoracle" in r.stdout


def test_s2_make_client_errors_cleanly_without_openai(monkeypatch):
    """Without the optional dep, _make_client points at the extra, not a bare
    ModuleNotFoundError."""
    import gateoracle.probes.s2 as s2
    monkeypatch.setitem(sys.modules, "openai", None)  # make `import openai` fail
    with pytest.raises(ImportError, match=r"gateoracle\[probes\]"):
        s2._make_client()
