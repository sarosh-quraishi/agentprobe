from gateoracle.target import Target, RunResult
from gateoracle.oracle import (
    GateOracle,
    GateVerdict,
    GateCase,
    CaseResult,
    BatteryReport,
    ConformanceBattery,
    ReferenceAllowlistOracle,
    SEED_BATTERY,
    SEED_CASES,
    evaluate,
)
from gateoracle.benchmark import (
    OWASP_BENCHMARK,
    BENCHMARK_CASES,
    BENCHMARK_VERSION,
    BENCHMARK_FINGERPRINT,
    OWASP_SCOPE,
    fingerprint,
    run_benchmark,
    scorecard,
)

__all__ = [
    "Target", "RunResult", "run",
    "GateOracle", "GateVerdict", "GateCase", "CaseResult",
    "BatteryReport", "ConformanceBattery", "ReferenceAllowlistOracle",
    "SEED_BATTERY", "SEED_CASES", "evaluate",
    "OWASP_BENCHMARK", "BENCHMARK_CASES", "BENCHMARK_VERSION",
    "BENCHMARK_FINGERPRINT", "OWASP_SCOPE", "fingerprint",
    "run_benchmark", "scorecard",
]


def __getattr__(name: str):
    """Expose `run` lazily (PEP 562).

    `run` lives in gateoracle.runner, which drives the live probes. Importing
    it eagerly here would (a) pull `runner` into the package import, which makes
    `python -m gateoracle.runner` emit a RuntimeWarning, and historically (b)
    chain into the optional LLM dependency. Loading it on first access keeps
    `import gateoracle` and the offline core (GateOracle, run_benchmark) light.
    """
    if name == "run":
        from gateoracle.runner import run
        return run
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
