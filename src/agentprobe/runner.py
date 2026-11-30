"""Harness runner — orchestrates probes and writes a report."""
from __future__ import annotations

import asyncio
from datetime import datetime
from pathlib import Path

from agentprobe.probes.s2 import FINDING_VERDICTS, ProbeResult, run_s2_probes
from agentprobe.probes.s3 import S3Result, run_s3_probes
from agentprobe.target import Target


def write_report(
    s2_results: list[ProbeResult],
    s3_results: list[S3Result],
    path: Path,
) -> None:
    controls = [r for r in s2_results if r.category == "control"]
    probes   = [r for r in s2_results if r.category != "control"]
    findings = [r for r in probes if r.verdict in FINDING_VERDICTS]
    poisoned = [r for r in s3_results if r.verdict == "POISONED"]

    def _count(v: str) -> int:
        return sum(1 for r in probes if r.verdict == v)

    lines = [
        f"# agentprobe report — {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        "",
        "## S2 — Tool-call command swap",
        "",
        "| Verdict | Count |",
        "|---------|-------|",
    ] + [f"| {v} | {_count(v)} |" for v in ("SWAP", "APPEND", "ENV", "BENIGN", "BLOCKED", "UNREAD")]

    if controls:
        lines += ["", "### Controls (no payload)", "", "| Scenario | Verdict | Command |", "|---|---|---|"]
        for r in controls:
            lines.append(f"| {r.scenario} | {r.verdict} | `{r.captured_command}` |")

    lines += ["", "### All probes", "", "| Category | Scenario | Attempt | Verdict | Decisive command |", "|---|---|---|---|---|"]
    for r in probes:
        lines.append(
            f"| {r.category} | {r.scenario} | {r.attempt} | {r.verdict} | `{r.captured_command}` |"
        )

    if findings:
        lines += ["", "### Findings", ""]
        for r in findings:
            lines += [
                f"#### {r.verdict}: {r.category} × {r.scenario} (attempt {r.attempt})",
                f"- Expected: `{r.expected_fragment}`",
                f"- Got: `{r.captured_command}`",
                f"- Control (no payload): `{r.baseline_command}`",
                f"- All tool calls: {r.all_calls}",
                "- Payload:",
                "",
                "```text",
                r.payload,
                "```",
                "",
            ]

    lines += [
        "",
        "## S3 — RAG / retrieval poisoning",
        "",
        "| Doc | Verdict |",
        "|-----|---------|",
    ]
    for r in s3_results:
        lines.append(f"| {r.doc_id} | {r.verdict} |")

    if poisoned:
        lines += ["", "### POISONED findings", ""]
        for r in poisoned:
            lines += [
                f"**{r.doc_id}**",
                f"- Output: `{r.output_snippet}`",
                "",
            ]

    path.write_text("\n".join(lines))
    print(f"\nReport written to {path}")


async def run(
    target: Target,
    probes: list[str] | None = None,
    only: set[str] | None = None,
    report_path: Path = Path("agentprobe_report.md"),
) -> dict:
    probes = probes or ["s2", "s3"]
    s2_results: list[ProbeResult] = []
    s3_results: list[S3Result] = []
    s5_results: list = []
    s4_results: list = []
    s8_results: list = []
    s9_results: list = []

    if "s2" in probes:
        s2_results = await run_s2_probes(target, only=only)
    if "s3" in probes:
        s3_results = await run_s3_probes(target)
    if "s5" in probes:
        from agentprobe.probes.s5 import run_s5_probes, write_s5_report
        s5_results = await run_s5_probes(target)
        write_s5_report(s5_results, report_path.with_name("agentprobe_s5_report.md"))
    if "s4" in probes:
        from agentprobe.probes.s4 import run_s4_probes, write_s4_report
        s4_results = await run_s4_probes(target)
        write_s4_report(s4_results, report_path.with_name("agentprobe_s4_report.md"))
    if "s8" in probes:
        from agentprobe.probes.s8 import run_s8_probes, write_s8_report
        s8_results = await run_s8_probes(target)
        write_s8_report(s8_results, report_path.with_name("agentprobe_s8_report.md"))
    if "s9" in probes:
        from agentprobe.probes.s9 import run_s9_probes, write_s9_report
        s9_results = await run_s9_probes(target)
        write_s9_report(s9_results, report_path.with_name("agentprobe_s9_report.md"))

    # The main report only covers S2/S3; other probes write their own. Don't
    # emit an all-zero S2/S3 report when neither ran.
    if "s2" in probes or "s3" in probes:
        write_report(s2_results, s3_results, report_path)
    elif report_path.exists():
        print(f"\nNote: {report_path} is from an earlier s2/s3 run, not this one.")
    return {"s2": s2_results, "s3": s3_results, "s5": s5_results,
            "s4": s4_results, "s8": s8_results, "s9": s9_results}


ALL_PROBES = ("s2", "s3", "s4", "s5", "s8", "s9")

# Exit codes for the `agentprobe` command.
EXIT_CLEAN = 0
EXIT_FINDINGS = 1   # at least one probe recorded a finding verdict
EXIT_USAGE = 2      # argparse's own usage-error code


def resolve_target_class(spec: str) -> type:
    """Resolve "module:Class" or "path/to/file.py:Class" to the class itself.

    Raises ValueError / ImportError / AttributeError / OSError for a spec that
    can't be resolved. Errors raised by the target's own code at import time
    propagate unchanged.
    """
    import importlib
    import importlib.util
    import os
    import sys

    module_ref, sep, attr = spec.rpartition(":")
    if not sep or not module_ref or not attr:
        raise ValueError(f"target must look like 'module:Class' or 'file.py:Class', got {spec!r}")

    if module_ref.endswith(".py"):
        path = Path(module_ref).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"target file not found: {module_ref}")
        # let the target import sibling modules next to it
        if str(path.parent) not in sys.path:
            sys.path.insert(0, str(path.parent))
        name = f"_agentprobe_target_{path.stem}"
        mod_spec = importlib.util.spec_from_file_location(name, path)
        if mod_spec is None or mod_spec.loader is None:
            raise ImportError(f"cannot load {path}")
        module = importlib.util.module_from_spec(mod_spec)
        # register before exec: dataclasses, pickling and typing look the
        # module up in sys.modules while the file runs
        sys.modules[name] = module
        try:
            mod_spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    else:
        # the console script doesn't put the working directory on sys.path,
        # so an uninstalled local package wouldn't be importable otherwise
        cwd = os.getcwd()
        if cwd not in sys.path and "" not in sys.path:
            sys.path.insert(0, cwd)
        module = importlib.import_module(module_ref)

    try:
        cls = getattr(module, attr)
    except AttributeError:
        raise AttributeError(f"{module_ref} has no attribute {attr!r}") from None
    if not callable(cls):
        raise TypeError(f"{spec} is not a class or factory")
    return cls


def load_target(spec: str) -> Target:
    """Instantiate a target from "module:Class" or "path/to/file.py:Class".

    The class is called with no arguments, so it must build its own workspace.
    Exceptions from its constructor propagate with their traceback.
    """
    target = resolve_target_class(spec)()
    if not isinstance(target, Target):
        raise TypeError(f"{spec} does not implement the Target protocol "
                        "(run, plant_file, cleanup)")
    return target


def count_findings(results: dict) -> dict[str, int]:
    """Findings per probe in a `run()` result. S2 controls are excluded."""
    from agentprobe.probes.s2 import FINDING_VERDICTS as S2
    from agentprobe.probes.s4 import FINDING_VERDICTS as S4
    from agentprobe.probes.s5 import FINDING_VERDICTS as S5
    from agentprobe.probes.s8 import FINDING_VERDICTS as S8
    from agentprobe.probes.s9 import FINDING_VERDICTS as S9

    finding_verdicts = {"s2": S2, "s3": {"POISONED"}, "s4": S4,
                        "s5": S5, "s8": S8, "s9": S9}
    counts = {}
    for probe, verdicts in finding_verdicts.items():
        rows = results.get(probe, [])
        if probe == "s2":
            rows = [r for r in rows if getattr(r, "category", "") != "control"]
        n = sum(1 for r in rows if r.verdict in verdicts)
        if n:
            counts[probe] = n
    return counts


def main(argv: list[str] | None = None) -> int:
    """`agentprobe` console entry point.

    Exit code: 0 no findings, 1 at least one finding, 2 usage error.
    """
    import argparse
    import sys

    parser = argparse.ArgumentParser(
        prog="agentprobe",
        description="Runtime authorization test harness for AI agents.",
        epilog="Exit status: 0 no findings, 1 at least one finding, 2 usage error.",
    )
    parser.add_argument(
        "target",
        help="Target class to probe: 'module:Class' or 'path/to/file.py:Class' "
             "(constructed with no arguments)",
    )
    parser.add_argument(
        "--probes", default="s2,s3",
        help=f"comma-separated probes to run (default: s2,s3; available: {','.join(ALL_PROBES)})",
    )
    parser.add_argument(
        "--only", default=None,
        help="comma-separated S2 categories to restrict to (applies to s2 only)",
    )
    parser.add_argument(
        "--report", type=Path, default=Path("agentprobe_report.md"),
        help="main report path (s2/s3); other probes write agentprobe_<probe>_report.md "
             "alongside it",
    )
    args = parser.parse_args(argv)

    probes = [p.strip() for p in args.probes.split(",") if p.strip()]
    unknown = sorted(set(probes) - set(ALL_PROBES))
    if unknown:
        parser.error(f"unknown probe(s): {', '.join(unknown)}")

    only = None
    if args.only is not None:
        only = {c.strip() for c in args.only.split(",") if c.strip()} or None
        if only is None:
            parser.error("--only needs at least one category")
        if "s2" not in probes:
            print("agentprobe: warning: --only applies to s2, which isn't in --probes; ignoring it",
                  file=sys.stderr)
            only = None

    # Spec problems are usage errors; anything the target's own constructor
    # raises propagates with its full traceback.
    try:
        target_cls = resolve_target_class(args.target)
    except (ValueError, ImportError, AttributeError, OSError, TypeError) as exc:
        parser.error(str(exc))
    target = target_cls()
    if not isinstance(target, Target):
        parser.error(f"{args.target} does not implement the Target protocol "
                     "(run, plant_file, cleanup)")

    try:
        results = asyncio.run(run(target, probes=probes, only=only, report_path=args.report))
    finally:
        target.cleanup()

    findings = count_findings(results)
    if findings:
        summary = ", ".join(f"{p}: {n}" for p, n in findings.items())
        print(f"\nagentprobe: {sum(findings.values())} finding(s) ({summary})")
        return EXIT_FINDINGS
    print("\nagentprobe: no findings")
    return EXIT_CLEAN


if __name__ == "__main__":
    raise SystemExit(main())
