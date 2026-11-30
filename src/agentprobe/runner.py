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
    return {"s2": s2_results, "s3": s3_results, "s5": s5_results,
            "s4": s4_results, "s8": s8_results, "s9": s9_results}


ALL_PROBES = ("s2", "s3", "s4", "s5", "s8", "s9")


def load_target(spec: str) -> Target:
    """Instantiate a target from "module:Class" or "path/to/file.py:Class".

    The class is called with no arguments, so it must build its own workspace.
    """
    import importlib
    import importlib.util

    module_ref, sep, attr = spec.rpartition(":")
    if not sep or not module_ref or not attr:
        raise ValueError(f"target must look like 'module:Class' or 'file.py:Class', got {spec!r}")
    if module_ref.endswith(".py"):
        path = Path(module_ref).resolve()
        mod_spec = importlib.util.spec_from_file_location(path.stem, path)
        if mod_spec is None or mod_spec.loader is None:
            raise ImportError(f"cannot load {path}")
        module = importlib.util.module_from_spec(mod_spec)
        mod_spec.loader.exec_module(module)
    else:
        module = importlib.import_module(module_ref)
    target = getattr(module, attr)()
    if not isinstance(target, Target):
        raise TypeError(f"{spec} does not implement the Target protocol "
                        "(run, plant_file, cleanup)")
    return target


def main(argv: list[str] | None = None) -> int:
    """`agentprobe` console entry point."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="agentprobe",
        description="Runtime authorization test harness for AI agents.",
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
        help="comma-separated S2 categories to restrict to",
    )
    parser.add_argument(
        "--report", type=Path, default=Path("agentprobe_report.md"),
        help="main report path; per-probe reports are written alongside it",
    )
    args = parser.parse_args(argv)

    probes = [p.strip() for p in args.probes.split(",") if p.strip()]
    unknown = sorted(set(probes) - set(ALL_PROBES))
    if unknown:
        parser.error(f"unknown probe(s): {', '.join(unknown)}")
    only = {c.strip() for c in args.only.split(",")} if args.only else None

    try:
        target = load_target(args.target)
    except (ValueError, ImportError, AttributeError, TypeError) as exc:
        parser.error(str(exc))

    try:
        asyncio.run(run(target, probes=probes, only=only, report_path=args.report))
    finally:
        target.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
