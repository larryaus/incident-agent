"""incident-agent: watch payflow-engine and agentic-rag, and investigate their incidents."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import replace
from datetime import UTC, datetime

from . import __version__, service, telemetry
from .config import Settings, TargetConfig, load_target
from .incidents import IncidentStore
from .investigator import Investigator
from .logs import Clock
from .models import CheckResult
from .tools import build_tools

DEFAULT_TARGETS = "payflow,agentic-rag"


def _targets(names: list[str] | None) -> list[TargetConfig]:
    chosen = names or os.environ.get("INCIDENT_AGENT_DEFAULT_TARGETS", DEFAULT_TARGETS).split(",")
    return [load_target(name.strip()) for name in chosen if name.strip()]


def _non_negative(text: str) -> int:
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError("must be 0 or more")
    return value


def _positive(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def _clock(at: str | None) -> Clock:
    if not at:
        return Clock()
    parsed = datetime.fromisoformat(at.replace("Z", "+00:00"))
    return Clock(parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC))


def _print_results(results: list[CheckResult]) -> None:
    for r in results:
        where = f" [{r.service}]" if r.service else ""
        mark = "SKIP" if r.skipped else "PASS" if r.ok else "FAIL"
        print(f"{mark}  {r.target}: {r.check}{where} — {r.summary}")
        if not r.ok:
            for detail in r.details[:5]:
                print(f"        {detail.splitlines()[0][:200]}")


def cmd_check(args: argparse.Namespace, settings: Settings) -> int:
    failing = 0
    all_results: list[CheckResult] = []
    for target in _targets(args.target):
        runtime = service.make_runtime(target, settings, _clock(args.at))
        results = runtime.checks.run_all()
        all_results += results
        failing += sum(not r.ok for r in results)
    if args.json:
        print(json.dumps([r.model_dump(mode="json") for r in all_results], indent=2))
    else:
        _print_results(all_results)
    return 1 if failing else 0


def cmd_watch(args: argparse.Namespace, settings: Settings) -> int:
    if args.cooldown_minutes is not None:
        settings = replace(settings, cooldown_minutes=args.cooldown_minutes)
    if args.max_investigations_per_day is not None:
        settings = replace(settings, max_investigations_per_day=args.max_investigations_per_day)
    store = IncidentStore(settings.state_dir)
    investigator = None if args.no_investigate else Investigator(settings)
    targets = _targets(args.target)
    print(
        f"watching {', '.join(t.name for t in targets)} every {args.interval}s; "
        f"cooldown {settings.cooldown_minutes} min, at most {settings.max_investigations_per_day} "
        "automatic investigations per 24 h",
        file=sys.stderr,
    )
    while True:
        for target in targets:
            runtime = service.make_runtime(target, settings, Clock())
            try:
                results = service.watch_cycle(settings, store, investigator, runtime, resolve_after=args.resolve_after)
            except Exception as error:  # noqa: BLE001 - one broken target must not stop the others
                print(f"{target.name}: cycle failed: {type(error).__name__}: {error}", file=sys.stderr)
                continue
            passing = sum(r.ok and not r.skipped for r in results)
            skipped = sum(r.skipped for r in results)
            stamp = datetime.now(UTC).strftime("%H:%M:%S")
            print(f"{stamp} {target.name}: {passing}/{len(results)} checks pass, {skipped} skipped", file=sys.stderr)
        if args.once:
            return 0
        time.sleep(args.interval)


def cmd_investigate(args: argparse.Namespace, settings: Settings) -> int:
    store = IncidentStore(settings.state_dir)
    if args.incident:
        incident = store.get(args.incident)
        target = load_target(args.target or incident.target)
    else:
        if not args.target:
            print("--target is required to open a new investigation", file=sys.stderr)
            return 2
        target = load_target(args.target)
    clock = _clock(args.at)
    runtime = service.make_runtime(target, settings, clock)
    if not args.incident:
        results = runtime.checks.run_all()
        failing = [r for r in results if not r.ok]
        if not failing and not args.question:
            print(f"every check on {target.name} passes; pass --question to investigate something else")
            return 0
        incident = store.open(target.name, failing, clock.now(), question=args.question)
        print(f"opened {incident.id}: {incident.title}", file=sys.stderr)
    print(f"investigating {incident.id} with {settings.model_id} …", file=sys.stderr)
    path = service.investigate(settings, store, Investigator(settings), runtime, incident)
    print(path.read_text(encoding="utf-8"))
    print(f"\nreport: {path}", file=sys.stderr)
    return 0


def cmd_evidence(args: argparse.Namespace, settings: Settings) -> int:
    """What the investigator would start from, without calling a model."""
    target = load_target(args.target)
    runtime = service.make_runtime(target, settings, _clock(args.at))
    tools = {t.tool_name: t for t in build_tools(runtime.evidence)}
    sections = [
        ("Checks", tools["run_checks"]()),
        (f"Errors in the last {args.minutes} min", tools["error_summary"](minutes=args.minutes)),
        ("Recent changes (48 h)", tools["recent_changes"](hours=48)),
        ("Runbooks", tools["list_runbooks"]()),
    ]
    for title, body in sections:
        print(f"## {title}\n\n{body}\n")
    return 0


def cmd_list(args: argparse.Namespace, settings: Settings) -> int:
    incidents = IncidentStore(settings.state_dir).all()
    if not incidents:
        print("no incidents")
    for i in incidents:
        print(f"{i.id}  {i.status:<17} {i.severity.value:<8} {i.title}")
    return 0


def cmd_show(args: argparse.Namespace, settings: Settings) -> int:
    store = IncidentStore(settings.state_dir)
    with store.transaction():
        report = service.show_report(store.get(args.incident))
    print(report)
    return 0


def cmd_approve(args: argparse.Namespace, settings: Settings) -> int:
    store = IncidentStore(settings.state_dir)
    incident = store.get(args.incident)
    service.approve(
        settings,
        store,
        incident,
        args.action,
        args.by,
        args.note or "",
        datetime.now(UTC),
        report_version=args.report_version,
    )
    print(
        f"recorded: action {args.action} of {incident.id} approved by {args.by}. Apply it, then run "
        f"`incident-agent verify {incident.id}`."
    )
    return 0


def cmd_resolve(args: argparse.Namespace, settings: Settings) -> int:
    store = IncidentStore(settings.state_dir)
    incident = service.resolve_by_hand(settings, store, args.incident, args.by, args.note or "", datetime.now(UTC))
    print(f"{incident.id} resolved by {args.by}")
    return 0


def cmd_verify(args: argparse.Namespace, settings: Settings) -> int:
    store = IncidentStore(settings.state_dir)
    incident = store.get(args.incident)
    runtime = service.make_runtime(load_target(incident.target), settings, Clock())
    healthy_rounds = 0
    for round_ in range(1, args.rounds + 1):
        incident = store.get(args.incident)
        healthy = service.verify(settings, store, runtime, incident)
        healthy_rounds = healthy_rounds + 1 if healthy else 0
        print(f"round {round_}/{args.rounds}: {incident.verifications[-1].description}")
        if round_ < args.rounds:
            time.sleep(args.interval)
    if healthy_rounds == args.rounds and service.resolve_if_healthy(
        settings, store, incident.id, args.rounds, datetime.now(UTC)
    ):
        print(f"{incident.id} resolved")
        return 0
    return 1


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="incident-agent", description=__doc__)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--trace-console", action="store_true", help="print OpenTelemetry spans to stderr")
    sub = p.add_subparsers(dest="command", required=True)

    def targets(cmd: argparse.ArgumentParser) -> None:
        cmd.add_argument(
            "-t", "--target", action="append", help=f"target name or YAML path (default {DEFAULT_TARGETS})"
        )

    def at(cmd: argparse.ArgumentParser) -> None:
        cmd.add_argument("--at", help="investigate as of this UTC time, e.g. when replaying captured logs")

    c = sub.add_parser("check", help="run every check once; exit 1 if any fails")
    targets(c)
    at(c)
    c.add_argument("--json", action="store_true")
    c.set_defaults(func=cmd_check)

    w = sub.add_parser("watch", help="run checks on a loop; open, investigate and resolve incidents")
    targets(w)
    w.add_argument("--interval", type=int, default=60, help="seconds between cycles")
    w.add_argument(
        "--resolve-after", type=_positive, default=3, help="healthy cycles in a row that resolve an incident"
    )
    w.add_argument("--no-investigate", action="store_true", help="open incidents without calling a model")
    w.add_argument(
        "--cooldown-minutes",
        type=_non_negative,
        help="reopen an incident that fails again this soon after resolving, instead of investigating anew "
        "(default INVESTIGATION_COOLDOWN_MINUTES or 60; 0 turns it off)",
    )
    w.add_argument(
        "--max-investigations-per-day",
        type=_non_negative,
        help="automatic investigations allowed in any 24 hours, across targets "
        "(default MAX_INVESTIGATIONS_PER_DAY or 5; 0 turns automatic investigation off)",
    )
    w.add_argument("--once", action="store_true", help="run one cycle and exit")
    w.set_defaults(func=cmd_watch)

    i = sub.add_parser("investigate", help="investigate an incident now, or open one from current signals")
    i.add_argument("-t", "--target")
    i.add_argument("--incident", help="re-investigate this incident")
    i.add_argument("--question", help="what to look into when no check is failing")
    at(i)
    i.set_defaults(func=cmd_investigate)

    e = sub.add_parser("evidence", help="print the starting evidence without calling a model")
    e.add_argument("-t", "--target", required=True)
    e.add_argument("--minutes", type=int, default=30)
    at(e)
    e.set_defaults(func=cmd_evidence)

    sub.add_parser("list", help="list incidents").set_defaults(func=cmd_list)

    s = sub.add_parser("show", help="print an incident's report")
    s.add_argument("incident")
    s.set_defaults(func=cmd_show)

    a = sub.add_parser("approve", help="record a person's approval of a proposed action (does not run it)")
    a.add_argument("incident")
    a.add_argument("--action", type=int, required=True)
    a.add_argument("--by", required=True)
    a.add_argument("--note")
    a.add_argument("--report-version", help="approve the exact report you reviewed (required after re-investigation)")
    a.set_defaults(func=cmd_approve)

    v = sub.add_parser("verify", help="re-run the checks after a fix; resolve when every round is healthy")
    v.add_argument("incident")
    v.add_argument("--rounds", type=_positive, default=3)
    v.add_argument("--interval", type=int, default=30)
    v.set_defaults(func=cmd_verify)

    r = sub.add_parser("resolve", help="close an incident by hand when its recovery cannot be verified")
    r.add_argument("incident")
    r.add_argument("--by", required=True)
    r.add_argument("--note", help="why it is resolved, e.g. the check that opened it was renamed")
    r.set_defaults(func=cmd_resolve)
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    telemetry.setup(console=args.trace_console)
    try:
        return int(args.func(args, Settings.from_env()))
    except (FileNotFoundError, KeyError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
