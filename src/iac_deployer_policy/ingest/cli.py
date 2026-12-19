"""Command-line entry point for creating and populating the permissions database."""

import argparse
import json
import sys
from pathlib import Path

from iac_deployer_policy import __version__
from iac_deployer_policy.config import DB_ENV_VAR, default_cache_dir, default_db_path
from iac_deployer_policy.db import Operation, PermissionStore, Version, connect, init_db
from iac_deployer_policy.ingest.registry import ADAPTERS, get_adapter
from iac_deployer_policy.ingest.runner import (
    CatalogResult,
    IngestResult,
    ingest,
    ingest_catalog,
)


def _add_db_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help=f"Path to the SQLite permissions database (default: ${DB_ENV_VAR} or "
        "./deppolicy.sqlite).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="deppolicy-ingest",
        description="Create the permissions database and ingest Terraform provider permissions.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    init = commands.add_parser(
        "init-db", help="Create the database, or migrate it to the latest schema."
    )
    _add_db_arg(init)

    run = commands.add_parser(
        "run",
        help="Ingest the current release of a provider (creates or migrates the DB first).",
    )
    run.add_argument("provider", choices=sorted(ADAPTERS), help="Terraform provider to ingest.")
    _add_db_arg(run)
    run.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help="Download cache for ingest sources (default: $XDG_CACHE_HOME/deppolicy or "
        "~/.cache/deppolicy).",
    )
    run.add_argument(
        "--sdk-calls",
        type=Path,
        default=None,
        metavar="FILE",
        help="Analyzer output (tfsdkcalls JSON) to use instead of running the analyzer.",
    )
    run.add_argument(
        "--if-new",
        action="store_true",
        help="Do nothing if the provider's current release is already ingested.",
    )
    run.add_argument(
        "--status-out",
        type=Path,
        default=None,
        metavar="FILE",
        help="Write a JSON status (ingested, version, previous_version, changed) for automation.",
    )
    run.add_argument(
        "--diff-out",
        type=Path,
        default=None,
        metavar="FILE",
        help="Write the permission diff versus the previous release (.md for Markdown, "
        "otherwise JSON).",
    )
    run.add_argument(
        "--catalog-only",
        action="store_true",
        help="Only ingest the cloud action catalog, not a provider release.",
    )
    cap = commands.add_parser(
        "capture",
        help="Run a Terraform fixture against the active AWS session with debug logging and "
        "compare the SDK calls observed with the database (creates real resources).",
    )
    cap.add_argument("fixture", type=Path, help="Directory with main.tf (and update.tfvars).")
    _add_db_arg(cap)
    cap.add_argument(
        "--apply",
        action="store_true",
        help="Actually create, update and destroy the fixture's resources in AWS.",
    )
    cap.add_argument("--write", action="store_true", help="Record observed calls as empirical.")
    cap.add_argument(
        "--keep-dir",
        type=Path,
        default=None,
        help="Working directory to keep (state and debug logs, which may contain secrets).",
    )

    caplog = commands.add_parser(
        "capture-log",
        help="Compare the SDK calls in an existing TF_LOG=DEBUG log with the database.",
    )
    caplog.add_argument("log", type=Path)
    caplog.add_argument(
        "--operation",
        choices=[str(o) for o in Operation],
        required=True,
        help="Operation the log's apply calls performed (reads are detected automatically).",
    )
    _add_db_arg(caplog)
    caplog.add_argument("--write", action="store_true", help="Record observed calls as empirical.")
    caplog.add_argument("--label", default=None, help="Provenance label for --write.")
    fetch = commands.add_parser(
        "fetch-db",
        help="Download the latest published permissions database (no ingest needed).",
    )
    _add_db_arg(fetch)
    fetch.add_argument("--provider", default="aws")
    fetch.add_argument(
        "--version",
        dest="provider_version",
        default=None,
        help="Provider release to fetch, e.g. 6.75.0 (default: newest).",
    )
    fetch.add_argument(
        "--repo", default=None, help="GitHub repository publishing the databases (owner/name)."
    )
    fetch.add_argument(
        "--force",
        action="store_true",
        help="Replace the database even if it already has that release.",
    )
    fetch.add_argument(
        "--no-verify",
        action="store_true",
        help="Accept a release without a SHA-256 checksum asset.",
    )

    analyzer = commands.add_parser(
        "fetch-analyzer",
        help="Download the tfsdkcalls analyzer binary for this version into the cache "
        "(done automatically by 'run' when there is no analyzer source tree; running "
        "it still needs Go).",
    )
    analyzer.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help="Cache directory (default: $XDG_CACHE_HOME/deppolicy or ~/.cache/deppolicy).",
    )
    analyzer.add_argument(
        "--repo", default=None, help="GitHub repository publishing the releases (owner/name)."
    )
    diff = commands.add_parser(
        "diff", help="Permission changes between two ingested provider releases."
    )
    diff.add_argument("old", help="Older release, e.g. 6.74.0.")
    diff.add_argument("new", nargs="?", default=None, help="Newer release (default: latest).")
    diff.add_argument("--provider", default="aws")
    diff.add_argument(
        "--resource-type",
        action="append",
        default=None,
        dest="resource_types",
        help="Limit to resource types (repeatable; 'data.' prefix for data sources).",
    )
    diff.add_argument("--format", choices=["markdown", "json"], default="markdown")
    _add_db_arg(diff)

    bench = commands.add_parser(
        "benchmark",
        help="Prove generated policies: apply and destroy fixtures as a temporary IAM role "
        "restricted to the generated policy (creates real, billable resources).",
    )
    bench.add_argument("fixtures", type=Path, nargs="+", help="Fixture directories.")
    _add_db_arg(bench)
    bench.add_argument("--apply", action="store_true", help="Actually run against AWS.")
    bench.add_argument(
        "--region",
        default=None,
        help="AWS region (default: $AWS_REGION or $AWS_DEFAULT_REGION).",
    )
    return parser


def _fetch_main(args: argparse.Namespace, db_path: Path) -> int:
    from iac_deployer_policy.fetch import fetch_db

    try:
        result = fetch_db(
            db_path,
            provider=args.provider,
            version=args.provider_version,
            repo=args.repo,
            force=args.force,
            verify=not args.no_verify,
        )
    except (RuntimeError, ValueError) as exc:
        print(f"deppolicy-ingest: {exc}", file=sys.stderr)
        return 1
    print(result.message)
    return 0


def _diff_main(args: argparse.Namespace, db_path: Path) -> int:
    from iac_deployer_policy import diff as permdiff

    store = PermissionStore(connect(db_path, read_only=True))
    try:
        old = Version.parse(args.old)
        new = Version.parse(args.new) if args.new else store.latest_version(args.provider)
        if new is None:
            raise LookupError(f"no {args.provider} releases ingested")
        known = {v for p in store.list_providers() if p.name == args.provider for v in p.versions}
        for v in (old, new):
            if v not in known:
                raise LookupError(f"{args.provider} {v} has not been ingested")
        result = permdiff.diff_versions(
            store, old, new, provider=args.provider, resource_types=args.resource_types
        )
    except (ValueError, LookupError) as exc:
        print(f"deppolicy-ingest: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    if args.format == "json":
        print(json.dumps(result, indent=1, sort_keys=True))
    else:
        print(permdiff.to_markdown(result))
    return 0


def _benchmark_main(args: argparse.Namespace, db_path: Path) -> int:
    import os

    from iac_deployer_policy import benchmark

    region = args.region or os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
    names = ", ".join(f.name for f in args.fixtures)
    if not args.apply:
        print(
            f"benchmark would, for each of {names}: plan with the active AWS session, create a "
            "temporary IAM role with the generated policy, and plan/apply/refresh/destroy the "
            "fixture as that role (real, billable resources), then delete the role.\n"
            "Re-run with --apply to proceed.",
            file=sys.stderr,
        )
        return 2
    if not region:
        print("deppolicy-ingest: set --region or AWS_REGION", file=sys.stderr)
        return 1
    store = PermissionStore(connect(db_path, read_only=True))
    results = []
    try:
        account = benchmark.Boto3Account()
        for fixture in args.fixtures:
            print(f"benchmark: {fixture.name} ...", file=sys.stderr, flush=True)
            result = benchmark.run_benchmark(store, fixture, account, region=region)
            status = "PASS" if result.passed else "FAIL"
            print(f"benchmark: {fixture.name} {status}", file=sys.stderr, flush=True)
            results.append(result.to_dict())
    except (RuntimeError, LookupError, ValueError) as exc:
        print(f"deppolicy-ingest: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    print(json.dumps({"results": results}, indent=1, sort_keys=True))
    return 0 if all(r["passed"] for r in results) else 1


def _capture_main(args: argparse.Namespace, db_path: Path) -> int:
    from iac_deployer_policy import capture

    if args.command == "capture" and not args.apply:
        steps = ", ".join(s.name for s in capture.fixture_steps(args.fixture))
        print(
            f"capture would run terraform in a copy of {args.fixture} ({steps}) against the "
            "active AWS session, creating and destroying real resources.\n"
            "Re-run with --apply to proceed.",
            file=sys.stderr,
        )
        return 2
    store = PermissionStore(connect(db_path, read_only=not args.write))
    try:
        if args.command == "capture":
            result = capture.capture(store, args.fixture, write=args.write, keep_dir=args.keep_dir)
        else:
            calls, logged = capture.parse_log(args.log.read_text("utf-8", errors="replace"))
            op = Operation(args.operation)
            observed = capture.attribute(calls, {}, op)
            version = Version.parse(logged) if logged else store.latest_version("aws")
            reports = capture.compare(
                store, observed, version=version, operations=sorted({o.operation for o in observed})
            )
            result = capture.report_dict(reports)
            if args.write:
                result["recorded"], result["skipped_types"] = capture.record(
                    store,
                    observed,
                    run_label=args.label or f"log:{args.log.name}",
                    version=version,
                )
    except (RuntimeError, LookupError) as exc:
        print(f"deppolicy-ingest: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    print(json.dumps(result, indent=1, sort_keys=True))
    return 0


def _fetch_analyzer_main(args: argparse.Namespace) -> int:
    from iac_deployer_policy.ingest.aws.analyzer_download import (
        AnalyzerDownloadError,
        ensure_analyzer,
    )

    try:
        path = ensure_analyzer(args.cache_dir or default_cache_dir(), repo=args.repo)
    except AnalyzerDownloadError as exc:
        print(f"deppolicy-ingest: {exc}", file=sys.stderr)
        return 1
    print(path)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "fetch-analyzer":
        return _fetch_analyzer_main(args)
    db_path = args.db or default_db_path()
    if args.command in ("capture", "capture-log"):
        return _capture_main(args, db_path)
    if args.command == "benchmark":
        return _benchmark_main(args, db_path)
    if args.command == "diff":
        return _diff_main(args, db_path)
    if args.command == "fetch-db":
        return _fetch_main(args, db_path)
    if args.command == "init-db":
        version = init_db(db_path)
        print(f"{db_path}: schema version {version}")
        return 0
    init_db(db_path)
    store = PermissionStore(connect(db_path))
    adapter = get_adapter(
        args.provider,
        cache_dir=args.cache_dir or default_cache_dir(),
        sdk_calls_file=args.sdk_calls,
    )
    try:
        status: dict[str, object] = {"provider": args.provider, "ingested": False}
        previous = store.latest_version(args.provider)
        status["previous_version"] = str(previous) if previous else None
        if args.catalog_only:
            output = format_catalog_result(ingest_catalog(store, adapter))
        elif args.if_new and previous is not None and adapter.latest_version() == previous:
            output = f"{args.provider} {previous} is already ingested; nothing to do"
            status.update({"version": str(previous), "changed": False})
        else:
            result = ingest(store, adapter)
            output = format_result(result)
            diff = result.permission_diff
            status.update(
                {
                    "ingested": True,
                    "version": str(result.version),
                    "changed": result.changed,
                    "permission_changes": diff["summary"] if diff else None,
                }
            )
            if args.diff_out and result.permission_diff is not None:
                from iac_deployer_policy.diff import to_markdown

                text = (
                    to_markdown(result.permission_diff)
                    if args.diff_out.suffix == ".md"
                    else json.dumps(result.permission_diff, indent=1, sort_keys=True)
                )
                args.diff_out.write_text(text + "\n", "utf-8")
    except RuntimeError as exc:  # IngestError, NotImplementedError, fetch errors
        print(f"deppolicy-ingest: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    if args.status_out:
        args.status_out.write_text(json.dumps(status, indent=1, sort_keys=True) + "\n")
    print(output)
    return 0


def format_catalog_result(result: CatalogResult) -> str:
    return "\n".join(
        [
            f"{result.cloud} action catalog ingested",
            f"  services:              {result.services}",
            f"  actions:               {result.actions}",
            f"  operations:            {result.operations}",
            f"  unresolved references: {len(result.unresolved)}",
        ]
    )


def format_result(result: IngestResult) -> str:
    lines = [
        f"{result.provider} {result.version}: "
        + ("changes ingested" if result.changed else "no changes"),
        f"  catalog actions:        {result.catalog_actions}",
        f"  resource types added:   {len(result.resource_types_added)}",
        f"  resource types removed: {len(result.resource_types_removed)}",
        f"  permissions added:      {len(result.permissions_added)}",
        f"  permissions removed:    {len(result.permissions_removed)}",
        f"  SDK calls added:        {len(result.sdk_calls_added)}",
        f"  SDK calls removed:      {len(result.sdk_calls_removed)}",
        f"  unmapped SDK calls:     {len(result.unmapped_calls)}",
        f"  warnings:               {len(result.warnings)}",
    ]
    if result.permission_diff is not None:
        d = result.permission_diff["summary"]
        lines.append(
            f"  vs {result.permission_diff['from_version']}: "
            f"{d['resource_types_changed']} types with permission changes "
            f"(+{d['permissions_added']} -{d['permissions_removed']} "
            f"~{d['permissions_changed']}), types +{d['resource_types_added']} "
            f"-{d['resource_types_removed']}"
        )
    lines += [f"  unmapped: {c}" for c in result.unmapped_calls]
    lines += [f"  warning: {w}" for w in result.warnings]
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
