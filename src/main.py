"""Main entry point for the Protobuf Schema Diff MCP Apify Actor."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from apify import Actor

from .proto_engine import (
    DEFAULT_BASELINE_PROTO,
    DEFAULT_CANDIDATE_PROTO,
    ProtoParseError,
    diff_protos,
    lint_proto,
    parse_proto,
)
from .ssrf_fetch import RemoteFetchError, SSRFValidationError, fetch_remote_text

ACTOR_SLUG = 'protobuf-schema-diff-mcp'
PRIMARY_EVENT = 'schema-diffed'
USER_AGENT = f'Apify-{ACTOR_SLUG}/0.1 (+https://apify.com/quickdraw/{ACTOR_SLUG})'


async def charge_primary_event(count: int) -> int:
    """Charge Pay-Per-Event units only in live mode when a schema operation succeeds."""
    if count <= 0:
        return 0
    try:
        await Actor.charge(event_name=PRIMARY_EVENT, count=count)
        Actor.log.info(f"Charged PPE event '{PRIMARY_EVENT}' x{count}")
    except Exception as exc:  # noqa: BLE001 - safe fallback when PPE is not configured locally
        Actor.log.debug(f'Pay-Per-Event charge skipped locally: {exc}')
    return count


def _clean_optional_url(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError('Optional URL fields must be strings.')
    cleaned = value.strip()
    return cleaned or None


def _count_severities(items: list[dict[str, Any]]) -> dict[str, int]:
    counts = {'breaking': 0, 'warning': 0, 'info': 0}
    for item in items:
        sev = item.get('severity', 'info')
        counts[sev] = counts.get(sev, 0) + 1
    return counts


async def main() -> None:
    """Run the Protobuf Schema Diff MCP Apify Actor."""
    async with Actor:
        started_at = datetime.now(timezone.utc)
        raw_input = await Actor.get_input() or {}

        if not isinstance(raw_input, dict):
            await Actor.fail(status_message='Actor input must be a JSON object.')
            return

        dry_run = bool(raw_input.get('dryRun', True))
        lint_only = bool(raw_input.get('lintOnly', False))
        include_ast = bool(raw_input.get('includeAst', True))
        fail_on_breaking = bool(raw_input.get('failOnBreaking', True))

        try:
            baseline_url = _clean_optional_url(raw_input.get('baselineUrl'))
            candidate_url = _clean_optional_url(raw_input.get('candidateUrl'))
        except ValueError as exc:
            await Actor.fail(status_message=str(exc))
            return

        baseline_proto = raw_input.get('baselineProto')
        candidate_proto = raw_input.get('candidateProto')

        if not baseline_url and (not isinstance(baseline_proto, str) or not baseline_proto.strip()):
            baseline_proto = DEFAULT_BASELINE_PROTO
        if not candidate_url and (not isinstance(candidate_proto, str) or not candidate_proto.strip()):
            candidate_proto = DEFAULT_CANDIDATE_PROTO

        try:
            if candidate_url:
                _, candidate_proto = await fetch_remote_text(candidate_url, user_agent=USER_AGENT)
            if not lint_only and baseline_url:
                _, baseline_proto = await fetch_remote_text(baseline_url, user_agent=USER_AGENT)
        except (SSRFValidationError, RemoteFetchError) as exc:
            await Actor.fail(status_message=f'Remote .proto fetch failed: {exc}')
            return

        mode = 'lint' if lint_only else 'diff'
        Actor.log.info(
            f'Starting {ACTOR_SLUG}: mode={mode} | includeAst={include_ast} | '
            f'failOnBreaking={fail_on_breaking} | dryRun={dry_run}'
        )

        try:
            candidate_ast = parse_proto(candidate_proto)
            baseline_ast = None if lint_only else parse_proto(baseline_proto)
        except ProtoParseError as exc:
            await Actor.fail(status_message=f'Protobuf parse error: {exc}')
            return

        lint_findings = lint_proto(candidate_ast)
        diff_findings = [] if lint_only else diff_protos(baseline_ast, candidate_ast)

        diff_counts = _count_severities(diff_findings)
        lint_counts = _count_severities(lint_findings)
        total_breaking = diff_counts['breaking'] + lint_counts['breaking']
        ci_passed = not (fail_on_breaking and total_breaking > 0)

        record = {
            'mode': mode,
            'ciGate': {
                'passed': ci_passed,
                'failOnBreaking': fail_on_breaking,
                'breakingCount': total_breaking,
                'warningCount': diff_counts['warning'] + lint_counts['warning'],
                'infoCount': diff_counts['info'] + lint_counts['info'],
            },
            'summary': {
                'baselinePackage': baseline_ast.get('package') if baseline_ast else None,
                'candidatePackage': candidate_ast.get('package'),
                'baselineSyntax': baseline_ast.get('syntax') if baseline_ast else None,
                'candidateSyntax': candidate_ast.get('syntax'),
                'diffCounts': diff_counts,
                'lintCounts': lint_counts,
                'totalDiffFindings': len(diff_findings),
                'totalLintFindings': len(lint_findings),
            },
            'findings': diff_findings,
            'lintFindings': lint_findings,
            'baselineAst': baseline_ast if include_ast else None,
            'candidateAst': candidate_ast if include_ast else None,
            'status': 'dry_run_validated' if dry_run else 'succeeded',
            'dryRun': dry_run,
        }

        await Actor.push_data(record)

        billed_count = 0
        if not dry_run:
            billed_count = await charge_primary_event(1)

        finished_at = datetime.now(timezone.utc)
        output_summary = {
            'actor': ACTOR_SLUG,
            'mode': mode,
            'dryRun': dry_run,
            'billedEvent': PRIMARY_EVENT if billed_count > 0 else None,
            'billedCount': billed_count,
            'ciGate': record['ciGate'],
            'summary': record['summary'],
            'durationSeconds': round((finished_at - started_at).total_seconds(), 3),
            'finishedAt': finished_at.isoformat(),
        }
        await Actor.set_value('OUTPUT', output_summary)
        Actor.log.info(
            f'Completed {ACTOR_SLUG}: breaking={total_breaking} | ciPassed={ci_passed} | '
            f'billedCount={billed_count} | dryRun={dry_run}'
        )
