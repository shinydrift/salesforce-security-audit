"""CLI orchestrator — discovers all checkers, runs them, and writes the HTML report."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Optional

from sf_audit import report as html_report
from sf_audit.base import Finding, SEVERITY_ORDER
from sf_audit.checkers import discover


def _fetch_org_info(org_alias: str) -> dict:
    """Query the Organization object for the org's display name."""
    cmd = [
        "sf", "data", "query",
        "--query", "SELECT Id, Name FROM Organization",
        "--json", "--target-org", org_alias,
    ]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        data = json.loads(r.stdout or "{}")
        records = data.get("result", {}).get("records", [])
        return records[0] if records else {}
    except Exception:
        return {}


def run(
    org_alias: Optional[str] = None,
    metadata_dir: Optional[Path] = None,
    output_path: Path = Path("audit-report.html"),
    categories: Optional[list[str]] = None,
) -> list[Finding]:
    """Discover and run all (or selected) checkers; write the HTML report.

    Args:
        org_alias:    Salesforce org alias for live SOQL mode.
        metadata_dir: Path to retrieved metadata XML for offline mode.
        output_path:  Destination for the HTML report.
        categories:   Optional allowlist of category_key values to run.
                      Raises SystemExit on unknown category keys.
    Returns:
        Combined list of findings from every checker that ran.
    """
    all_metas = discover()

    if categories:
        known = {m.category_key for m in all_metas}
        unknown = [c for c in categories if c not in known]
        if unknown:
            sys.exit(
                f"Error: unknown category key(s): {', '.join(unknown)}\n"
                f"Run --list-categories to see valid options."
            )
        metas = [m for m in all_metas if m.category_key in categories]
    else:
        metas = all_metas

    # Fetch org name up front so it's available regardless of which checkers run
    org_info: dict = _fetch_org_info(org_alias) if org_alias else {}

    all_findings: list[Finding] = []

    for meta in metas:
        print(f"  [*] {meta.category_name}...", file=sys.stderr)
        checker = meta.cls(org_alias=org_alias, metadata_dir=metadata_dir)
        findings = checker.run()
        all_findings.extend(findings)
        # Surface any SF CLI query failures as info findings
        for failed_soql in checker.query_failures:
            all_findings.append(Finding(
                category=meta.category_key,
                severity="info",
                title=f"Query failed during {meta.category_name} audit",
                description=(
                    "A SOQL query did not complete — results for this category may be incomplete."
                ),
                remediation="Check sf CLI authentication and org connectivity.",
                details=[f"Failed query: {failed_soql}"],
            ))

    html_report.generate(all_findings, metas, org_info, output_path)
    return all_findings


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="sf_security_audit",
        description="Salesforce Security Audit — modular, extensible HTML report generator.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  # Full audit against a connected org
  python sf_security_audit.py --org my-sandbox

  # Audit from previously extracted metadata only
  python sf_security_audit.py --metadata-dir ./force-app

  # Best coverage: live org data + metadata XML
  python sf_security_audit.py --org my-sandbox --metadata-dir ./force-app

  # Run only specific categories
  python sf_security_audit.py --org my-sandbox --categories user_permissions,api_login

  # List available categories
  python sf_security_audit.py --list-categories

  # Run a single checker standalone (outputs text or JSON)
  python -m sf_audit.checkers.sharing --org my-sandbox --format json

  # Extract metadata first, then audit
  sf project retrieve start \\
    --metadata Profile,PermissionSet,SharingRules,ConnectedApp,SecuritySettings \\
    --output-dir ./metadata --target-org my-sandbox
  python sf_security_audit.py --metadata-dir ./metadata
""",
    )
    parser.add_argument("--org", "-o",
                        help="Salesforce org alias or username (sf CLI must be authenticated)")
    parser.add_argument("--metadata-dir", "-m",
                        help="Path to directory containing retrieved Salesforce metadata XML")
    parser.add_argument("--output", "-r", default="audit-report.html",
                        help="Output HTML report path (default: audit-report.html)")
    parser.add_argument("--categories", "-c",
                        help="Comma-separated category keys to run (default: all)")
    parser.add_argument("--list-categories", action="store_true",
                        help="List available audit categories and exit")

    args = parser.parse_args()

    if args.list_categories:
        print("Available audit categories:")
        for meta in discover():
            print(f"  {meta.category_key:30s}  {meta.category_name}")
        return

    if not args.org and not args.metadata_dir:
        parser.error("Provide at least one of --org <alias> or --metadata-dir <path>.")

    metadata_dir: Optional[Path] = None
    if args.metadata_dir:
        metadata_dir = Path(args.metadata_dir)
        if not metadata_dir.exists():
            sys.exit(f"Error: metadata directory '{metadata_dir}' does not exist.")

    categories: Optional[list[str]] = None
    if args.categories:
        categories = [c.strip() for c in args.categories.split(",")]

    output_path = Path(args.output)

    print("Salesforce Security Audit", file=sys.stderr)
    print("=" * 40, file=sys.stderr)
    if args.org:
        print(f"  Org alias : {args.org}", file=sys.stderr)
    if metadata_dir:
        print(f"  Metadata  : {metadata_dir}", file=sys.stderr)
    if categories:
        print(f"  Categories: {', '.join(categories)}", file=sys.stderr)
    print(f"  Output    : {output_path}", file=sys.stderr)
    print("", file=sys.stderr)

    findings = run(
        org_alias=args.org,
        metadata_dir=metadata_dir,
        output_path=output_path,
        categories=categories,
    )

    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    print("", file=sys.stderr)
    print(f"Audit complete — {len(findings)} finding(s):", file=sys.stderr)
    for sev in ["critical", "high", "medium", "low", "info"]:
        if counts.get(sev, 0):
            print(f"  {sev.upper():8s}: {counts[sev]}", file=sys.stderr)
    print(f"\nReport: {output_path.resolve()}", file=sys.stderr)
