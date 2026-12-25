#!/usr/bin/env python3
"""
CodeSentry - AI-Powered Secure Code Review Framework
Analyzes code against OWASP Top 10 (Web/Mobile/AI), ASVS, MASVS, and AISVS
By: 0xploitNinja

Usage:
    python codesentry.py scan --target ./src
    python codesentry.py scan --target https://github.com/org/repo
    python codesentry.py scan --target ./src --ai-provider anthropic --ai-key <KEY>
    python codesentry.py scan --target ./src --no-ai
"""

import argparse
import os
import sys
import time

# Ensure project modules are importable
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def load_env():
    """Load .env file from project directory if it exists."""
    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if os.path.isfile(env_path):
        with open(env_path, "r") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, _, value = line.partition("=")
                    value = value.strip().strip("'\"")
                    os.environ.setdefault(key.strip(), value)


load_env()

from scanner import CodeSentryScanner, ScanResult
from rules import ALL_RULES, EXTENSION_TO_LANGUAGE
from repo_handler import RepoHandler
from report_generator import ReportGenerator


BANNER = r"""
   ____          _      ____             _
  / ___|___   __| | ___/ ___|  ___ _ __ | |_ _ __ _   _
 | |   / _ \ / _` |/ _ \___ \ / _ \ '_ \| __| '__| | | |
 | |__| (_) | (_| |  __/___) |  __/ | | | |_| |  | |_| |
  \____\___/ \__,_|\___|____/ \___|_| |_|\__|_|   \__, |
                                                   |___/
  AI-Powered Secure Code Review Framework v1.0.0
  Standards: OWASP Top 10 (Web/Mobile/AI) | ASVS | MASVS | AISVS
  By: 0xploitNinja
"""


def print_banner():
    print("\033[36m" + BANNER + "\033[0m")


def print_status(msg, symbol="*"):
    symbols = {
        "*": "\033[34m[*]\033[0m",
        "+": "\033[32m[+]\033[0m",
        "-": "\033[31m[-]\033[0m",
        "!": "\033[33m[!]\033[0m",
    }
    print(f"  {symbols.get(symbol, symbol)} {msg}")


def run_scan(args):
    """Execute the scan pipeline."""
    print_banner()
    start = time.time()

    target = args.target
    repo_info = None
    cleanup_handler = None

    # Parse severity filter
    severity_filter = None
    if args.severity:
        severity_filter = [s.strip().capitalize() for s in args.severity.split(",")]

    # Parse standard filter
    standard_filter = None
    if args.standard:
        standard_filter = [s.strip().lower() for s in args.standard.split(",")]

    # Parse exclude dirs
    exclude_dirs = set()
    if args.exclude:
        exclude_dirs = {d.strip().rstrip("/") for d in args.exclude.split(",")}

    # ── Step 1: Resolve target ──
    handler = RepoHandler(token=args.token)

    if handler.is_remote(target):
        print_status(f"Remote repository detected: {target}")
        try:
            repo_info = handler.clone(target, branch=args.branch, sub_path=args.path)
            target = repo_info.local_path
            print_status(f"Cloned to temporary directory", "+")
            if repo_info.commit_sha:
                print_status(f"Commit: {repo_info.commit_sha}")
            if repo_info.branch:
                print_status(f"Branch: {repo_info.branch}")
            cleanup_handler = handler
        except RuntimeError as e:
            print_status(f"Clone failed: {e}", "-")
            sys.exit(1)
    else:
        if not os.path.exists(target):
            print_status(f"Target not found: {target}", "-")
            sys.exit(1)
        print_status(f"Local target: {target}")

    # ── Step 2: Static Analysis ──
    print_status("Running static analysis scan...")
    scanner = CodeSentryScanner(
        severity_filter=severity_filter,
        standard_filter=standard_filter,
        exclude_dirs=exclude_dirs,
    )

    result = scanner.scan(
        target,
        repo_url=repo_info.repo_url if repo_info else None,
        branch=repo_info.branch if repo_info else None,
        commit_sha=repo_info.commit_sha if repo_info else None,
    )

    print_status(f"Scanned {result.files_scanned:,} files ({result.lines_scanned:,} lines)", "+")
    print_status(f"Languages: {', '.join(result.languages_detected) or 'None detected'}")
    print_status(f"Static analysis found {len(result.findings)} findings")

    # ── Step 3: Two-Pass AI Analysis (if enabled) ──
    if not args.no_ai:
        ai_provider = args.ai_provider or os.environ.get("CODESENTRY_AI_PROVIDER", "")
        ai_key = args.ai_key or os.environ.get("CODESENTRY_AI_KEY", "")

        if ai_provider and (ai_key or ai_provider == "ollama"):
            try:
                from ai_analyzer import AIAnalyzer
                from scanner import Finding
                from rules import SecurityRule, StandardMapping
                from collections import defaultdict
                from pathlib import Path

                analyzer = AIAnalyzer(
                    provider=ai_provider,
                    api_key=ai_key,
                    model=args.ai_model or "",
                    base_url=args.ai_url or "",
                )

                # Group static findings by file
                findings_by_file = defaultdict(list)
                for f in result.findings:
                    findings_by_file[f.file_path].append(f)

                flagged_files = set(findings_by_file.keys())

                # Collect ALL scannable source files
                all_source_files = []
                for root, dirs, files in os.walk(target):
                    dirs[:] = [d for d in dirs if d not in {
                        "node_modules", ".git", "__pycache__", "venv", ".venv",
                        "vendor", "dist", "build", "target", ".next", "coverage",
                    }]
                    for fname in files:
                        fpath = os.path.join(root, fname)
                        ext = Path(fname).suffix.lower()
                        if ext in EXTENSION_TO_LANGUAGE:
                            rel = os.path.relpath(fpath, target)
                            all_source_files.append((rel, fpath, EXTENSION_TO_LANGUAGE[ext]))

                # ── Pass 2a: Quick triage on unflagged high-risk files ──
                unflagged_risky = [
                    (rel, full, lang) for rel, full, lang in all_source_files
                    if rel not in flagged_files and analyzer.is_high_risk_file(rel)
                ]

                if unflagged_risky:
                    print_status(f"Pass 2a: AI triage on {len(unflagged_risky)} high-risk unflagged files...")
                    triage_count = 0
                    ai_new_findings = 0
                    for rel_path, full_path, lang in unflagged_risky:
                        try:
                            with open(full_path, "r", encoding="utf-8", errors="ignore") as fh:
                                code = fh.read()
                            if len(code.strip()) < 50:  # Skip tiny files
                                continue

                            new_findings = analyzer.triage_file(rel_path, code, lang)
                            triage_count += 1

                            # Convert AI findings to Finding objects
                            for nf in new_findings:
                                result.finding_counter = len(result.findings) + 1
                                fid = f"CS-{len(result.findings)+1:04d}"
                                rule = SecurityRule(
                                    rule_id=f"CS-AI-NEW-{ai_new_findings+1:03d}",
                                    name=nf.get("name", "AI-Detected Vulnerability"),
                                    description=nf.get("description", ""),
                                    impact=nf.get("impact", ""),
                                    remediation=nf.get("remediation", ""),
                                    remediation_verification=nf.get("remediation_verification", ""),
                                    secure_example=nf.get("secure_example", ""),
                                    cwe=nf.get("cwe", "CWE-Unknown"),
                                    severity=nf.get("severity", "Medium"),
                                    confidence=nf.get("confidence", "Medium"),
                                    standards=StandardMapping(
                                        owasp_web=nf.get("owasp_web"),
                                        owasp_mobile=nf.get("owasp_mobile"),
                                        owasp_ai=nf.get("owasp_ai"),
                                        asvs=nf.get("asvs"),
                                        masvs=nf.get("masvs"),
                                        aisvs=nf.get("aisvs"),
                                    ),
                                )
                                finding = Finding(
                                    finding_id=fid,
                                    rule=rule,
                                    file_path=rel_path,
                                    line_number=nf.get("line_number", 0),
                                    matched_code=nf.get("secure_example", "")[:200],
                                    detection_source="AI Discovery",
                                    confidence=nf.get("confidence", "Medium"),
                                )
                                result.findings.append(finding)
                                ai_new_findings += 1

                        except Exception as e:
                            print_status(f"  Triage skipped {rel_path}: {e}", "!")

                    print_status(f"  Triaged {triage_count} files, found {ai_new_findings} new findings", "+")

                # ── Pass 2b: Deep validation on flagged files ──
                print_status(f"Pass 2b: AI deep validation on {len(flagged_files)} flagged files...")
                fp_removed = 0
                ai_deep_new = 0
                validated_count = 0

                for file_path, file_findings in findings_by_file.items():
                    try:
                        full_path = os.path.join(target, file_path)
                        if not os.path.isfile(full_path):
                            continue
                        with open(full_path, "r", encoding="utf-8", errors="ignore") as fh:
                            code = fh.read()
                        ext = os.path.splitext(file_path)[1].lower()
                        lang = EXTENSION_TO_LANGUAGE.get(ext, "")

                        confirmed, new_findings, false_positives = analyzer.deep_validate(
                            file_path, code, lang, file_findings
                        )
                        validated_count += 1

                        # Tag false positives — remove them from results
                        fp_names = {fp.get("static_name", fp.get("name", "")).lower()
                                    for fp in false_positives}
                        if fp_names:
                            before = len(result.findings)
                            result.findings = [
                                f for f in result.findings
                                if not (f.file_path == file_path
                                        and f.rule.name.lower() in fp_names)
                            ]
                            fp_removed += before - len(result.findings)

                        # Update detection source for validated findings
                        for f in result.findings:
                            if f.file_path == file_path:
                                f.detection_source = "Static Analysis + AI Confirmed"

                        # Add new findings discovered during deep analysis
                        for nf in new_findings:
                            fid = f"CS-{len(result.findings)+1:04d}"
                            rule = SecurityRule(
                                rule_id=f"CS-AI-DEEP-{ai_deep_new+1:03d}",
                                name=nf.get("name", "AI-Detected Vulnerability"),
                                description=nf.get("description", ""),
                                impact=nf.get("impact", ""),
                                remediation=nf.get("remediation", ""),
                                remediation_verification=nf.get("remediation_verification", ""),
                                secure_example=nf.get("secure_example", ""),
                                cwe=nf.get("cwe", "CWE-Unknown"),
                                severity=nf.get("severity", "Medium"),
                                confidence=nf.get("confidence", "Medium"),
                                standards=StandardMapping(
                                    owasp_web=nf.get("owasp_web"),
                                    owasp_mobile=nf.get("owasp_mobile"),
                                    owasp_ai=nf.get("owasp_ai"),
                                    asvs=nf.get("asvs"),
                                    masvs=nf.get("masvs"),
                                    aisvs=nf.get("aisvs"),
                                ),
                            )
                            finding = Finding(
                                finding_id=fid,
                                rule=rule,
                                file_path=file_path,
                                line_number=nf.get("line_number", 0),
                                matched_code=nf.get("secure_example", "")[:200],
                                detection_source="AI Deep Analysis",
                                confidence=nf.get("confidence", "Medium"),
                            )
                            result.findings.append(finding)
                            ai_deep_new += 1

                    except Exception as e:
                        print_status(f"  Deep analysis skipped {file_path}: {e}", "!")

                print_status(f"  Validated {validated_count} files", "+")
                if fp_removed:
                    print_status(f"  Removed {fp_removed} false positives", "+")
                if ai_deep_new:
                    print_status(f"  Found {ai_deep_new} additional vulnerabilities", "+")

                # Re-sort and re-number all findings
                severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
                result.findings.sort(key=lambda f: severity_order.get(f.rule.severity, 5))
                for i, f in enumerate(result.findings, 1):
                    f.finding_id = f"CS-{i:04d}"

                total_ai = len([f for f in result.findings if "AI" in f.detection_source])
                print_status(f"AI analysis complete: {total_ai} AI-touched findings, {fp_removed} FPs removed", "+")

            except Exception as e:
                print_status(f"AI analysis failed: {e}", "!")
                print_status("Continuing with static analysis results only", "!")
        else:
            if not args.no_ai:
                print_status("No AI provider configured. Use --ai-provider and --ai-key, or set CODESENTRY_AI_PROVIDER", "!")
                print_status("Running static analysis only", "!")

    # ── Step 4: Generate Reports ──
    output_dir = args.output or "reports"
    os.makedirs(output_dir, exist_ok=True)

    formats = [f.strip().lower() for f in (args.format or "html").split(",")]

    report_gen = ReportGenerator(result, output_dir=output_dir)

    if "html" in formats:
        html_path = report_gen.generate("codesentry_report.html")
        print_status(f"HTML report: {html_path}", "+")

    if "json" in formats:
        json_path = report_gen.generate_json("codesentry_report.json")
        print_status(f"JSON report: {json_path}", "+")

    # ── Step 5: Summary ──
    duration = time.time() - start
    print()
    print(f"  {'─' * 50}")
    print(f"  \033[1mScan Summary\033[0m")
    print(f"  {'─' * 50}")
    print(f"  Risk Level:    \033[1m{result.risk_score}\033[0m")
    print(f"  Total:         {len(result.findings)} findings")

    if result.critical_count:
        print(f"  Critical:      \033[31m{result.critical_count}\033[0m")
    if result.high_count:
        print(f"  High:          \033[33m{result.high_count}\033[0m")
    if result.medium_count:
        print(f"  Medium:        {result.medium_count}")
    if result.low_count:
        print(f"  Low:           {result.low_count}")
    if result.info_count:
        print(f"  Informational: {result.info_count}")

    print(f"  Duration:      {duration:.2f}s")
    print(f"  {'─' * 50}")
    print()

    # ── Cleanup ──
    if cleanup_handler:
        cleanup_handler.cleanup()
        print_status("Cleaned up temporary files", "+")

    # Exit with non-zero if critical/high findings (for CI/CD)
    if args.fail_on:
        fail_severities = [s.strip().capitalize() for s in args.fail_on.split(",")]
        for sev in fail_severities:
            count = sum(1 for f in result.findings if f.rule.severity == sev)
            if count > 0:
                print_status(f"Failing build: {count} {sev} findings detected", "-")
                sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        prog="codesentry",
        description="CodeSentry - AI-Powered Secure Code Review Framework",
    )
    subparsers = parser.add_subparsers(dest="command")

    # Scan command
    scan_parser = subparsers.add_parser("scan", help="Scan code for security vulnerabilities")

    # Target
    scan_parser.add_argument("--target", "-t", required=True,
                             help="Local path or remote repo URL (GitHub/GitLab/Bitbucket)")
    scan_parser.add_argument("--branch", "-b",
                             help="Branch to scan (remote repos)")
    scan_parser.add_argument("--path", "-p",
                             help="Sub-path within repo to scan")
    scan_parser.add_argument("--token",
                             help="Git access token for private repos (or set CODESENTRY_TOKEN)")

    # AI Configuration
    scan_parser.add_argument("--ai-provider",
                             choices=["anthropic", "openai", "gemini", "mistral", "ollama", "openai_compatible"],
                             help="AI provider for deep analysis")
    scan_parser.add_argument("--ai-key",
                             help="API key for AI provider (or set provider-specific env var)")
    scan_parser.add_argument("--ai-model",
                             help="Override default AI model")
    scan_parser.add_argument("--ai-url",
                             help="Custom API endpoint (for Ollama or OpenAI-compatible)")
    scan_parser.add_argument("--no-ai", action="store_true",
                             help="Skip AI analysis, static rules only")

    # Filtering
    scan_parser.add_argument("--severity", "-s",
                             help="Filter by severity: critical,high,medium,low,informational")
    scan_parser.add_argument("--standard",
                             help="Filter by standard: owasp_web,owasp_mobile,owasp_ai,asvs,masvs,aisvs")
    scan_parser.add_argument("--exclude", "-e",
                             help="Directories to exclude (comma-separated)")

    # Output
    scan_parser.add_argument("--output", "-o",
                             help="Output directory for reports (default: current directory)")
    scan_parser.add_argument("--format", "-f", default="html",
                             help="Output formats: html,json (comma-separated, default: html)")

    # CI/CD
    scan_parser.add_argument("--fail-on",
                             help="Exit non-zero if findings of these severities exist (e.g., critical,high)")

    args = parser.parse_args()

    if args.command == "scan":
        run_scan(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
