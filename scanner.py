"""
CodeSentry - Static Analysis Scanner Engine
Pattern-based vulnerability detection mapped to security standards
By: 0xploitNinja
"""

import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from rules import (
    ALL_RULES,
    EXTENSION_TO_LANGUAGE,
    SKIP_DIRECTORIES,
    SecurityRule,
)


@dataclass
class Finding:
    finding_id: str             # CS-0001
    rule: SecurityRule
    file_path: str
    line_number: int
    matched_code: str
    detection_source: str = "Static Analysis"
    confidence: str = "High"


@dataclass
class ScanResult:
    target: str
    scan_date: str
    scan_duration: float
    files_scanned: int
    lines_scanned: int
    languages_detected: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    files_with_findings: int = 0
    commit_sha: Optional[str] = None
    branch: Optional[str] = None
    repo_url: Optional[str] = None

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.rule.severity == "Critical")

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.rule.severity == "High")

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.rule.severity == "Medium")

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.rule.severity == "Low")

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.rule.severity == "Informational")

    @property
    def risk_score(self) -> str:
        if self.critical_count > 0:
            return "Critical"
        elif self.high_count > 0:
            return "High"
        elif self.medium_count > 0:
            return "Medium"
        elif self.low_count > 0:
            return "Low"
        return "Clean"

    @property
    def code_contexts(self) -> set:
        """Detect what type of code is being analyzed based on findings."""
        contexts = set()
        for f in self.findings:
            if f.rule.standards.owasp_web or f.rule.standards.asvs:
                contexts.add("web")
            if f.rule.standards.owasp_mobile or f.rule.standards.masvs:
                contexts.add("mobile")
            if f.rule.standards.owasp_ai or f.rule.standards.aisvs:
                contexts.add("ai")
        # If no findings, detect from languages
        if not contexts:
            mobile_langs = {"kotlin", "swift", "objectivec"}
            if mobile_langs & set(self.languages_detected):
                contexts.add("mobile")
            if set(self.languages_detected) - mobile_langs:
                contexts.add("web")
        return contexts or {"web"}

    @property
    def pass_rate(self) -> float:
        """Calculate compliance pass rate based on standards checked vs failed."""
        from rules import ALL_RULES
        total_rules = len(ALL_RULES)
        failed_rules = len({f.rule.rule_id for f in self.findings})
        if total_rules == 0:
            return 100.0
        return round(((total_rules - failed_rules) / total_rules) * 100, 1)


class CodeSentryScanner:
    """Core scanning engine for CodeSentry."""

    def __init__(self, rules=None, severity_filter=None, standard_filter=None,
                 exclude_dirs=None, max_file_size_mb=10):
        self.rules = rules or ALL_RULES
        self.severity_filter = severity_filter  # e.g., ["Critical", "High"]
        self.standard_filter = standard_filter  # e.g., ["owasp_web", "asvs"]
        self.exclude_dirs = exclude_dirs or set()
        self.max_file_size = max_file_size_mb * 1024 * 1024
        self.finding_counter = 0

        # Apply filters
        if self.severity_filter:
            self.rules = [r for r in self.rules if r.severity in self.severity_filter]
        if self.standard_filter:
            self.rules = [r for r in self.rules if self._rule_matches_standard(r)]

    def _rule_matches_standard(self, rule: SecurityRule) -> bool:
        """Check if a rule maps to any of the filtered standards."""
        for std in self.standard_filter:
            if std == "owasp_web" and rule.standards.owasp_web:
                return True
            if std == "owasp_mobile" and rule.standards.owasp_mobile:
                return True
            if std == "owasp_ai" and rule.standards.owasp_ai:
                return True
            if std == "asvs" and rule.standards.asvs:
                return True
            if std == "masvs" and rule.standards.masvs:
                return True
            if std == "aisvs" and rule.standards.aisvs:
                return True
        return False

    def _next_finding_id(self) -> str:
        """Generate the next sequential finding ID."""
        self.finding_counter += 1
        return f"CS-{self.finding_counter:04d}"

    def _should_skip_dir(self, dir_name: str) -> bool:
        """Check if a directory should be skipped."""
        return dir_name in SKIP_DIRECTORIES or dir_name in self.exclude_dirs

    def _get_language(self, file_path: str) -> Optional[str]:
        """Determine the language from file extension."""
        ext = Path(file_path).suffix.lower()
        return EXTENSION_TO_LANGUAGE.get(ext)

    def _is_scannable(self, file_path: str) -> bool:
        """Check if a file should be scanned."""
        ext = Path(file_path).suffix.lower()
        if ext not in EXTENSION_TO_LANGUAGE:
            return False
        try:
            if os.path.getsize(file_path) > self.max_file_size:
                return False
        except OSError:
            return False
        return True

    def _scan_file(self, file_path: str, language: str) -> list:
        """Scan a single file against all applicable rules."""
        findings = []
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
                lines = content.split("\n")
        except (IOError, OSError):
            return findings

        for rule in self.rules:
            # Skip rules that don't apply to this language
            if rule.languages and language not in rule.languages:
                continue

            for pattern in rule.patterns:
                try:
                    for match in re.finditer(pattern, content, re.IGNORECASE | re.MULTILINE):
                        # Calculate line number
                        line_num = content[:match.start()].count("\n") + 1
                        # Get the matched line (trimmed)
                        if 0 < line_num <= len(lines):
                            matched_line = lines[line_num - 1].strip()
                        else:
                            matched_line = match.group(0).strip()

                        # Avoid duplicate findings for the same rule on the same line
                        already_found = any(
                            f.rule.rule_id == rule.rule_id
                            and f.line_number == line_num
                            and f.file_path == file_path
                            for f in findings
                        )
                        if not already_found:
                            finding = Finding(
                                finding_id=self._next_finding_id(),
                                rule=rule,
                                file_path=file_path,
                                line_number=line_num,
                                matched_code=matched_line[:300],  # Limit code length
                                detection_source=rule.detection_source,
                                confidence=rule.confidence,
                            )
                            findings.append(finding)
                except re.error:
                    continue

        return findings

    def scan(self, target_path: str, repo_url=None, branch=None, commit_sha=None) -> ScanResult:
        """Scan a directory or file for security vulnerabilities."""
        start_time = time.time()
        all_findings = []
        files_scanned = 0
        lines_scanned = 0
        languages_seen = set()
        files_with_issues = set()

        target = Path(target_path)

        if target.is_file():
            # Single file scan
            language = self._get_language(str(target))
            if language:
                languages_seen.add(language)
                files_scanned = 1
                try:
                    with open(target, "r", encoding="utf-8", errors="ignore") as f:
                        lines_scanned = sum(1 for _ in f)
                except (IOError, OSError):
                    pass
                findings = self._scan_file(str(target), language)
                if findings:
                    files_with_issues.add(str(target))
                all_findings.extend(findings)
        elif target.is_dir():
            # Directory scan
            for root, dirs, files in os.walk(target):
                # Filter out directories to skip
                dirs[:] = [d for d in dirs if not self._should_skip_dir(d)]

                for filename in files:
                    file_path = os.path.join(root, filename)

                    if not self._is_scannable(file_path):
                        continue

                    language = self._get_language(file_path)
                    if not language:
                        continue

                    languages_seen.add(language)
                    files_scanned += 1

                    try:
                        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                            file_lines = f.readlines()
                            lines_scanned += len(file_lines)
                    except (IOError, OSError):
                        continue

                    # Make path relative for cleaner reporting
                    rel_path = os.path.relpath(file_path, target_path)
                    findings = self._scan_file(file_path, language)

                    # Update file paths to relative
                    for finding in findings:
                        finding.file_path = rel_path

                    if findings:
                        files_with_issues.add(rel_path)
                    all_findings.extend(findings)

        scan_duration = time.time() - start_time

        # Sort findings by severity
        severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
        all_findings.sort(key=lambda f: severity_order.get(f.rule.severity, 5))

        # Re-number findings sequentially after sorting
        for i, finding in enumerate(all_findings, 1):
            finding.finding_id = f"CS-{i:04d}"

        return ScanResult(
            target=str(target_path),
            scan_date=time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
            scan_duration=round(scan_duration, 2),
            files_scanned=files_scanned,
            lines_scanned=lines_scanned,
            languages_detected=sorted(languages_seen),
            findings=all_findings,
            files_with_findings=len(files_with_issues),
            commit_sha=commit_sha,
            branch=branch,
            repo_url=repo_url,
        )
