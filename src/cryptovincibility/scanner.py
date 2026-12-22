"""Lightweight repository crypto-discovery scanner for FDE onboarding."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

_SCAN_EXTENSIONS = {".py", ".js", ".ts", ".go", ".java", ".rb", ".rs"}
_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", "dist", "build"}

_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    ("weak-hash-md5", "high", re.compile(r"\b(?:hashlib\.md5|crypto\.createHash\(['\"]md5|MessageDigest\.getInstance\(['\"]MD5)", re.IGNORECASE)),
    ("weak-hash-sha1", "high", re.compile(r"\b(?:hashlib\.sha1|crypto\.createHash\(['\"]sha1|MessageDigest\.getInstance\(['\"]SHA-?1)", re.IGNORECASE)),
    ("weak-cipher-ecb", "critical", re.compile(r"\b(?:MODE_ECB|AES/ECB|aes-\d+-ecb)\b", re.IGNORECASE)),
    ("weak-cipher-des", "critical", re.compile(r"\b(?:DES3?|TripleDES|des-ede3|Cipher\.getInstance\(['\"]DES)\b")),
    ("legacy-rsa-pkcs1v15", "medium", re.compile(r"\bPKCS1v15\b")),
    ("legacy-fernet", "medium", re.compile(r"\bFernet\b")),
    ("legacy-aes-128", "medium", re.compile(r"\b(?:aes-128-gcm|aes-128-cbc|AES_128)\b", re.IGNORECASE)),
]


@dataclass(frozen=True, slots=True)
class ScanFinding:
    file: str
    line: int
    rule_id: str
    severity: str
    snippet: str


@dataclass(frozen=True, slots=True)
class ScanReport:
    files_scanned: int
    findings: list[ScanFinding]
    by_rule: dict[str, int]
    by_severity: dict[str, int]


def scan_directory(root_path: str | Path) -> ScanReport:
    """Scan a codebase for legacy/weak cryptographic primitives."""
    root = Path(root_path)
    findings: list[ScanFinding] = []
    by_rule: Counter[str] = Counter()
    by_severity: Counter[str] = Counter()
    files_scanned = 0

    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in _SCAN_EXTENSIONS:
            continue

        files_scanned += 1
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue

        rel = str(path.relative_to(root))
        for lineno, line in enumerate(lines, start=1):
            for rule_id, severity, pattern in _RULES:
                if pattern.search(line):
                    findings.append(
                        ScanFinding(
                            file=rel,
                            line=lineno,
                            rule_id=rule_id,
                            severity=severity,
                            snippet=line.strip()[:120],
                        )
                    )
                    by_rule[rule_id] += 1
                    by_severity[severity] += 1

    return ScanReport(
        files_scanned=files_scanned,
        findings=findings,
        by_rule=dict(by_rule),
        by_severity=dict(by_severity),
    )
