"""Zero-dependency Solidity static security scanner in pure Python 3.

Detects high-signal smart contract vulnerability patterns in sub-millisecond time:
1. SWC-107: Potential CEI Reentrancy (external .call before state mutation)
2. SWC-115: Authorization through tx.origin
3. SWC-112: Dangerous delegatecall usage
4. SWC-104: Unchecked low-level call return value
5. SWC-103: Floating pragma (^0.x.x)
"""

from __future__ import annotations

import re
from dataclasses import dataclass

RULES: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    (
        "SWC-115",
        "HIGH",
        "Avoid tx.origin for authorization; use msg.sender instead.",
        re.compile(r"\btx\.origin\b"),
    ),
    (
        "SWC-112",
        "HIGH",
        "delegatecall executes external code in caller storage context; verify target trust.",
        re.compile(r"\.delegatecall\s*\("),
    ),
    (
        "SWC-103",
        "LOW",
        "Floating pragma detected; pin exact compiler version for production builds.",
        re.compile(r"pragma\s+solidity\s+\^"),
    ),
)

CALL_RE = re.compile(r"\.call\s*(\{[^}]*\})?\s*\(")
CHECKED_CALL_RE = re.compile(r"\(\s*bool\s+\w+\s*,")
STATE_WRITE_RE = re.compile(r"\b\w+\s*(\[[^\]]+\])?\s*(=|\+=|-=)\s*")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    line: int
    message: str


def scan_solidity(source: str) -> list[Finding]:
    """Scan Solidity source code and return deterministic security findings."""
    findings: list[Finding] = []
    lines = source.splitlines()

    external_call_line: int | None = None

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("*"):
            continue

        for rule_id, severity, message, pattern in RULES:
            if pattern.search(line):
                findings.append(Finding(rule_id, severity, idx, message))

        if CALL_RE.search(line):
            external_call_line = idx
            if not CHECKED_CALL_RE.search(line) and "require(" not in line:
                findings.append(
                    Finding(
                        "SWC-104",
                        "MEDIUM",
                        idx,
                        "Unchecked low-level .call() return value.",
                    )
                )
        elif external_call_line is not None and (idx - external_call_line) <= 6:
            if STATE_WRITE_RE.search(stripped) and not stripped.startswith("bool "):
                findings.append(
                    Finding(
                        "SWC-107",
                        "CRITICAL",
                        idx,
                        f"Potential CEI reentrancy: state mutation after external call on line {external_call_line}.",
                    )
                )
                external_call_line = None

    return findings
