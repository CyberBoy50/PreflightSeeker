"""Scan + redact. Findings never store the secret value itself."""
from dataclasses import dataclass
from .rules import RULES, VALIDATORS

@dataclass
class Finding:
    rule_id: str
    name: str
    severity: str
    evidence: str
    start: int
    end: int
    line: int

def scan(text):
    findings = []
    for rule in RULES:
        for m in rule.pattern.finditer(text):
            value = m.group(rule.group)
            validator = VALIDATORS.get(rule.id)
            if validator and not validator(value):
                continue
            start, end = m.span(rule.group)
            # Skip our own placeholders
            if value.startswith("[REDACTED:"):
                continue
            findings.append(Finding(rule.id, rule.name, rule.severity,
                                    rule.evidence, start, end,
                                    text.count("\n", 0, start) + 1))
    # De-overlap: keep earliest start, longest span, highest severity order
    findings.sort(key=lambda f: (f.start, -(f.end - f.start)))
    kept, last_end = [], -1
    for f in findings:
        if f.start >= last_end:
            kept.append(f)
            last_end = f.end
    return kept

def redact(text, findings=None):
    if findings is None:
        findings = scan(text)
    out, pos = [], 0
    for f in findings:
        out.append(text[pos:f.start])
        out.append(f"[REDACTED:{f.rule_id}]")
        pos = f.end
    out.append(text[pos:])
    return "".join(out)

SEV_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

def highest_severity(findings):
    if not findings:
        return "none"
    return max(findings, key=lambda f: SEV_ORDER[f.severity]).severity

def report(findings):
    lines = []
    lines.append("PreflightSeeker — bhejny se pehle check / pre-send check")
    if not findings:
        lines.append("Koi secret nahi mila. / No secrets found. Safe to send.")
        return "\n".join(lines)
    lines.append(f"{len(findings)} cheezain mili jo AI ko nahi bhejni chahiye / "
                 f"{len(findings)} item(s) that should not be sent to an AI tool:")
    for f in findings:
        lines.append(f"  [{f.rule_id}] {f.name} — severity: {f.severity}, line {f.line}")
        lines.append(f"      Kyun / Why: {f.evidence}")
    lines.append(f"Sab se zyada severity / Highest severity: {highest_severity(findings)}")
    lines.append("Note: report mein secret khud kabhi nahi likha jata. / "
                 "The secret itself is never printed in this report.")
    return "\n".join(lines)
