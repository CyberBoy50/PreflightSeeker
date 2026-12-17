"""Numbered detection rules. Original code; patterns are public formats."""
import re
from dataclasses import dataclass

@dataclass
class Rule:
    id: str
    name: str
    severity: str  # critical/high/medium/low
    pattern: re.Pattern
    evidence: str
    group: int = 0  # capture group holding the secret

def _r(id_, name, sev, pat, ev, group=0):
    return Rule(id_, name, sev, re.compile(pat), ev, group)

RULES = [
 _r("PF-001","OpenAI API key","critical",r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}\b","Starts with sk- / sk-proj- followed by a long key body (OpenAI key format)."),
 _r("PF-002","Anthropic API key","critical",r"\bsk-ant-[A-Za-z0-9_-]{20,}\b","Starts with sk-ant- (Anthropic key format)."),
 _r("PF-003","GitHub token","critical",r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b","GitHub token prefix ghp_/gho_/github_pat_ with long body."),
 _r("PF-004","AWS access key ID","critical",r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b","AKIA/ASIA + 16 chars (AWS access key ID format)."),
 _r("PF-005","Google API key","critical",r"\bAIza[0-9A-Za-z_-]{35}\b","AIza + 35 chars (Google API key format)."),
 _r("PF-006","Slack token","critical",r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b","xoxb-/xoxp- prefix (Slack token format)."),
 _r("PF-007","JWT","high",r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b","Three base64url parts starting eyJ (JSON Web Token)."),
 _r("PF-008","Bearer token","high",r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{16,})","'Bearer' followed by a long token value.",1),
 _r("PF-009","Private key block","critical",r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----","PEM private-key header. Never send this to any AI tool."),
 _r("PF-010","Password in text","high",r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*['\"]?([^\s'\"]{4,})","password/passwd/pwd assignment with a value.",1),
 _r("PF-011","Generic API key / secret assignment","high",r"(?i)\b(?:api[_-]?key|secret|access[_-]?token|auth[_-]?token)\s*[:=]\s*['\"]([^'\"]{8,})['\"]","api_key/secret/token assignment with a quoted value.",1),
 _r("PF-012","CNIC number","high",r"\b[0-9]{5}-[0-9]{7}-[0-9]\b","5-7-1 digit pattern (Pakistani CNIC format)."),
 _r("PF-013","Pakistani mobile","medium",r"(?:\+92|0)3[0-9]{2}[- ]?[0-9]{7}\b","03xx / +923xx mobile pattern."),
 _r("PF-014","Pakistani IBAN","high",r"\bPK[0-9]{2}[A-Z]{4}[0-9]{16}\b","PK IBAN shape; confirmed by mod-97 checksum before reporting."),
 _r("PF-015","Credit/debit card","high",r"\b(?:[0-9]{4}[- ]?){3}[0-9]{4}\b","16-digit card shape; confirmed by Luhn checksum before reporting."),
 _r("PF-016","Email address","low",r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b","Email address shape."),
]
RULES_BY_ID = {r.id: r for r in RULES}

def iban_valid(s):
    s = s.replace(" ", "").upper()
    if len(s) != 24 or not s.startswith("PK"):
        return False
    rearranged = s[4:] + s[:4]
    num = ""
    for ch in rearranged:
        num += str(int(ch, 36)) if ch.isalpha() else ch
    return int(num) % 97 == 1

def luhn_valid(s):
    digits = [int(c) for c in s if c.isdigit()]
    if len(digits) != 16:
        return False
    total, alt = 0, False
    for d in reversed(digits):
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0

VALIDATORS = {"PF-014": iban_valid, "PF-015": luhn_valid}
