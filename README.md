# PreflightSeeker

**AI ko bhejne se pehle check karo — scan your prompt for secrets before it leaves your machine.**

PreflightSeeker is a zero-dependency Python tool that checks a prompt, file or
live LLM request for API keys, tokens, passwords and Pakistan PII (CNIC, PK
mobile, PK IBAN) *before* you send it to any AI tool. It can report findings,
redact them to stable `[REDACTED:PF-xxx]` placeholders, block with a non-zero
exit code, or sit as a tiny localhost proxy in front of an OpenAI-compatible
endpoint and redact/block (HTTP 409) before forwarding.

Reports are bilingual-friendly (Roman Urdu + English) and **never print the
secret itself**.

- **16 numbered rules (PF-001 … PF-016)**, each with severity and evidence
  explaining *why* it fired
- OpenAI, Anthropic, GitHub, AWS, Google, Slack keys, JWTs, bearer tokens,
  private-key blocks, passwords and generic secret assignments
- Pakistan layer: CNIC, PK mobile, PK IBAN with real mod-97 checksum,
  cards with Luhn validation
- Optional localhost proxy (stdlib only, binds `127.0.0.1` by default)
- **Zero dependencies**: Python 3.10+ standard library only

## Upstream

PreflightSeeker is an independent upgrade inspired by the public concept of
**[ghuntley/preflight](https://github.com/ghuntley/preflight)** (MIT License) —
a Rust local proxy that inspects outbound LLM requests for secrets, redacting
to `[REDACTED:rule-id]` or blocking with HTTP 409. Upstream needs a Nix
toolchain and a second proxy; PreflightSeeker rewrites the idea from scratch
in dependency-free Python, adds a pre-send CLI check and the Pakistan PII
layer, and needs nothing installed. **No upstream code is copied.**

## Quick start (step by step)

You need: Python 3.10 or newer. Nothing else — no `pip install`, no API key,
fully offline (proxy mode only talks to the upstream you configure).

**Step 1 — Download the tool**

```bash
git clone https://github.com/CyberBoy50/PreflightSeeker.git
cd PreflightSeeker
```

**Step 2 — Check it runs**

```bash
python3 -m preflightseeker --version
```

You should see:

```
PreflightSeeker 1.0.0
```

**Step 3 — Run the included example**

```bash
python3 -m preflightseeker scan examples/prompt.txt
```

You should see a report listing **7 items** (fake OpenAI key, GitHub token,
password, CNIC, mobile, IBAN, email), highest severity `critical`, and the
command exits with code 2 because secrets were found.

**Step 4 — Get a safe, redacted copy**

```bash
python3 -m preflightseeker redact examples/prompt.txt
```

You should see the same prompt with every secret replaced, e.g.
`OPENAI key: [REDACTED:PF-001]`. That version is safe to paste into an AI tool.

**Step 5 — Check your own prompt before sending**

```bash
python3 -m preflightseeker scan my-prompt.txt
echo "mera prompt yahan" | python3 -m preflightseeker check -
```

`check` exits 0 when clean and 2 when secrets are found — handy in scripts.

**Step 6 (optional) — Proxy mode for AI tools**

```bash
python3 -m preflightseeker proxy --upstream https://api.openai.com --mode redact
```

You should see `PreflightSeeker proxy on http://127.0.0.1:8787`. Point your
AI tool's base URL at `http://127.0.0.1:8787`; requests are inspected,
redacted (or blocked with HTTP 409 in `--mode block`), then forwarded.

**Step 7 — See all rules / run tests**

```bash
python3 -m preflightseeker rules
python3 -m unittest discover -s tests
```

You should see PF-001 … PF-016 listed, and `Ran 25 tests ... OK`.

## Authorized use only

**AUTHORIZED USE ONLY** — use PreflightSeeker on your own prompts, files and
traffic, or systems you have written permission to test. It is a defensive
pre-send check, not a tool for extracting other people's secrets.

## Honest limits

- Pattern-based: a secret in an unusual format, split across lines, encoded
  (base64/hex) or inside an image/PDF will not be caught. No OCR.
- CNIC/mobile are format checks, not identity verification. IBAN and card
  findings are checksum-confirmed; other rules can false-positive on
  look-alike strings.
- Proxy mode forwards plain HTTP to the upstream you configure and does not
  handle streaming responses specially; it is a local safety gate, not a
  production gateway. Keep it bound to `127.0.0.1`.
- Redaction protects the copy you send; the original secret still exists
  wherever you pasted it from — rotate any key you may have already shared.

## License

MIT — see [LICENSE](LICENSE).
