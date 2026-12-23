# PhishLens

A Python command-line email triage tool. Analyze local EML files, inspect reported authentication results and explain heuristic risk signals without fetching links, executing attachments or contacting a mail server.

## Setup

Python 3.10+ on Windows or Linux (including Kali/WSL2).

```sh
python -m pip install .
phishlens analyze samples/benign.eml
phishlens analyze samples/mismatched.eml --json report.json
python -m unittest discover -s tests -v
```

Use `python -m phishlens` if the console script is not on PATH. No third-party runtime dependencies.

## Analysis

- From / Reply-To domain comparison.
- Reported SPF, DKIM and DMARC failures (untrusted header claims, not cryptographic verification).
- Defanged URLs and indicators such as IP-literal hosts and cleartext links.
- Attachment names and content types; no execution or extraction.
- Explainable, capped 0–100 risk score and JSON output.

```text
EML -> MIME parser -> flags -> risk score -> CLI / JSON
```

Risk: low 0–24, medium 25–59, high 60–100. Missing authentication is unknown, not proof of spoofing. Legitimate messages can score high; a low score cannot establish safety.

## Privacy and limitations

Analyze only messages you are authorized to inspect. Reports contain sender and link metadata; redact before sharing. The tool reads no more than 20 MiB and retains at most 200 unique URLs. It is an educational triage aid rather than an antivirus, mail gateway or live reputation service. It does not verify DNS, authentication signatures, attachment contents or redirects.

Samples are synthetic and use reserved example domains and documentation IP addresses.

See [design notes](docs/design.md). Licensed under MIT.
