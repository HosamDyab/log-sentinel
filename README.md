![log-sentinel, by Hosam Dyab](docs/banner.webp)

# log-sentinel

[![CI](https://github.com/HosamDyab/log-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/HosamDyab/log-sentinel/actions/workflows/ci.yml)

Finds attacks in SSH (`auth.log`) and web access logs (nginx, Apache) and maps each alert to MITRE ATT&CK. It is a small triage tool for the question "did someone attack this server, and did it work?". No dependencies.

![log-sentinel running in a terminal](docs/screenshot.webp)

## Install and run

```bash
git clone https://github.com/HosamDyab/log-sentinel && cd log-sentinel
pip install .
log-sentinel samples/auth.log samples/access.log --year 2026
```

The sample logs are synthetic and use documentation IP ranges. Output, shortened:

```text
35 events, 9 alerts

CRITICAL SSH login after brute force  [T1078]
         2026-03-14 02:11:52  203.0.113.45
         user 'deploy' logged in after 7 failures

HIGH     SQL injection attempt  [T1190]
         2026-03-14 09:12:01  198.51.100.7
         GET /products?id=1' OR 1=1-- -> 200

MEDIUM   Path traversal attempt  [T1190]
         2026-03-14 09:20:10  198.51.100.23
         GET /download?file=../../etc/passwd -> 403
```

## How it works

```mermaid
flowchart LR
    A[auth.log] --> P[Parsers]
    B[access.log] --> P
    P --> E[Events ordered by time]
    E --> D1[SSH<br/>sliding window]
    E --> D2[sudo<br/>sliding window]
    E --> D3[Web<br/>decode, then match]
    D1 --> R[Alerts by severity]
    D2 --> R
    D3 --> R
```

## Detections

| Alert | ATT&CK | Trigger |
|---|---|---|
| SSH login after brute force | T1078 | Success following 5 or more failures in the window |
| SSH brute force | T1110.001 | 5 failures from one address in 5 minutes |
| SSH attempts across many users | T1110.003 | 4 different usernames from one address |
| Repeated sudo failures | T1548.003 | 3 failures by one user |
| SQL injection, XSS, traversal, command injection, Log4Shell | T1190 | Signature on the decoded request |
| Known scanner user agent | T1595.002 | sqlmap, nikto, nuclei and others |
| Content discovery | T1595.003 | 15 responses with 404 in 5 minutes |

Three design choices matter in practice:

- **Severity follows the outcome.** A payload that got a 2xx answer ranks above one that was blocked.
- **URLs are decoded twice**, because double encoding is a common way around filters.
- **Log content is treated as hostile.** Attackers choose usernames and URLs, so a crafted username cannot spoof the source address, and terminal escape sequences are stripped from the output.

Thresholds are options (`--window`, `--ssh-failures`, `--not-found`). `--json` and `--fail-on` make it usable from cron or CI.

## Limits

Signatures miss obfuscated payloads and can flag harmless requests, for example a parameter that really contains `;id`. POST bodies are not in access logs, so attacks there stay invisible. Attacks spread over many addresses stay below the per-address thresholds. A 2xx answer means that a request needs a closer look, not that the attack succeeded.

## Tests

![Test run of log-sentinel, shortened](docs/tests.webp)

## Development

```bash
pip install -e ".[dev]"
pytest && ruff check .
```

MIT, see [LICENSE](LICENSE).
