![secret-scanner, by Hosam Dyab](docs/banner.webp)

# secret-scanner

[![CI](https://github.com/HosamDyab/secret-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/HosamDyab/secret-scanner/actions/workflows/ci.yml)

Finds passwords, tokens and private keys in source code, and in the full git history, where deleted secrets live on. No dependencies.

![secret-scanner running in a terminal](docs/screenshot.webp)

### [Try it in your browser](https://hosamdyab.github.io/lab/)

Paste your own text and see the result. Nothing is sent anywhere: the browser version gives the same answers as this Python version.

## Install and run

```bash
pip install git+https://github.com/HosamDyab/secret-scanner
secret-scanner .                # working tree
secret-scanner . --history      # every commit on every branch
secret-scanner . --staged       # only what is about to be committed
```

```text
HIGH   aws-access-key   app/config.py:12 @ 3f9c1e7a2b40  AKIA************
MEDIUM generic-secret   deploy/settings.yml:4  q9X2************
2 secret(s) found
```

Values are masked, so the report does not become the next leak.

## How it works

```mermaid
flowchart LR
    T[Working tree] --> L[Lines]
    H[git log -p --all] --> L
    S[git diff --cached] --> L
    L --> R[10 rules]
    R --> E{Entropy high enough?}
    E -->|yes| P{Placeholder?}
    P -->|no| F[Finding]
```

## What it finds

AWS, GitHub, GitLab, Slack, Stripe and Google keys, private keys, JSON Web Tokens, credentials inside URLs, and generic assignments such as `db_password = "..."`.

Known key formats are matched exactly. The generic rule also measures Shannon entropy, because `"q9X2vLm8Rt4Z"` is probably a secret and `"changeme123"` is not. A false positive is silenced with the comment `secret-scanner: ignore`.

## Use it in your project

**GitHub Actions**, one step, checks every push:

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
- uses: HosamDyab/secret-scanner@v1
  with:
    history: true
```

**Pre-commit hook**, stops a secret before it is committed:

```yaml
repos:
  - repo: https://github.com/HosamDyab/secret-scanner
    rev: v1
    hooks:
      - id: secret-scanner
```

## If it finds something

Revoke the key first. Removing it from the code, or even from the history, does not help once it was pushed: assume it has been copied.

## Limits

Passwords made of ordinary words have low entropy and are missed. Keys are not tested against the provider, so an old and already revoked key is still reported. Merge commits are not inspected.

## Tests

![Test run of secret-scanner, shortened](docs/tests.webp)

## Development

```bash
pip install -e ".[dev]"
pytest && ruff check .
```

MIT, see [LICENSE](LICENSE).
