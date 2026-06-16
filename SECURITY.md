# Security

## Threat model

responseloop parses forensic artifacts that originate from a compromised host,
so every evidence file is treated as attacker-controlled input:

- Artifacts are read with a hard size ceiling (`MAX_ARTIFACT_BYTES`) and lenient
  decoding, so a malformed or oversized file cannot exhaust memory or abort a run.
- Analyzers never execute, import, or `eval` artifact content, and never pass it
  to a shell.
- Case manifests validate that every referenced path resolves inside the
  repository, blocking path traversal.
- The only subprocess in the codebase is `docker cp` in `acquire.py`. It runs
  with a list-form argv (never a shell), a regex-validated container name, and an
  absolute-path check on the source.

## Scanning

CI runs on every push and pull request:

- `ruff` with the `S` (flake8-bandit) ruleset, plus `bandit` over `src/`.
- `pip-audit` for known-vulnerable dependencies.
- `mypy --strict`.
- `zizmor` over the workflows and `gitleaks` over git history.

`# nosec` is used only at the single justified subprocess site, with the
rationale in an adjacent comment. There are no blanket skips.

## Reporting

This is a portfolio project. Open an issue for anything you find.
