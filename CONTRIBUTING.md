# Contributing

Thank you for helping with eval-guardrail-hitl-adapter.

1. Open a pull request against `main`. Do not push to `main` directly.
2. Keep the default path local. The offline transport writes tickets and receipts to disk. Do not require a live API for the core commands.
3. Keep receipt wording stable: SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.
4. Run the same checks CI runs:

```bash
python -m pip install -e ".[dev]"
python -m ruff check src tests scripts
python -m pytest -q
python scripts/check_wording.py
python scripts/check_readme_standard.py --no-hosted-table
python scripts/prove_repo_checks.py
sha256sum -c SHA256SUMS.txt
```

5. Fill in the pull request template. The Proof section is required: screenshots or real command output, plus the commit SHA.

Public copy must follow the Hi Vibes wording rules.

By contributing, you agree that your contribution is licensed under the MIT License.
