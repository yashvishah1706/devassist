# DevAssist: AI in the development process for a health insurer

Three tools that put AI into a development team's everyday work without
letting member health information leave the building. Each runs from the
command line and inside the CI pipeline.

| Tool | What it does |
|---|---|
| **Privacy guard** (`devassist/phi.py`, `llm.py`) | Every prompt goes through one path. It swaps out SSNs, member IDs, claim IDs, dates of birth, phone numbers, emails, diagnosis codes and names for stable tokens, and **refuses to send** if anything still looks like PHI. Each call is written to a hash-chained audit log that stores the prompt's hash, never the prompt. Tokens are put back in the answer for the developer. |
| **Pull-request reviewer** (`review.py`) | Checks every added line against security and data standards: member data in logs, hardcoded credentials, SQL built from strings, TLS checks turned off, swallowed errors and real-looking PHI in code. It notes code changes that come without tests, then asks the AI model for a summary and questions through the privacy guard. Blocking findings fail the build. |
| **Test-plan and test generator** (`testgen.py`) | Reads the `Inputs:` and `Rules:` a developer writes in a function's docstring (for example *member never pays more than the out-of-pocket maximum*). It writes a test plan table and a pytest file that checks every rule on boundary values plus 400 seeded random cases. |

The model is pluggable: Anthropic when `ANTHROPIC_API_KEY` is set, and an offline reviewer in tests and CI, so builds never depend on the network.
The sample business code is `claims/adjudicate.py`. It prices a claim (deductible, copay, coinsurance, out-of-pocket cap) and checks eligibility (active, terminated with a 30-day run-out, or COBRA).

## Results (`python evaluate.py`, test data)

| Check | Result |
|---|---|
| Privacy guard: 2,000 lines with planted member data in 8 formats | **2,000 of 2,000** redacted |
| Privacy guard: 1,000 lines with no member data but look-alikes (versions, counts, ports, prices) | **0** flagged |
| PR reviewer: 150 changes with one planted standards problem (6 kinds) | **150 of 150** caught. The first run missed 5 credentials named like `db_token`; that is fixed. |
| PR reviewer: 150 clean changes, including safe look-alikes (`os.environ` secrets, parameterized SQL) | **0** blocked |
| Generated tests vs a hand-written smoke test, 14 planted bugs in the claims code | Generated tests caught **13 of 14**; the smoke test caught 3 of 14 |
| Audit log: 50 random edits or deletions in a 500-entry log | **50 of 50** detected |

The one bug the generated tests missed shifts the 30-day run-out to 31 days. No rule in the docstring states the exact boundary, so the fix is to write the rule ("terminated within 30 days implies covered"). The generator can only test what the rules say.

## Run

```bash
python -m devassist.cli review change.diff            # markdown review, exit 1 on blocking findings
python -m devassist.cli testgen claims.adjudicate:adjudicate tests/generated
python -m devassist.cli verify-audit .devassist/audit.jsonl
python -m pytest -q tests && python evaluate.py
```

## Limits

- The AI step ran with the offline reviewer, not a live model; no API key was used. The review and test numbers come from the checks and the generator, not from a model.
- The PHI patterns are for US formats and this insurer's ID style. Free-text names are caught only after a label such as `member:` or `patient:`.
- Test data only: no real claims, members or company code. Not connected to GitHub pull requests; the CI job runs the reviewer on its own diff.
