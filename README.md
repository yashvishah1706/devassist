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

## Data tracing and exposure detection (`devassist/datasec.py`)
Finds sensitive data before it leaks:
1. **Classify.** Each source column is labelled from its sample values (SSN, email, phone, date of birth, IP, card numbers with a checksum check). Column names are only a tie-breaker, because half the test columns have meaningless names.
2. **Trace.** Every SQL job is parsed (sqlglot) into column-level lineage edges, through joins and aliases.
3. **Carry the label downstream.** It does not pass through functions that protect the value (sha2, mask, tokenize) or collapse it (COUNT).
4. **Report.** It flags every sensitive column that reaches a public dashboard, a log table or a partner export, with the full path and the jobs that moved it.
5. **Score.** One data-security number: the share of sensitive columns in risky places that are protected.

Measured (`python eval_datasec.py`, generated data estates):

| Check | Result |
|---|---|
| Classifier: 500 sensitive and 500 plain columns, values only (no helpful names) | **500 of 500** found, **0 of 500** plain columns flagged |
| Estate of 8,078 tables, 6,077 jobs, 29,010 lineage edges | **1,290 of 1,290** planted exposures found, every one with the exact path. **0** false reports. **0 of 2,707** hashed or counted flows reported. 3.7 s |
| Estate of 79,960 tables, 59,959 jobs, 286,510 edges | **13,233 of 13,233** found with exact paths, **0** false reports, 34.5 s on one core |

Limits: generated estates in one SQL style (INSERT ... SELECT with joins). Views, UDFs, Spark jobs and dynamic SQL are not traced. The sample-value classifier only knows the formats listed.

## DataTrace advanced: code tracing, live guard, auto-fix, scale

- `devassist/codetrace.py` follows sensitive fields through Python service code (variables, f-strings, `format()`, helper functions) into logs, HTTP responses and third-party analytics calls. Hashing/masking calls stop the trace.
- `devassist/policy.py` has a write-time `Guard` that refuses raw sensitive columns headed to dashboards, logs or partner exports, and `fix_sql` that rewrites a leaking job to hash the column.
- `datasec.Tracer` re-parses only jobs whose SQL changed and spreads parsing across worker processes.

`python3 eval_datasec_adv.py` (test data, results in `results/datasec_advanced.json`):

| Check | Result |
|---|---|
| Code files with a planted leak | 200/200 found |
| Safe look-alike files (hashed, masked, counts, flags) | 0/200 flagged |
| Live guard, 100,000 writes | 15,014/15,014 bad writes blocked, 0 wrong, 1.57 µs per check |
| Auto-fix on a 2,000-source estate | 1,083 jobs rewritten, 1,290 leaks to 0, re-scan clean |
| Full trace, 59,959 jobs | 46.0 s on 1 worker, 19.4 s on 2 (same 13,233 leaks) |
| Re-trace after 1% of jobs change | 599 re-parsed, 4.3 s |

Limits: Python code tracing follows one helper level deep and only the names it knows; the guard trusts the labels and lineage it is given; only one SQL style is parsed.

## RxCare: AI agents for pharmacy care (prior authorization, refills, safety review)

`devassist/rxcare/` is a team of agents for pharmacy work, built on the same safe model gateway (`devassist.llm.ask`: patient-data scrubbing, refusal on leaks, hash-chained audit log).

- **Coordinator** routes each new prescription and each patient's refill status to the right agent.
- **Prior authorization agent** looks up the insurer's coverage policy (BM25 retrieval over policy documents), reads the criteria (covered diagnoses, required generic trials, dose limit), checks the patient's record with read-only tools, and either says no authorization is needed, drafts the request with a policy citation, or lists exactly what is missing.
- **Adherence agent** measures proportion of days covered (PDC) and days overdue, and drafts a reminder.
- **Safety reviewer** checks every draft against the record (drug, dose, diagnosis, claimed prior trials, citation; reminders must not name the medicine or condition or give dosing advice). Anything it can't confirm goes to a pharmacist queue.
- **Experiment statistics** (`experiment.py`): two-proportion test with confidence interval and sample-size planning for outreach tests.
- Patient names never reach the model: agents send placeholders and fill names in afterwards.

`python3 eval_rxcare.py` (test data: 3,000 patients, 4 insurers, 11 behavioral health drugs; results in `results/rxcare.json`):

| Check | Result |
|---|---|
| New prescriptions routed (no PA / submit / missing info) | 3,000/3,000 matched the insurer rules; right policy found first every time |
| Requests sent back as missing info | 585, each with the specific reason |
| Safety reviewer vs model mistakes (wrong dose, invented prior trial, wrong diagnosis, missing citation, condition named in a text, dosing advice) | 3,604/3,604 caught; 0 of 1,324 clean drafts flagged |
| Names, phone numbers, birth dates sent to the model | 0 / 0 / 0 across 1,324 calls; audit chain verified |
| Patients needing a refill reminder | 846 (under 80% of days covered), 313 more than 3 days overdue |
| Experiment tool, 1,000 runs each | 4.6% false alarms with no real effect (target 5%); 81.3% of real 5-point lifts found (planned 80%); CI held the true lift 95.3% of the time |
| Speed | about 14,000 prescriptions a second (offline drafting model) |

Limits: test data only; insurer policies follow one written format, so the parser is not tested on real, messier policies; drafts come from an offline model that writes only from the facts given (the Claude path is wired through `ask` but was not run, no API key); no connection to a real pharmacy or claims system.
