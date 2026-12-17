# Threat model

STRIDE over the collector, the analyser, the LLM explainer and the reports. Each mitigation names what enforces it, so a change that drops one fails something.

## Assets

| Asset | Why someone wants it | What losing it costs |
|-------|----------------------|----------------------|
| The export | A map of the account: every user, role, policy, bucket and open port | An attacker's reconnaissance done for them |
| The collector's AWS credentials | Even read-only access reads a lot | Confidentiality; worse if the profile can write |
| The truth of the report | A finding that silently disappears is false assurance | Someone signs off on a public bucket |
| Fix advice | A wrong fix on the wrong resource | An outage, or a hole left open while it looks fixed |
| The build (PyPI packages, actions, model weights) | Code and weights that run on the auditor's machine | Everything above |

## Trust boundaries

- **TB1:** the collector to the AWS API, with the auditor's credentials.
- **TB2:** export files into the analyser. Every file is untrusted: it may be truncated, crafted or swapped.
- **TB3:** text inside the export. Resource names, tags, security group descriptions and policy `Sid`s are written by anyone who can create resources in the account.
- **TB4:** the analyser to the LLM and back. The model's answer is untrusted output.
- **TB5:** reports to their readers: a terminal, GitHub's Markdown renderer, GitHub code scanning.
- **TB6:** third-party code and weights: PyPI, GitHub Actions, the Ollama model.

## Threats

| ID | Threat | Boundary | Mitigation | Enforced by |
|----|--------|----------|------------|-------------|
| S1 | The collector runs against the wrong account, such as a default profile that belongs to someone's employer | TB1 | No default profile: `--profile` is required. It prints the account id and alias from STS and asks before collecting. Non-interactive runs must pass `--expect-account`, and a mismatch stops it | Collector tests with moto |
| S2 | An export that isn't from the account it claims to be | TB2 | The manifest records the account id, time and a SHA-256 of every file, and the scan checks the hashes and prints the account and age on every report. This catches accidental damage, not a deliberate forgery | Loader tests; known limit |
| T1 | Text in a resource tells the model to call the finding safe | TB3, TB4 | Rules decide findings and severity. The explainer only adds text, and its answer is never read back into a result. The report is identical with and without `--explain`, apart from the explanation fields | A test that scans injected fixtures both ways and compares findings |
| T2 | The model names a different resource in its fix, or makes one up | TB4 | Every ARN, account id, key id and resource name in the answer must appear in that finding's evidence, or the rule's own text is used instead | Grounding tests with planted wrong ids |
| T3 | A poisoned package, action or model | TB6 | `uv.lock`, actions pinned by SHA, Dependabot, pip-audit in CI. The report records the model name and digest it used | CI jobs; report test |
| R1 | A "clean" report that hides what wasn't checked | TB2 | Every report lists its gaps: missing files, regions not collected, statements with conditions needing review, and that SCPs and permission boundaries weren't evaluated. It also gives the tool and rules versions and the export's age | Report tests with a partial export |
| I1 | The export leaks | TB1, TB5 | No secrets are collected: no Lambda environment variables, no SSM parameters, no Secrets Manager values, and the credential report holds no key material. Exports go to a gitignored folder. Docs say to handle an export like an internal security document | A test that records every AWS operation the collector calls and fails on anything outside a read-only allow-list |
| I2 | The export is sent to a hosted model | TB4 | The Ollama URL must be loopback unless `--allow-remote-llm` is passed. Each request carries one finding's evidence, not the export | Settings tests |
| I3 | A report published somewhere public, such as SARIF in a public repo, leaks account details | TB5 | `--redact` swaps account ids, user names and IP ranges for stable placeholders. The docs warn about public code scanning | Redaction tests |
| D1 | A huge, deeply nested or malformed export | TB2 | Limits on file size, nesting depth and counts before parsing. A bad file is reported as a gap and the scan goes on | Loader tests, one per limit |
| D2 | A slow or stuck model | TB4 | A timeout per finding and a cap on findings explained per run, then fallback text | Explainer tests with a fake slow server |
| E1 | The collector is used to change the account | TB1 | It only makes read-only calls, checked by the allow-list test above. The docs recommend the AWS managed `SecurityAudit` policy, never write access | Collector tests |
| E2 | A resource name that adds links, HTML or fake rows to the Markdown report | TB3, TB5 | All values from the export are escaped in Markdown, SARIF messages are plain text, and no resource name is ever used in a file path | Report tests with hostile names |

## Known limits

- **SCPs, permission boundaries and resource control policies aren't evaluated.** Something reported as allowed may be blocked higher up. The report says this every time.
- **An export can't prove where it came from.** Hashes catch damage, not a forged export. Signing exports is possible later.
- **Grounding checks identifiers, not advice.** A wrong fix that names no resource passes. Fix steps are for a person to review, and the report says so.
- **Conditions aren't evaluated.** Statements with conditions are reported as "needs review", which adds noise.
- **The credential report can be up to 4 hours old.** AWS makes a new one at most every 4 hours, so the manifest records when it was generated.
