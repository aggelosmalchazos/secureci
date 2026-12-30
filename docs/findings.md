# Findings log

Every result from the security checks, what was decided, and why.

- First failing CI run: [52777134034](https://github.com/aggelosmalchazos/secureci/actions/runs/52777134034) (Semgrep failed)
- First passing CI run with the fix: [52780197763](https://github.com/aggelosmalchazos/secureci/actions/runs/52780197763) (all three passed)

The details below come from running the same three scanners locally on 2026-12-30:
Semgrep 1.190.0, Gitleaks and Trivy 0.77.0.

## Scanner findings

| ID | Tool | Severity | Location | Verdict | Status |
|---|---|---|---|---|---|
| F-01 | Semgrep | Low (my assessment) | `.github/dependabot.yml`, 3 entries | Real | Fixed |

Semgrep reported F-01 three times, once per Dependabot entry. It is logged once because
the cause and the fix are the same.

Gitleaks found no secrets in the history. Trivy found no HIGH or CRITICAL problems in
`requirements.txt` or the `Dockerfile`.

### F-01: Dependabot proposes new releases too soon

- Tool and rule: Semgrep, `package_managers.dependabot.dependabot-missing-cooldown.dependabot-missing-cooldown`
- Where: `.github/dependabot.yml:5`, `:11` and `:17` (before the fix)
- What it means: if an attacker takes over a package and publishes a bad version,
  Dependabot could open a pull request for it before anyone has noticed. Merging that
  pull request would bring the attacker's code into the project.
- Verdict: Real, but low risk. GitHub already waits 3 days by default, and a person
  reviews every update before it is merged.
- Fix: added a 7-day `cooldown` to all three entries, which gives more time for a bad
  release to be found and removed. Security updates are not delayed by this setting.
- Commit: c800dd0

## Bugs found by hand

The scanners did not report these. They came from giving the tool hostile workflow files,
which matters because it is meant to read files its user may not trust.

| ID | Problem | Status |
|---|---|---|
| M-01 | A crafted file could keep the tool busy for over 20 seconds | Fixed |
| M-02 | A crash looked like a normal "findings" result | Fixed |

### M-01: Slow search on unclosed expressions

- Where: `secureci/checks.py`, the pattern that finds `${{ ... }}`
- What it means: each `${{` that was never closed made the search run to the end of the
  file. With 20,000 of them, one small file took over 20 seconds to check.
- Fix: GitHub rejects a workflow with an unclosed expression, so the tool now stops at the
  first one and reports its line.
- Commit: f9de329

### M-02: Crash reported as findings

- Where: `secureci/checks.py`, reading the YAML
- What it means: very deeply nested YAML crashed the tool. Python exits with status 1
  after a crash, and this tool uses 1 for "findings", so CI could not tell them apart.
- Fix: the tool now reports an error and exits with status 2.
- Commit: 4d32b32

## Accepted risks

None of the scanner findings were accepted or suppressed. The limits of the pipeline
itself are listed in the [README](../README.md#limitations-of-the-pipeline).
