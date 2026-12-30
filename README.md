# secureci

![Security checks](https://github.com/aggelosmalchazos/secureci/actions/workflows/security.yml/badge.svg)

A small command-line tool that checks GitHub Actions workflows for risky settings.

I built it to understand how CI pipelines get attacked. In March 2026, attackers moved
the version tags of `aquasecurity/trivy-action` to code that stole credentials. Workflows
that used a tag ran that code; workflows pinned to a commit SHA did not.

## What it checks

| Rule | What it reports | Why it matters |
|---|---|---|
| `unpinned-action` | An action, reusable workflow or `docker://` image that is not pinned to a commit SHA or image digest | Tags and branches can be moved to different code |
| `missing-permissions` | A job with no `permissions`, on itself or on the workflow | The token gets the repository default, which may include write access |
| `broad-permissions` | `write-all`, or a write permission given to the whole workflow | Every job can use it, including ones that do not need it |
| `script-injection` | A value an outsider controls, such as a pull request title, placed directly in a script | The value is pasted in before the shell starts, so it can contain commands |

## Usage

Requires Python 3.11 or newer.

```bash
pip install .
secureci path/to/repository
```

The path can be a repository folder or a single workflow file. Example output:

```
.github/workflows/ci.yml:9: [missing-permissions] job 'test' sets no permissions, so its token gets the repository default, which may include write access
.github/workflows/ci.yml:17: [unpinned-action] 'actions/checkout@v4' is not pinned to a full commit SHA, so the code it runs can change
2 finding(s) in 1 file(s)
```

The exit status is `0` when nothing is found, `1` when there are findings, and `2` when
something could not be checked. A file that cannot be read is never counted as a pass.

With Docker:

```bash
docker build -t secureci .
docker run --rm -v "$PWD:/repo:ro" secureci
```

## Limitations

- It reads workflow files only. It does not check composite actions (`action.yml`),
  container images set with `container:` or `services:`, or repository settings.
- It does not follow data between steps. An untrusted value that is saved to a step
  output and used in a later script is missed.
- It cannot tell a harmless use of an untrusted value, such as comparing it, from a
  dangerous one, so it reports both.
- This is a learning project. For real use, [zizmor](https://github.com/zizmorcore/zizmor)
  checks far more.

## Security pipeline

Every pull request to this repository is checked by three scanners.

| Check | Tool | What it catches | When it runs |
|---|---|---|---|
| Static analysis | Semgrep | Risky patterns in code and config | Pull requests, pushes to `main`, weekly |
| Secret scanning | Gitleaks | Passwords and keys anywhere in the git history | Pull requests, pushes to `main`, weekly |
| Dependencies and config | Trivy | Known vulnerabilities in dependencies, unsafe Dockerfile settings | Pull requests, pushes to `main`, weekly |

The weekly run is there because new vulnerabilities are published even when the code does
not change. Dependabot also proposes updates for actions, Python packages and the Docker
base image.

### Design decisions

- **Actions are pinned to commit SHAs.** A tag can be moved to different code, which is
  how the Trivy action was attacked
  ([advisory](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23),
  [Aqua's write-up](https://www.aquasec.com/blog/trivy-supply-chain-attack/)).
- **The token is read-only.** If a scanner were compromised, it could not change the
  repository.
- **Findings fail the build.** A warning that does not block anything is easy to ignore.
- **Trivy reports only HIGH and CRITICAL problems that have a fix.** Every failure is
  then something that can be acted on.

### Results

| Tool | Findings | Real | False positive | Fixed |
|---|---|---|---|---|
| Semgrep | 1 (reported in 3 places) | 1 | 0 | 1 |
| Gitleaks | 0 | 0 | 0 | 0 |
| Trivy | 0 | 0 | 0 | 0 |

The [findings log](docs/findings.md) explains each decision. It also covers two bugs the
scanners missed, found by testing the tool with hostile input.

### Run the scanners locally

```bash
semgrep scan --config auto
gitleaks git
trivy fs --scanners vuln,misconfig --severity HIGH,CRITICAL --ignore-unfixed .
```

### Limitations of the pipeline

- The running program is not tested for vulnerabilities (no DAST).
- The built container image is not scanned, only the `Dockerfile`.
- The Semgrep image in the workflow is not pinned to a digest.
- Semgrep skips Dependabot pull requests, and skips the `tests` folder by default.
- Static analysis produces false positives, so its output needs a person to review it.

### What I learned

- **A version tag is not a fixed version.** Whoever controls an action can point `v4` at
  different code, so pinning to a commit SHA is the only way to know what will run.
- **A green tick needs reading.** Dependabot's pull requests passed while `main` was
  failing, because Semgrep, the check that was failing, is skipped on them.
- **Scanners do not replace testing.** All three missed that a crafted file could hang the
  tool for over 20 seconds. Feeding it hostile input is what found that.

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
.venv/bin/ruff check .
```
