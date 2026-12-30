# secureci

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

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
.venv/bin/ruff check .
```
