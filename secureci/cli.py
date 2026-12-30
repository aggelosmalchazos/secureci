"""Command line: secureci [PATH ...]"""

import argparse
import sys
from pathlib import Path

from secureci.checks import WorkflowError, check_workflow

CLEAN, FOUND, ERROR = 0, 1, 2


def workflow_files(path: Path) -> list[Path]:
    """PATH itself if it is a file, otherwise the workflows of that repository."""
    if path.is_file():
        return [path]
    folder = path / ".github" / "workflows"
    files = sorted([*folder.glob("*.yml"), *folder.glob("*.yaml")])
    if not files:
        raise WorkflowError(f"no workflow files in {folder}")
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="secureci",
        description="Check GitHub Actions workflows for risky settings.",
        epilog="Exit status: 0 nothing found, 1 findings, 2 could not check.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        default=[Path()],
        metavar="PATH",
        help="a repository folder or one workflow file (default: this folder)",
    )
    args = parser.parse_args(argv)

    files = findings = 0
    failed = False
    for path in args.paths:
        try:
            for file in workflow_files(path):
                files += 1
                try:
                    results = check_workflow(file.read_text(encoding="utf-8"))
                except (WorkflowError, OSError, UnicodeDecodeError) as error:
                    print(f"error: {file}: {error}", file=sys.stderr)
                    failed = True
                    continue
                for finding in results:
                    findings += 1
                    print(f"{file}:{finding.line}: [{finding.rule}] {finding.message}")
        except WorkflowError as error:
            print(f"error: {error}", file=sys.stderr)
            failed = True

    print(f"{findings} finding(s) in {files} file(s)")
    if failed:
        return ERROR
    return FOUND if findings else CLEAN


if __name__ == "__main__":
    sys.exit(main())
