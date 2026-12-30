"""The checks. Each one takes parsed YAML and yields findings.

Workflows are read as YAML nodes rather than plain dicts for two reasons: nodes
know their line number, and they keep the `on:` key as text (a normal YAML load
turns it into the boolean True).
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass

import yaml


class WorkflowError(Exception):
    """The file is not a workflow this tool can read."""


@dataclass(frozen=True, order=True)
class Finding:
    line: int
    rule: str
    message: str


COMMIT_SHA = re.compile(r"[0-9a-fA-F]{40}")
IMAGE_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")

# Values an outsider controls, for example by choosing a pull request title.
# "*" stands for any list position. Based on GitHub's guidance:
# https://docs.github.com/en/actions/concepts/security/script-injections
UNTRUSTED = [
    path.split(".")
    for path in (
        "github.head_ref",
        "github.event.comment.body",
        "github.event.commits.*.author.email",
        "github.event.commits.*.author.name",
        "github.event.commits.*.message",
        "github.event.discussion.body",
        "github.event.discussion.title",
        "github.event.head_commit.author.email",
        "github.event.head_commit.author.name",
        "github.event.head_commit.message",
        "github.event.issue.body",
        "github.event.issue.title",
        "github.event.pages.*.page_name",
        "github.event.pull_request.body",
        "github.event.pull_request.head.label",
        "github.event.pull_request.head.ref",
        "github.event.pull_request.head.repo.default_branch",
        "github.event.pull_request.title",
        "github.event.review.body",
        "github.event.workflow_run.display_title",
        "github.event.workflow_run.head_branch",
        "github.event.workflow_run.head_commit.author.email",
        "github.event.workflow_run.head_commit.author.name",
        "github.event.workflow_run.head_commit.message",
    )
]

# The rest of an expression after "${{". A quoted string may itself contain "}}".
EXPRESSION_END = re.compile(r"((?:'[^']*'|[^'}]|\}(?!\}))*+)\}\}")
# github.event.issue.title and similar, but not steps.github.outputs.x.
CONTEXT_PATH = re.compile(r"(?<![\w.-])github(?:\.(?:[\w-]+|\*))*", re.IGNORECASE)


def check_workflow(text: str) -> list[Finding]:
    """Return every finding in one workflow file, in line order."""
    try:
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.YAMLError as error:
        raise WorkflowError(f"invalid YAML: {error}") from error
    except RecursionError as error:
        raise WorkflowError("the YAML is nested too deeply") from error

    if root is None:
        raise WorkflowError("the file is empty")
    workflow = _mapping(root, "the workflow")
    if "jobs" not in workflow:
        raise WorkflowError("the workflow has no 'jobs' key")

    jobs = _mapping(workflow["jobs"], "'jobs'")
    # A set, because a YAML alias can lead to the same line twice.
    findings = set(_check_permissions(workflow))
    for job_node in jobs.values():
        job = _mapping(job_node, "a job")
        if "uses" in job:  # the whole job is a reusable workflow
            findings.update(_check_pinned(job["uses"]))
        if "steps" in job:
            for step_node in _sequence(job["steps"], "'steps'"):
                step = _mapping(step_node, "a step")
                if "uses" in step:
                    findings.update(_check_pinned(step["uses"]))
                for script in _scripts(step):
                    findings.update(_check_injection(script))
    return sorted(findings)


def _check_pinned(uses: yaml.Node) -> Iterator[Finding]:
    target = _scalar(uses, "'uses'")
    if target.startswith("./"):  # same repository, same commit
        return
    ref = target.rpartition("@")[2]
    if target.startswith("docker://"):
        pinned, wanted = IMAGE_DIGEST.fullmatch(ref), "an image digest (sha256:...)"
    else:
        pinned, wanted = COMMIT_SHA.fullmatch(ref), "a full commit SHA"
    if not pinned:
        yield Finding(
            _line(uses),
            "unpinned-action",
            f"{target!r} is not pinned to {wanted}, so the code it runs can change",
        )


def _check_permissions(workflow: dict[str, yaml.Node]) -> Iterator[Finding]:
    if "permissions" in workflow:
        yield from _check_write_all(workflow["permissions"])
        if isinstance(workflow["permissions"], yaml.MappingNode):
            scopes = _mapping(workflow["permissions"], "'permissions'")
            for scope, access in scopes.items():
                if _scalar(access, f"permission {scope!r}") == "write":
                    yield Finding(
                        _line(access),
                        "broad-permissions",
                        f"{scope!r} is writable in every job; "
                        "grant it only to the job that needs it",
                    )

    for name_node, job_node in workflow["jobs"].value:
        job = _mapping(job_node, "a job")
        if "permissions" in job:
            yield from _check_write_all(job["permissions"])
        elif "permissions" not in workflow:
            yield Finding(
                _line(name_node),
                "missing-permissions",
                f"job {name_node.value!r} sets no permissions, so its token gets the "
                "repository default, which may include write access",
            )


def _check_write_all(permissions: yaml.Node) -> Iterator[Finding]:
    if isinstance(permissions, yaml.ScalarNode) and permissions.value == "write-all":
        yield Finding(
            _line(permissions),
            "broad-permissions",
            "'write-all' gives the token write access to everything",
        )


def _scripts(step: dict[str, yaml.Node]) -> Iterator[yaml.Node]:
    """The parts of a step that are executed as code."""
    if "run" in step:
        yield step["run"]
    if "uses" in step and "with" in step:
        action = _scalar(step["uses"], "'uses'").lower()
        inputs = _mapping(step["with"], "'with'")
        if action.startswith("actions/github-script@") and "script" in inputs:
            yield inputs["script"]


def _check_injection(script: yaml.Node) -> Iterator[Finding]:
    text = _scalar(script, "a script")
    start = text.find("${{")
    while start != -1:
        line = _line(script)
        if script.style == "|":  # the text starts on the line after the "|"
            line += 1 + text.count("\n", 0, start)
        expression = EXPRESSION_END.match(text, start + 3)
        if not expression:  # GitHub rejects this too
            raise WorkflowError(f"line {line}: '${{{{' is never closed")
        for path in _untrusted_paths(expression[1]):
            yield Finding(
                line,
                "script-injection",
                f"{path!r} can be set by an outsider and is pasted into a script; "
                "pass it through 'env' instead",
            )
        start = text.find("${{", expression.end())


def _untrusted_paths(expression: str) -> Iterator[str]:
    # Rewrite github.event['issue'] as github.event.issue, and [0] as .*
    expression = re.sub(r"\[\s*'([\w-]+)'\s*\]", r".\1", expression)
    expression = re.sub(r"\[\s*(?:\d+|\*)\s*\]", ".*", expression)
    # What is still in quotes is plain text, not a value being read.
    expression = re.sub(r"'[^']*'", "''", expression)
    for match in CONTEXT_PATH.finditer(expression):
        parts = match[0].lower().split(".")
        # zip stops at the shorter path, so a whole object such as
        # toJSON(github.event) counts too: it contains the untrusted value.
        if any(
            all(a == b or "*" in (a, b) for a, b in zip(parts, path, strict=False))
            for path in UNTRUSTED
        ):
            yield match[0]


def _line(node: yaml.Node) -> int:
    return node.start_mark.line + 1


def _mapping(node: yaml.Node, what: str) -> dict[str, yaml.Node]:
    if not isinstance(node, yaml.MappingNode):
        raise WorkflowError(f"line {_line(node)}: expected {what} to be a mapping")
    return {_scalar(key, "a key"): value for key, value in node.value}


def _sequence(node: yaml.Node, what: str) -> list[yaml.Node]:
    if not isinstance(node, yaml.SequenceNode):
        raise WorkflowError(f"line {_line(node)}: expected {what} to be a list")
    return node.value


def _scalar(node: yaml.Node, what: str) -> str:
    if not isinstance(node, yaml.ScalarNode):
        raise WorkflowError(f"line {_line(node)}: expected {what} to be a single value")
    return node.value
