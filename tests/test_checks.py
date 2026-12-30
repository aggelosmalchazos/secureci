from textwrap import dedent

import pytest

from secureci.checks import WorkflowError, check_workflow

SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"


def found(text):
    return [(f.line, f.rule) for f in check_workflow(dedent(text))]


def step(body):
    """A workflow whose only possible problem is this one step."""
    return "permissions: {}\njobs:\n  build:\n    steps:\n      - " + body + "\n"


# --- pinning -----------------------------------------------------------------


@pytest.mark.parametrize(
    "uses",
    [
        "actions/checkout@v4",
        "actions/checkout@main",
        "actions/checkout",
        f"actions/checkout@{SHA[:7]}",
        "docker://alpine:3.20",
    ],
)
def test_movable_reference_is_reported(uses):
    assert found(step(f"uses: {uses}")) == [(5, "unpinned-action")]


@pytest.mark.parametrize(
    "uses",
    [
        f"actions/checkout@{SHA} # v7.0.1",
        "./.github/actions/local",
        "docker://alpine@sha256:" + "a" * 64,
    ],
)
def test_fixed_reference_is_accepted(uses):
    assert found(step(f"uses: {uses}")) == []


def test_reusable_workflow_must_be_pinned():
    text = """\
        permissions: {}
        jobs:
          call:
            uses: org/repo/.github/workflows/build.yml@main
        """
    assert found(text) == [(4, "unpinned-action")]


# --- permissions -------------------------------------------------------------


def test_job_without_permissions_is_reported_at_its_name():
    text = """\
        on: push
        jobs:
          first:
            # a comment between the name and the body
            runs-on: ubuntu-latest
          second:
            permissions:
              contents: read
        """
    assert found(text) == [(3, "missing-permissions")]


def test_workflow_permissions_cover_every_job():
    text = """\
        permissions:
          contents: read
        jobs:
          build:
            runs-on: ubuntu-latest
        """
    assert found(text) == []


def test_write_all_is_reported_at_both_levels():
    text = """\
        permissions: write-all
        jobs:
          build:
            permissions: write-all
        """
    assert found(text) == [(1, "broad-permissions"), (4, "broad-permissions")]


def test_write_scope_belongs_on_the_job():
    text = """\
        permissions:
          contents: write
        jobs:
          build:
            permissions:
              packages: write
        """
    assert found(text) == [(2, "broad-permissions")]


# --- script injection --------------------------------------------------------


@pytest.mark.parametrize(
    "expression",
    [
        "github.event.issue.title",
        "github.event.pull_request.head.ref",
        "github.head_ref || github.ref_name",
        "GitHub.Event.Issue.Title",
        "github.event['issue']['title']",
        "github.event.commits[0].message",
        "github.event.commits.*.message",
        "toJSON(github.event)",
        "toJSON(github)",
        "format('{0} }}', github.head_ref)",
    ],
)
def test_untrusted_value_in_script_is_reported(expression):
    text = step(f'run: echo "${{{{ {expression} }}}}"')
    assert found(text) == [(5, "script-injection")]


@pytest.mark.parametrize(
    "expression",
    [
        "github.sha",
        "github.event_name",
        "github.event.pull_request.number",
        "github.event.pull_request.head.sha",
        "secrets.GITHUB_TOKEN",
        "steps.github.outputs.head_ref",
        "'github.head_ref'",
    ],
)
def test_trusted_value_in_script_is_accepted(expression):
    assert found(step(f'run: echo "${{{{ {expression} }}}}"')) == []


def test_passing_the_value_through_env_is_accepted():
    text = """\
        permissions: {}
        jobs:
          build:
            steps:
              - env:
                  TITLE: ${{ github.event.issue.title }}
                run: echo "$TITLE"
        """
    assert found(text) == []


def test_line_number_inside_a_multi_line_script():
    text = """\
        permissions: {}
        jobs:
          build:
            steps:
              - run: |

                  echo start
                  echo ${{ github.head_ref }}
        """
    assert found(text) == [(8, "script-injection")]


def test_github_script_input_is_code_but_other_inputs_are_not():
    text = f"""\
        permissions: {{}}
        jobs:
          build:
            steps:
              - uses: actions/github-script@{SHA}
                with:
                  script: console.log("${{{{ github.event.issue.title }}}}")
              - uses: some/action@{SHA}
                with:
                  script: ${{{{ github.event.issue.title }}}}
        """
    assert found(text) == [(7, "script-injection")]


# --- files that cannot be checked --------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "",
        "just text",
        "on: push",
        "jobs: [",
        "jobs: []",
        "jobs: {build: null}",
        "jobs: {build: {steps: {run: ls}}}",
        "jobs: {build: {steps: [{uses: [a]}]}}",
    ],
)
def test_unreadable_workflow_is_an_error_not_a_pass(text):
    with pytest.raises(WorkflowError):
        check_workflow(text)


def test_deeply_nested_file_is_an_error_not_a_crash():
    with pytest.raises(WorkflowError, match="nested too deeply"):
        check_workflow("[" * 5000)


def test_unclosed_expressions_are_rejected_without_rescanning_the_file():
    # Used to take over 20 seconds: every "${{" searched to the end of the file.
    with pytest.raises(WorkflowError, match="line 5: .* never closed"):
        check_workflow(step('run: "' + "${{ " * 20_000 + '"'))


def test_every_expression_on_a_line_is_checked():
    text = step("run: echo ${{ github.sha }} it's ${{ github.head_ref }}")
    assert found(text) == [(5, "script-injection")]
