import pytest

from secureci.cli import main

CLEAN = "permissions: {}\njobs: {build: {runs-on: ubuntu-latest}}\n"
RISKY = "jobs: {build: {runs-on: ubuntu-latest}}\n"


@pytest.fixture
def repo(tmp_path):
    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True)
    return folder


def test_clean_repository_exits_0(repo, tmp_path, capsys):
    (repo / "ci.yml").write_text(CLEAN)
    assert main([str(tmp_path)]) == 0
    assert capsys.readouterr().out == "0 finding(s) in 1 file(s)\n"


def test_findings_exit_1_and_name_the_file(repo, tmp_path, capsys):
    (repo / "a.yml").write_text(CLEAN)
    (repo / "b.yaml").write_text(RISKY)
    assert main([str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert f"{repo / 'b.yaml'}:1: [missing-permissions]" in out
    assert out.endswith("1 finding(s) in 2 file(s)\n")


def test_single_file(repo):
    (repo / "ci.yml").write_text(RISKY)
    assert main([str(repo / "ci.yml")]) == 1


def test_folder_without_workflows_exits_2(tmp_path, capsys):
    assert main([str(tmp_path)]) == 2
    assert "no workflow files" in capsys.readouterr().err


def test_broken_file_exits_2_but_the_rest_is_still_checked(repo, tmp_path, capsys):
    (repo / "a.yml").write_text("jobs: [")
    (repo / "b.yml").write_text(RISKY)
    assert main([str(tmp_path)]) == 2
    captured = capsys.readouterr()
    assert "a.yml: invalid YAML" in captured.err
    assert "b.yml:1: [missing-permissions]" in captured.out
