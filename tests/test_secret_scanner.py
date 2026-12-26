"""Test values are assembled at runtime so that this file contains no secret itself."""

import json
import subprocess

import pytest

from secret_scanner.cli import main
from secret_scanner.rules import entropy, scan_line

AWS = "AKIA" + "Q3EGRZ7WTPLM2XVB"
GITHUB = "ghp_" + "a8Fk2LmQ9zXc4VbN7wRt1YpD6sHj3GuE5oKi"
RANDOM = "q9X2" + "vLm8Rt4Zp7Wn"


def rules(text):
    return [f.rule for f in scan_line(text, "f", 1)]


@pytest.mark.parametrize("text, rule", [
    (f"key = {AWS}", "aws-access-key"),
    (f"git clone https://{GITHUB}@github.com/a/b", "github-token"),
    ("-----BEGIN RSA " + "PRIVATE KEY-----", "private-key"),
    (f"postgres://admin:{RANDOM}@db.internal/app", "url-credentials"),
    (f'db_password: "{RANDOM}"', "generic-secret"),
    (f'"apiKey": "{RANDOM}"', "generic-secret"),
])
def test_detects(text, rule):
    assert rules(text) == [rule]


@pytest.mark.parametrize("text", [
    'password = "changeme123"', 'api_key = "your-api-key-here"', 'token = "${GITHUB_TOKEN}"',
    'password = os.environ["DB_PASSWORD"]', 'secret = "aaaaaaaaaaaa"', "https://example.com/a:b@c",
    f'password = "{RANDOM}"  # secret-scanner: ignore',
])
def test_ignores(text):
    assert rules(text) == []


def test_a_value_is_reported_once():
    assert rules(f'aws_secret_token = "{AWS}"') == ["aws-access-key"]


def test_entropy():
    assert entropy("aaaa") == 0 and entropy("abcd") == 2


@pytest.fixture
def repo(tmp_path):
    def git(*args):
        subprocess.run(["git", "-C", tmp_path, "-c", "user.name=t", "-c", "user.email=t@t.test",
                        "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)
    git("init")
    (tmp_path / "app.py").write_text(f"x = 1\nkey = '{AWS}'\n")
    git("add", "."), git("commit", "-m", "add")
    (tmp_path / "app.py").write_text("x = 1\n")
    git("add", "."), git("commit", "-m", "remove")
    return tmp_path, git


def test_deleted_secret_is_still_in_the_history(repo, capsys):
    path, _ = repo
    assert main([str(path)]) == 0
    capsys.readouterr()
    assert main([str(path), "--history", "--json"]) == 1
    (finding,) = json.loads(capsys.readouterr().out)
    assert (finding["path"], finding["line"]) == ("app.py", 2)
    assert AWS not in json.dumps(finding)


def test_staged(repo):
    path, git = repo
    assert main([str(path), "--staged"]) == 0
    (path / "new.env").write_text(f"KEY={AWS}\n")
    git("add", ".")
    assert main([str(path), "--staged"]) == 1


def test_binary_files_and_vendored_folders_are_skipped(tmp_path):
    (tmp_path / "a.bin").write_bytes(b"\0" + AWS.encode())
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text(AWS)
    assert main([str(tmp_path)]) == 0


def test_errors(tmp_path):
    assert main([str(tmp_path / "missing")]) == 2
    assert main([str(tmp_path), "--history"]) == 2
