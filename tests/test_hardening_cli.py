"""Real CLI checks for local outputs, share-safe reports and proposal drafts."""
import copy
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
from unittest.mock import patch

from scubatank.__main__ import parser
from scubatank.importers import import_manifest
from scubatank.proposals import draft_supplemental
from scubatank.reporting import build_report, write_reports
from test_reporting import example

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures/demo"


def cli(*args):
    return subprocess.run([sys.executable, "-m", "scubatank", *map(str, args)],
                          cwd=ROOT, capture_output=True, text=True, timeout=30)


def workspace():
    (ROOT / ".build").mkdir(exist_ok=True)
    return tempfile.TemporaryDirectory(prefix="hardening-cli-", dir=ROOT / ".build")


def test_cli_import_output_requires_git_ignore_or_explicit_override():
    with tempfile.TemporaryDirectory(prefix="scubatank-unignored-") as directory:
        output = Path(directory) / "bundle.json"
        result = cli("import", "--manifest", FIXTURE / "manifest.json", "--output", output)
        assert result.returncode == 2 and not output.exists()
        assert "ignor" in result.stderr.lower()
        result = cli("import", "--manifest", FIXTURE / "manifest.json", "--output", output,
                     "--allow-tracked-output")
        assert result.returncode == 0, result.stderr
        assert output.is_file()


def test_cli_import_and_draft_tier_zero_proposals():
    with workspace() as directory:
        output = Path(directory) / "bundle.json"
        result = cli("import", "--manifest", FIXTURE / "manifest.json", "--output", output)
        assert result.returncode == 0, result.stderr
        bundle = json.loads(output.read_text(encoding="utf-8"))
        group = next(entity for entity in bundle["entities"] if entity["kind"] == "ADGroup")
        group["properties"]["isTierZero"] = True
        output.write_text(json.dumps(bundle), encoding="utf-8")
        draft_path = Path(directory) / "supplemental.json"
        result = cli("draft-supplemental", "--bundle", output, "--output", draft_path)
        assert result.returncode == 0, result.stderr
        draft = json.loads(draft_path.read_text(encoding="utf-8"))
        assert draft["facts"] == []
        assert any(item["subject_id"] == group["id"] for item in draft["proposals"])
        assert all(item["confirmed"] is False for item in draft["proposals"])


def test_proposals_never_become_facts_on_import():
    with workspace() as directory:
        root = Path(directory) / "exports"
        shutil.copytree(FIXTURE, root)
        bundle = import_manifest(root / "manifest.json")
        group = next(entity for entity in bundle["entities"] if entity["kind"] == "ADGroup")
        group["properties"]["isTierZero"] = True
        draft = draft_supplemental(bundle)
        (root / "supplemental.json").write_text(json.dumps(draft), encoding="utf-8")
        imported = import_manifest(root / "manifest.json")
        assert not any(fact["predicate"] == "ad_control_plane" for fact in imported["facts"])
        assert any(issue["code"] == "UnconfirmedControlPlaneProposal" for issue in imported["issues"])


def test_cli_report_share_safe_and_output_guard():
    finding, args = example()
    finding["message"] = "CLI_LEAK_CANARY"
    report = build_report([finding], **args)
    with workspace() as directory:
        assessment = Path(directory) / "assessment.json"
        assessment.write_text(json.dumps(report), encoding="utf-8")
        out = Path(directory) / "reports"
        result = cli("report", "--assessment", assessment, "--output-dir", out, "--share-safe")
        assert result.returncode == 0, result.stderr
        for path in out.iterdir():
            assert "CLI_LEAK_CANARY" not in path.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as unignored:
            result = cli("report", "--assessment", assessment, "--output-dir", unignored)
            assert result.returncode == 2, result.stderr
            assert not list(Path(unignored).iterdir())


def test_cli_assess_guard_precedes_blocked_policy_runtime_and_default_age():
    assert parser().parse_args(["assess", "--bundle", "bundle.json", "--output", "out.json"]).max_age_hours == 168
    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory) / "assessment.json"
        result = cli("assess", "--bundle", "missing.json", "--output", output)
        assert result.returncode == 2
        assert "ignor" in result.stderr.lower() and not output.exists()


def test_reporting_makes_no_python_network_calls():
    finding, args = example()
    report = build_report([finding], **args)
    with workspace() as directory, patch.object(socket, "create_connection", side_effect=AssertionError("network")), patch.object(socket.socket, "connect", side_effect=AssertionError("network")):
        paths = write_reports(report, Path(directory) / "offline", share_safe=True)
        assert len(paths) == 4
