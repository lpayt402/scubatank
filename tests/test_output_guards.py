"""Output boundaries exercise real local Git ignore decisions."""
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scubatank.output import prepare_output, write_text

ROOT = Path(__file__).resolve().parents[1]


class OutputGuardTests(unittest.TestCase):
    def test_ignored_output_is_allowed_and_unignored_output_is_refused(self):
        with tempfile.TemporaryDirectory(dir=ROOT / ".build") as temporary:
            target = Path(temporary) / "result.json"
            self.assertEqual(write_text(target, "{}\n"), target)
            self.assertEqual(target.read_text(encoding="utf-8"), "{}\n")
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            target = Path(temporary) / "result.json"
            with self.assertRaisesRegex(ValueError, "ignored by Git"):
                write_text(target, "{}")
            self.assertFalse(target.exists())
            self.assertEqual(write_text(target, "{}", allow_tracked_output=True), target)

    def test_git_tracked_path_is_refused_even_if_its_name_matches_ignore_rule(self):
        with tempfile.TemporaryDirectory(dir=ROOT / ".build") as temporary:
            repository = Path(temporary)
            subprocess.run(["git", "init", "--quiet", str(repository)], check=True, capture_output=True)
            (repository / ".gitignore").write_text(".build/\n", encoding="utf-8")
            (repository / ".build").mkdir()
            target = repository / ".build" / "tracked.json"
            target.write_text("original", encoding="utf-8")
            subprocess.run(["git", "-C", str(repository), "add", "--force", ".build/tracked.json"], check=True, capture_output=True)
            with patch("scubatank.output.ROOT", repository):
                with self.assertRaisesRegex(ValueError, "ignored by Git"):
                    write_text(target, "changed")
                self.assertEqual(target.read_text(encoding="utf-8"), "original")

    def test_real_symlink_and_linked_parent_cannot_redirect_output(self):
        with tempfile.TemporaryDirectory(dir=ROOT / ".build") as temporary:
            directory = Path(temporary)
            destination = directory / "destination"
            destination.mkdir()
            link = directory / "link"
            try:
                link.symlink_to(destination, target_is_directory=True)
            except OSError as error:
                self.skipTest(f"Creating symlinks is unavailable: {error}")
            with self.assertRaisesRegex(ValueError, "symbolic link"):
                write_text(link / "output.json", "{}", allow_tracked_output=True)
            self.assertFalse((destination / "output.json").exists())

    def test_link_checks_precede_resolve_even_with_override(self):
        with patch.object(Path, "is_symlink", return_value=True), patch.object(Path, "resolve", side_effect=AssertionError("must check links first")):
            with self.assertRaisesRegex(ValueError, "symbolic link"):
                prepare_output(ROOT / ".build" / "link.json", allow_tracked_output=True)

    def test_unc_uri_and_parent_traversal_are_rejected_before_resolve(self):
        for target in ("https://example.invalid/out.json", r"\\example.invalid\share\out.json", ROOT / ".build" / ".." / "out.json"):
            with self.subTest(target=target), patch.object(Path, "resolve", side_effect=AssertionError("must reject first")):
                with self.assertRaises(ValueError):
                    prepare_output(target)

    def test_outside_repository_requires_explicit_override(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "report.json"
            with self.assertRaisesRegex(ValueError, "ignored by Git"):
                write_text(target, "{}")
            write_text(target, "{}", allow_tracked_output=True)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions cannot be verified on Windows")
    def test_output_mode_is_0600_for_new_and_existing_files(self):
        with tempfile.TemporaryDirectory(dir=ROOT / ".build") as temporary:
            target = Path(temporary) / "result.json"
            write_text(target, "{}")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            target.chmod(0o644)
            write_text(target, "{}")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
