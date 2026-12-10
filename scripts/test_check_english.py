"""Tests for the English-only gate (scripts/check_english.py).

The fixtures here are created in a temporary directory and are never tracked:
the gate reads `git ls-files`, so a tracked fixture would have to be excluded,
and an excluded fixture proves less. The one permanent exclusion,
scripts/testdata/, exists so a future fixture can live somewhere the gate
ignores on purpose.
"""

import subprocess
import tempfile
import unittest
from pathlib import Path

import check_english


CJK_IDEOGRAPH = "\u4e2d"      # CJK UNIFIED IDEOGRAPH-4E2D
FULLWIDTH_COMMA = "\uff0c"    # FULLWIDTH COMMA
HIRAGANA = "\u3042"           # HIRAGANA LETTER A
HANGUL = "\ud55c"             # HANGUL SYLLABLE HAN
EM_DASH = "\u2014"            # EM DASH: English punctuation, not CJK
ACCENTED = "\u00e9"           # LATIN SMALL LETTER E WITH ACUTE


class ScanTest(unittest.TestCase):
    def test_ascii_is_clean(self):
        self.assertEqual(check_english.scan_text("plain ascii\n", "f"), [])

    def test_english_punctuation_is_clean(self):
        self.assertEqual(
            check_english.scan_text("an %s dash and %s accent\n" % (EM_DASH, ACCENTED), "f"),
            [])

    def test_ideograph_is_found_with_its_position(self):
        findings = check_english.scan_text("ok\nab%scd\n" % CJK_IDEOGRAPH, "f")
        self.assertEqual(len(findings), 1)
        self.assertEqual((findings[0].line, findings[0].column), (2, 3))
        self.assertIn("CJK UNIFIED IDEOGRAPH-4E2D", findings[0].describe())

    def test_every_cjk_script_is_found(self):
        for char in (CJK_IDEOGRAPH, FULLWIDTH_COMMA, HIRAGANA, HANGUL):
            with self.subTest(char=char):
                self.assertEqual(len(check_english.scan_text(char, "f")), 1)

    def test_a_comment_line_is_scanned_like_any_other(self):
        findings = check_english.scan_text("# note: %s\n" % CJK_IDEOGRAPH, "f")
        self.assertEqual(len(findings), 1)

    def test_each_character_is_reported(self):
        self.assertEqual(len(check_english.scan_text(CJK_IDEOGRAPH * 3, "f")), 3)


class CheckTest(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.root = Path(self._dir.name)

    def tearDown(self):
        self._dir.cleanup()

    def write(self, relative, data):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path

    def test_clean_tree_has_no_findings(self):
        path = self.write("docs/readme.md", "# Title\n\nEnglish only.\n")
        self.assertEqual(check_english.check(self.root, [path]), [])

    def test_markdown_and_comments_are_both_covered(self):
        md = self.write("docs/readme.md", "# %s\n" % CJK_IDEOGRAPH)
        go = self.write("internal/x.go", "// %s\n" % CJK_IDEOGRAPH)
        self.assertEqual(len(check_english.check(self.root, [md, go])), 2)

    def test_vendor_is_excluded(self):
        path = self.write("vendor/lib/x.md", CJK_IDEOGRAPH)
        self.assertEqual(check_english.check(self.root, [path]), [])

    def test_checker_fixtures_are_excluded(self):
        path = self.write("scripts/testdata/english-gate/fixture.txt", CJK_IDEOGRAPH)
        self.assertEqual(check_english.check(self.root, [path]), [])

    def test_a_binary_file_is_skipped(self):
        path = self.write("bin/blob.dat", b"\x00\x01\x02" + CJK_IDEOGRAPH.encode("utf-8"))
        self.assertEqual(check_english.check(self.root, [path]), [])

    def test_invalid_utf8_is_treated_as_binary(self):
        path = self.write("bin/latin1.dat", b"caf\xe9\n")
        self.assertEqual(check_english.check(self.root, [path]), [])

    def test_findings_name_the_repository_relative_path(self):
        path = self.write("docs/readme.md", "%s\n" % CJK_IDEOGRAPH)
        findings = check_english.check(self.root, [path])
        self.assertEqual(findings[0].path, "docs/readme.md")

    def test_exit_code_is_one_on_a_finding(self):
        path = self.write("docs/readme.md", "%s\n" % CJK_IDEOGRAPH)
        self.assertEqual(check_english.main(["--root", str(self.root), str(path)]), 1)

    def test_exit_code_is_zero_on_a_clean_tree(self):
        path = self.write("docs/readme.md", "English only.\n")
        self.assertEqual(check_english.main(["--root", str(self.root), str(path)]), 0)

    def test_repo_root_is_found_from_a_subdirectory(self):
        subprocess.run(["git", "init", "-q", str(self.root)],
                       check=True, capture_output=True)
        (self.root / "scripts").mkdir()
        self.assertEqual(
            check_english.repo_root(self.root / "scripts"), self.root.resolve())


if __name__ == "__main__":
    unittest.main()
