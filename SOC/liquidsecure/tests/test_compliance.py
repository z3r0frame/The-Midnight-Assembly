"""Compliance and repository hygiene checks for the project folder.

These checks mirror the Midnight Assembly contribution rules: required files,
metadata, README shape, license, code health, and instant-rejection rules.
"""

import ast
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWED_TOP_LEVEL = {
    ".gitignore",
    "LICENSE",
    "README.md",
    "docs",
    "liquidsecure",
    "project.json",
    "pyproject.toml",
    "tests",
}
FORBIDDEN_SUFFIXES = {
    ".exe", ".dll", ".so", ".dylib", ".bin", ".pyc", ".pyo",
    ".zip", ".tar", ".gz", ".7z", ".rar", ".jar", ".class",
}
STDLIB_IMPORTS = {
    "__future__", "argparse", "collections", "dataclasses", "datetime",
    "hashlib", "itertools", "json", "math", "random", "re", "statistics",
    "typing", "xml",
}


class ComplianceTests(unittest.TestCase):
    def test_required_files_exist(self):
        for name in ("README.md", "project.json", "LICENSE", "pyproject.toml"):
            self.assertTrue((ROOT / name).is_file(), name)
        self.assertTrue((ROOT / "liquidsecure").is_dir())
        self.assertTrue((ROOT / "tests").is_dir())

    def test_project_metadata(self):
        metadata = json.loads((ROOT / "project.json").read_text(encoding="utf-8"))
        for field in ("name", "description", "author", "github", "category", "tags"):
            self.assertIn(field, metadata)
            self.assertTrue(metadata[field], field)
        self.assertEqual(metadata["category"], "SOC")
        self.assertEqual(metadata["github"], "z3r0frame")
        self.assertIsInstance(metadata["tags"], list)

    def test_license_is_mit(self):
        text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("MIT License", text)
        self.assertIn("Permission is hereby granted", text)

    def test_readme_shape(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertGreaterEqual(len(text.split()), 150)
        for heading in ("## Overview", "## Setup", "## Usage", "## Responsible use"):
            self.assertIn(heading, text)
        self.assertIn("```", text)
        urls = re.findall(r"https?://[^\s)>]+", text)
        self.assertGreaterEqual(len(urls), 3)
        for url in urls:
            self.assertRegex(url, r"^https?://[A-Za-z0-9.-]+")

    def test_no_junk_or_forbidden_files(self):
        ignored_dirs = {"__pycache__", ".pytest_cache", ".venv", ".git"}
        for path in ROOT.rglob("*"):
            rel = path.relative_to(ROOT)
            if any(part in ignored_dirs for part in rel.parts):
                continue
            self.assertFalse(path.is_symlink(), f"symlink: {rel}")
            if path.is_dir():
                continue
            self.assertLessEqual(path.stat().st_size, 5 * 1024 * 1024, f"file >5MB: {rel}")
            self.assertNotIn(path.suffix.lower(), FORBIDDEN_SUFFIXES, f"forbidden: {rel}")
            self.assertNotEqual(path.name, ".env", f"env file: {rel}")

    def test_top_level_entries_are_expected(self):
        entries = {path.name for path in ROOT.iterdir()}
        self.assertTrue(entries.issubset(ALLOWED_TOP_LEVEL), entries - ALLOWED_TOP_LEVEL)

    def test_no_secrets(self):
        patterns = [
            r"ghp_[A-Za-z0-9]{20,}",
            r"github_pat_[A-Za-z0-9_]{20,}",
            r"AKIA[0-9A-Z]{16}",
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
            r"(?i)(api[_-]?key|secret|token)\s*=\s*['\"][A-Za-z0-9/+_-]{20,}['\"]",
        ]
        for path in ROOT.rglob("*"):
            if not path.is_file() or path.name == "test_compliance.py":
                continue
            if path.suffix.lower() not in {".py", ".md", ".json", ".toml", ".txt", ""}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for pattern in patterns:
                self.assertIsNone(re.search(pattern, text), f"secret-like string in {path}")

    def test_python_and_json_parse(self):
        for path in list((ROOT / "liquidsecure").glob("*.py")) + list((ROOT / "tests").glob("*.py")):
            source = path.read_text(encoding="utf-8")
            ast.parse(source, filename=str(path))
        for path in [ROOT / "project.json"]:
            json.loads(path.read_text(encoding="utf-8"))

    def test_package_uses_standard_library_only(self):
        for path in (ROOT / "liquidsecure").glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertIn(alias.name.split(".")[0], STDLIB_IMPORTS, f"{path.name}: {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    self.assertIn(node.module.split(".")[0], STDLIB_IMPORTS, f"{path.name}: {node.module}")

    def test_responsible_use_statement(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("synthetic", text.lower())
        self.assertIn("authorized testing", text.lower())


if __name__ == "__main__":
    unittest.main()
