"""Reject personal data and non-documentation addresses anywhere in the tree."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from tests.helpers import ROOT

_SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".eggs",
}
_ALLOWED_HOSTS = {"example.com", "example.org"}
_DOC_NETWORKS = (
    (192, 0, 2),
    (198, 51, 100),
    (203, 0, 113),
)
_SCHEME = "http" + "s://"
_SCHEME_PLAIN = "http" + "://"
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_HOST = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|edu|gov|cloud)\b", re.IGNORECASE)
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_BANNED_FRAGMENTS = (
    "gmail" + ".com",
    "outlook" + ".com",
    "hotmail" + ".com",
    "yahoo" + ".com",
    "icloud" + ".com",
    "proton" + ".me",
    "linkedin" + ".com",
    "twitter" + ".com",
    "github" + ".com",
    "cursor" + ".com",
)


def _tracked_files() -> list[Path]:
    files: list[Path] = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in _SKIP_DIRS for part in path.relative_to(ROOT).parts):
            continue
        if path.suffix == ".pyc" or path.name.endswith(".egg-info"):
            continue
        files.append(path)
    return files


def _host_allowed(host: str) -> bool:
    lowered = host.lower().rstrip(".")
    if lowered in _ALLOWED_HOSTS:
        return True
    return any(lowered.endswith("." + allowed) for allowed in _ALLOWED_HOSTS)


def _ip_allowed(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    try:
        octets = tuple(int(part) for part in parts)
    except ValueError:
        return False
    if any(octet > 255 for octet in octets):
        return False
    return octets[:3] in _DOC_NETWORKS


class PrivacyTests(unittest.TestCase):
    def test_tree_has_no_personal_data(self):
        problems: list[str] = []
        for path in _tracked_files():
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                problems.append(f"{path}: binary file is not allowed")
                continue
            relative = path.relative_to(ROOT)
            for scheme in (_SCHEME, _SCHEME_PLAIN):
                if scheme in text.lower():
                    problems.append(f"{relative}: contains a URL")
            for fragment in _BANNED_FRAGMENTS:
                if fragment in text.lower():
                    problems.append(f"{relative}: contains {fragment}")
            for match in _EMAIL.finditer(text):
                domain = match.group(0).split("@", 1)[1].lower()
                if not _host_allowed(domain):
                    problems.append(f"{relative}: email {match.group(0)}")
            for match in _HOST.finditer(text):
                if not _host_allowed(match.group(0)):
                    problems.append(f"{relative}: host {match.group(0)}")
            for match in _IPV4.finditer(text):
                if not _ip_allowed(match.group(0)):
                    problems.append(f"{relative}: ip {match.group(0)}")
        self.assertEqual(problems, [])


if __name__ == "__main__":
    unittest.main()
