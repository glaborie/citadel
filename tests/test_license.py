"""#81: the repository's terms are stated, and stay stated.

Scorecard alert 26 fired because nothing declared a licence, so the default was
"all rights reserved" while the docs read as if Citadel were adoptable. The
maintainer chose MIT; this fails if the file or the package metadata drifts
back to unstated.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LICENSE_PATH = ROOT / "LICENSE"
PYPROJECT_PATH = ROOT / "pyproject.toml"


def test_license_file_is_the_mit_text() -> None:
    text = LICENSE_PATH.read_text(encoding="utf-8")
    assert text.startswith("MIT License\n")
    assert "Permission is hereby granted, free of charge" in text
    assert 'THE SOFTWARE IS PROVIDED "AS IS"' in text


def test_package_metadata_declares_mit() -> None:
    project = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))["project"]
    assert project["license"] == "MIT"
    assert "LICENSE" in project["license-files"]
    assert "License :: OSI Approved :: MIT License" in project["classifiers"]
