#!/usr/bin/env python3
"""
Setup script for openhop_repeater
Version is managed by setuptools_scm from git tags
"""

from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py


class BuildWithRadioPresets(build_py):
    """Package the same inputs used by the native and container install scripts."""

    def run(self):
        super().run()
        destination = Path(self.build_lib) / "repeater" / "presets"
        self.mkpath(str(destination))
        for name in ("radio-settings.json", "radio-presets.json"):
            self.copy_file(name, str(destination / name))


if __name__ == "__main__":
    setup(cmdclass={"build_py": BuildWithRadioPresets})
