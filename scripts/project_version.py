"""Version shared by packaging and local verification, as built by CMake."""
from pathlib import Path
import re

BASELINE_VERSION = "0.12.1"


def baseline_hashes(version=BASELINE_VERSION):
    manifest = Path(__file__).with_name("baselines") / f"v{version}.sha256"
    return {name: digest for digest, name in
            (line.split() for line in manifest.read_text(encoding="ascii").splitlines())}


cmake = Path(__file__).resolve().parents[1] / "core/CMakeLists.txt"
VERSION = re.search(r'^set\(SMARTDNS_VERSION "([0-9]+\.[0-9]+\.[0-9]+(?:-test\.[1-9][0-9]*)?)"\)$',
                    cmake.read_text(encoding="utf-8"), re.MULTILINE)[1]
