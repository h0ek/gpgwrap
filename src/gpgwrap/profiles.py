from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4


@dataclass(frozen=True)
class BackendProfile:
    id: str
    label: str
    backend: str
    binary: str
    version: str
    home: str | None = None

    @classmethod
    def system(cls) -> BackendProfile:
        return cls("system", "System gpg", "gnupg", "gpg", "")

    @classmethod
    def detect(
        cls, label: str, binary: str, home: str, profile_id: str | None = None
    ) -> BackendProfile:
        if not label.strip() or not binary.strip() or not home.strip():
            raise ValueError("Enter a label, CLI executable and key directory.")
        executable = shutil.which(os.path.expanduser(binary.strip()))
        if executable is None:
            raise ValueError("The CLI executable could not be found.")
        # Keep the symlink name; some front ends select behavior via argv[0].
        executable = os.path.abspath(executable)
        directory = Path(home).expanduser().resolve()
        if directory.exists() and not directory.is_dir():
            raise ValueError("The key directory must be a directory.")
        backend, version = detect_cli(executable)
        return cls(profile_id or uuid4().hex, label.strip(), backend, executable,
                   version, str(directory))


def _version_command(executable: str, argument: str) -> str:
    try:
        version = subprocess.run(
            [executable, argument], stdin=subprocess.DEVNULL,
            capture_output=True, timeout=5,
        )
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise ValueError(f"Could not detect the CLI version: {error}") from error
    if version.returncode != 0:
        return ""
    return (version.stdout or version.stderr).decode("utf-8", errors="replace")


def detect_cli(executable: str) -> tuple[str, str]:
    version = _version_command(executable, "--version")
    first = version.splitlines()[0] if version else ""
    if re.match(r"gpg\s+\(GnuPG-compatible\s+Sequoia\s+Chameleon\)", first, re.I):
        chameleon = next(
            (line for line in version.splitlines()
             if re.fullmatch(r"Sequoia gpg Chameleon 0\.13\.(?:[2-9]|[1-9][0-9]+)", line)),
            "",
        )
        if chameleon:
            return "chameleon", chameleon
        raise ValueError("This release requires Chameleon 0.13.2 or a later 0.13.x patch release.")
    if re.fullmatch(r"gpg\s+\((?:GnuPG|FreePG)[^)]*\)\s+\S+.*", first, re.I):
        return "gnupg", first
    if not version:
        version = _version_command(executable, "version")
        first = version.splitlines()[0] if version else ""
        if re.fullmatch(r"sq 1\.5\.[1-9][0-9]*", first):
            provider = next(
                (line.removeprefix("with cryptographic backend ")
                 for line in version.splitlines()
                 if line.startswith("with cryptographic backend ")),
                "",
            )
            return "sq", f"{first} ({provider})" if provider else first
        if first.startswith("sq "):
            raise ValueError("This release requires sq 1.5.1 or a later 1.5.x patch release.")
    raise ValueError("This executable did not identify itself as a supported OpenPGP CLI.")
