from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4


BACKEND_LABELS = {
    "gnupg": "GnuPG",
    "chameleon": "Sequoia Chameleon",
    "sq": "Sequoia sq",
}
PROBE_TIMEOUT = 5.0


@dataclass(frozen=True)
class DetectedBackend:
    backend: str
    version: str
    binary: str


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
        cls, label: str, binary: str, home: str = "", profile_id: str | None = None
    ) -> BackendProfile:
        if not label.strip() or not binary.strip():
            raise ValueError("Enter a label and CLI executable.")
        executable = shutil.which(os.path.expanduser(binary.strip()))
        if executable is None:
            raise ValueError("The CLI executable could not be found.")
        # Keep the symlink name; some front ends select behavior via argv[0].
        executable = os.path.abspath(executable)
        directory = None
        if home.strip():
            try:
                directory = Path(home).expanduser().resolve()
            except (OSError, RuntimeError) as error:
                raise ValueError(f"Could not resolve the key directory: {error}") from error
            if directory.exists() and not directory.is_dir():
                raise ValueError("The key directory must be a directory.")
        backend, version = detect_cli(executable)
        return cls(
            profile_id or uuid4().hex, label.strip(), backend, executable, version,
            str(directory) if directory is not None else None,
        )


def discover_backends() -> list[DetectedBackend]:
    backends = []
    seen = set()
    for name in ("gpg", "gpg2", "gpg-sq", "sq"):
        candidate = shutil.which(name)
        if candidate is None:
            continue
        executable = os.path.abspath(candidate)
        try:
            status = os.stat(executable)
            identity = (status.st_dev, status.st_ino)
            if identity in seen:
                continue
            backend, version = detect_cli(executable)
        except (OSError, ValueError):
            continue
        backends.append(DetectedBackend(backend, version, executable))
        seen.add(identity)
    return backends


def _version_command(executable: str, args: list[str], deadline: float) -> str:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ValueError("The CLI version check timed out.")
    env = os.environ.copy()
    # sq can initialize its home before rejecting even an unsupported version flag.
    env.update(
        SEQUOIA_HOME=os.devnull, SEQUOIA_CERT_STORE=os.devnull, SEQUOIA_KEY_STORE=os.devnull,
    )
    env.pop("PGP_CERT_D", None)
    try:
        version = subprocess.run(
            [executable, *args], stdin=subprocess.DEVNULL,
            capture_output=True, timeout=remaining, env=env,
        )
    except subprocess.TimeoutExpired as error:
        raise ValueError("The CLI version check timed out.") from error
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise ValueError(f"Could not detect the CLI version: {error}") from error
    if version.returncode != 0:
        return ""
    return (version.stdout or version.stderr).decode("utf-8", errors="replace")


def detect_cli(executable: str) -> tuple[str, str]:
    deadline = time.monotonic() + PROBE_TIMEOUT
    version = _version_command(executable, ["--version"], deadline)
    first = version.splitlines()[0] if version else ""
    if re.match(r"gpg(?:-sq)?\s+\(GnuPG-compatible\s+Sequoia\s+Chameleon\)", first, re.I):
        chameleon = next(
            (line for line in version.splitlines()
             if re.fullmatch(r"Sequoia gpg Chameleon 0\.13\.(?:[2-9]|[1-9][0-9]+)", line)),
            "",
        )
        if chameleon:
            return "chameleon", chameleon
        raise ValueError("This release requires Chameleon 0.13.2 or a later 0.13.x patch release.")
    if re.fullmatch(r"gpg2?\s+\((?:GnuPG|FreePG)[^)]*\)\s+\S+.*", first, re.I):
        return "gnupg", first
    if not version:
        version = _version_command(
            executable, ["--home", "none", "--key-store", "none", "--cert-store", "none", "version"],
            deadline,
        )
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
