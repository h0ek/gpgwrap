import os
import shutil
import subprocess
from pathlib import Path

import pytest

from gpgwrap.gpg_service import GPGService
from gpgwrap.profiles import BackendProfile


def test_system_profile_keeps_gpg_defaults():
    commands = []

    def runner(command, data):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, b"", b"")

    GPGService(runner=runner).list_public_keys()
    assert commands[0][0] == "gpg"
    assert "--homedir" not in commands[0]


@pytest.mark.parametrize("variable", ["GPGWRAP_GPG24", "GPGWRAP_GPG25"])
def test_profile_uses_its_own_key_store_and_agent(variable, tmp_path):
    binary = os.environ.get(variable)
    if not binary:
        pytest.skip(f"Set {variable} to test the installed GnuPG version.")
    binary = Path(binary)
    connect = binary.with_name("gpg-connect-agent")
    conf = binary.with_name("gpgconf")
    if not connect.exists():
        connect = Path(shutil.which("gpg-connect-agent"))
    if not conf.exists():
        conf = Path(shutil.which("gpgconf"))
    pids = []
    homes = []
    try:
        for index in range(2):
            profile = BackendProfile.detect(
                f"Test {index}", str(binary), str(tmp_path / str(index))
            )
            assert profile.backend == "gnupg"
            assert profile.version.startswith(f"gpg (GnuPG) 2.{variable[-1]}")
            homes.append(profile.home)
            service = GPGService(profile=profile)
            fixture = Path(__file__).parent / "fixtures" / "public.asc"
            assert service.list_public_keys() == []
            if index == 0:
                assert service.import_key_file(str(fixture)).ok
                assert len(service.list_public_keys()) == 1
            reply = subprocess.run(
                [str(connect), "--homedir", profile.home, "GETINFO pid", "/bye"],
                check=True, text=True, capture_output=True, timeout=15,
            ).stdout
            pid = int(next(line[2:] for line in reply.splitlines() if line.startswith("D ")))
            pids.append(pid)
            expected = binary.with_name("gpg-agent")
            assert Path(f"/proc/{pid}/exe").resolve() == expected.resolve()
        assert pids[0] != pids[1]
    finally:
        for home in homes:
            subprocess.run(
                [str(conf), "--homedir", home, "--kill", "gpg-agent"],
                check=True, timeout=15,
            )
