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
            result = service.generate_key(
                f"Agent test {index}", f"agent{index}@example.test",
                "", "Modern ECC", "0", "test-only",
            )
            assert result.ok, result.error or result.stderr
            reply = subprocess.run(
                [str(connect), "--homedir", profile.home, "--no-autostart", "GETINFO pid", "/bye"],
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


def test_real_chameleon_alias_and_overlay(tmp_path):
    from gpgwrap.chameleon_service import ChameleonService

    binary = os.environ.get("GPGWRAP_CHAMELEON")
    if not binary:
        pytest.skip("Set GPGWRAP_CHAMELEON to test the installed Chameleon.")
    executable = tmp_path / "gpg"
    executable.symlink_to(binary)
    home = tmp_path / "home"
    profile = BackendProfile.detect("Chameleon", str(executable), str(home))
    assert profile.backend == "chameleon"
    assert profile.binary == str(executable)
    service = ChameleonService(profile=profile)
    assert service.list_public_keys() == []
    fixture = Path(__file__).parent / "fixtures" / "public.asc"
    assert service.import_key_file(str(fixture)).ok
    keys = service.list_public_keys()
    assert len(keys) == 1
    assert (home / "pubring.cert.d").is_dir()
    assert GPGService(profile=BackendProfile(
        "native", "GnuPG", "gnupg", "/usr/bin/gpg", "", str(home),
    )).list_public_keys() == []
    assert service.set_ownertrust(keys[0].fingerprint, "ultimate").ok
    assert not service.delete_key(keys[0].fingerprint).ok
    assert not service.sign_public_key(keys[0].fingerprint, "signer").ok


def test_chameleon_refuses_legacy_secret_ring(tmp_path):
    from gpgwrap.chameleon_service import ChameleonService

    (tmp_path / "secring.gpg").touch()
    profile = BackendProfile("id", "Chameleon", "chameleon", "gpg-sq", "", str(tmp_path))
    service = ChameleonService(profile=profile, runner=lambda *args: pytest.fail("CLI ran"))
    result = service.import_key_text("placeholder")
    assert not result.ok
    assert "CLI migration" in result.error
