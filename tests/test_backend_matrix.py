import itertools
import os
import subprocess
from pathlib import Path

import pytest

from conftest import FIXTURES
from gpgwrap.chameleon_service import ChameleonService
from gpgwrap.gpg_service import GPGService
from gpgwrap.process import execute_process
from gpgwrap.profiles import BackendProfile
from gpgwrap.sq_service import SqService


BINARIES = {
    "gpg24": "GPGWRAP_GPG24",
    "gpg25": "GPGWRAP_GPG25",
    "sq": "GPGWRAP_SQ",
    "chameleon": "GPGWRAP_CHAMELEON",
}
PASSWORD = "matrix-test-only"


@pytest.fixture
def backend_factory(tmp_path):
    homes = []

    def make(name, subdir):
        path = os.environ.get(BINARIES[name])
        if not path:
            pytest.skip(f"Set {BINARIES[name]} for the real-backend matrix.")
        profile = BackendProfile.detect(name, path, str(tmp_path / subdir))
        if name == "sq":
            return SqService(profile, password_provider=lambda: PASSWORD)
        agent_conf = Path(path).with_name("gpgconf")
        homes.append((str(agent_conf), profile.home))

        def runner(command, data):
            return execute_process([
                command[0], "--pinentry-mode", "loopback", "--passphrase", PASSWORD, *command[1:],
            ], data)

        adapter = ChameleonService if name == "chameleon" else GPGService
        return adapter(profile=profile, runner=runner)

    yield make

    for conf, home in homes:
        if Path(home).is_dir():
            subprocess.run(
                [conf, "--homedir", home, "--kill", "gpg-agent"],
                capture_output=True, check=True, timeout=10,
            )


def assert_ok(result):
    assert result.ok, result.error or result.stderr
    return result


def generate(service, name):
    assert_ok(service.generate_key(name, f"{name.lower()}@example.test", "", "Modern ECC", "0", PASSWORD))
    return next(key for key in service.list_secret_keys() if key.primary_uid.startswith(name))


def trust(service, key):
    if isinstance(service, SqService):
        return service.set_link(key.fingerprint, key.primary_uid, True)
    return service.set_ownertrust(key.fingerprint, "ultimate")


@pytest.mark.parametrize("left,right", list(itertools.combinations(BINARIES, 2)))
def test_classical_interop_both_directions(backend_factory, tmp_path, left, right):
    services = [backend_factory(left, "a"), backend_factory(right, "b")]
    keys = [generate(service, name) for service, name in zip(services, ("Alice", "Bob"))]
    for index, sender in enumerate(services):
        peer = 1 - index
        receiver = services[peer]
        signer, recipient = keys[index], keys[peer]
        cert = tmp_path / f"certificate-{index}.asc"
        assert_ok(sender.export_public_key_to_file(signer.fingerprint, str(cert)))
        assert_ok(receiver.import_key_file(str(cert)))
        assert signer.fingerprint in {item.fingerprint for item in receiver.list_public_keys()}
        assert_ok(trust(receiver, signer))
    files = [str(tmp_path / name) for name in ("data", "cipher", "output", "sig", "signed")]
    data, cipher, output, sig, signed = files
    original = bytes(range(256)) + b"\x00\r\n\xff"
    Path(data).write_bytes(original)
    for index, sender in enumerate(services):
        peer = 1 - index
        receiver = services[peer]
        signer, recipient = keys[index], keys[peer]
        assert_ok(sender.encrypt_file(data, cipher, [recipient.fingerprint], overwrite=True))
        result = receiver.decrypt_file(cipher, output, overwrite=True)
        assert result.decryption_ok, result.error or result.stderr
        assert Path(output).read_bytes() == original
        assert_ok(sender.sign_file(data, sig, signer.fingerprint, armor=False, overwrite=True))
        assert_ok(receiver.verify_file_signature(data, sig))
        assert_ok(sender.sign_file(
            data, signed, signer.fingerprint, detached=False, armor=False, overwrite=True,
        ))
        assert_ok(receiver.verify_file_signature(signed))
        rejected = receiver.decrypt_file(signed, output, overwrite=True)
        assert not rejected.decryption_ok
        assert Path(output).read_bytes() == original


@pytest.mark.parametrize("name", BINARIES)
def test_mixed_signatures_on_real_backends(backend_factory, name):
    service = backend_factory(name, "mixed")
    assert_ok(service.import_key_file(str(FIXTURES / "public.asc")))
    signer, = service.list_public_keys()
    assert_ok(trust(service, signer))
    result = service.verify_file_signature(str(FIXTURES / "message.txt"), str(FIXTURES / "mixed.sig"))
    assert not result.ok
    if isinstance(service, SqService):
        assert not result.signatures
        assert "authenticated signers: 1." in result.summary
        assert "Bad or unverified signatures: 1." in result.summary
    else:
        assert [signature.state for signature in result.signatures] == ["valid", "invalid"]


@pytest.mark.parametrize("name", ["gpg24", "gpg25", "chameleon"])
def test_verify_continues_after_missing_key(backend_factory, tmp_path, name):
    known = backend_factory(name, "known")
    unknown = backend_factory(name, "unknown")
    first = generate(unknown, "Unknown")
    second = generate(known, "Known")
    data = tmp_path / "data"
    data.write_bytes(b"Verify every signature.\n")
    signatures = []
    for service, key in ((unknown, first), (known, second)):
        path = tmp_path / (key.fingerprint + ".sig")
        assert_ok(service.sign_file(str(data), str(path), key.fingerprint, armor=False))
        signatures.append(path.read_bytes())
    mixed = tmp_path / "mixed.sig"
    mixed.write_bytes(b"".join(signatures))
    result = known.verify_file_signature(str(data), str(mixed))
    assert not result.ok
    assert [signature.state for signature in result.signatures] == ["missing_key", "valid"]
