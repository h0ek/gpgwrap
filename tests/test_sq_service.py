import os
import subprocess
import time

import pytest

from gpgwrap.profiles import BackendProfile
from gpgwrap.sq_service import SqService


@pytest.fixture
def sq_factory(tmp_path):
    binary = os.environ.get("GPGWRAP_SQ")
    if not binary:
        pytest.skip("Set GPGWRAP_SQ to test Sequoia sq 1.5.1.")

    def create(name, passphrase="audit-only"):
        profile = BackendProfile.detect(name, binary, str(tmp_path / name))
        assert profile.backend == "sq"
        return SqService(profile, password_provider=lambda: passphrase)

    return create


def generate(service, name="Alice", preset="Modern ECC"):
    result = service.generate_key(name, f"{name.lower()}@example.test", "", preset, "0", "audit-only")
    assert result.ok, result.stderr or result.error
    keys = service.list_secret_keys()
    return next(key for key in keys if key.primary_uid.startswith(name))


def test_sq_text_and_trust(sq_factory):
    alice = sq_factory("alice")
    bob = sq_factory("bob")
    key = generate(alice)
    fingerprint = key.fingerprint
    certificate = alice.export_public_key_ascii(fingerprint)
    assert certificate.ok
    assert bob.import_key_text(certificate.stdout).ok
    original = "   Zażółć\r\n\n  końcowe spacje   "
    result = alice.encrypt_text(original, [fingerprint], fingerprint)
    assert result.ok, result.stderr or result.error
    opened = alice.decrypt_text(result.stdout)
    assert opened.decryption_ok and opened.stdout == original
    assert not opened.signature_warning
    detached = alice.detach_sign_text(original, fingerprint)
    assert detached.ok, detached.stderr or detached.error
    untrusted = bob.verify_detached_signature(original, detached.stdout)
    assert not untrusted.ok and "unauthenticated signers: 1" in untrusted.summary
    uid = key.primary_uid
    assert bob.set_link(fingerprint, uid, True).ok
    trusted = bob.verify_detached_signature(original, detached.stdout)
    assert trusted.ok and "authenticated signers: 1" in trusted.summary
    assert not trusted.signatures
    assert not bob.verify_detached_signature(original + "?", detached.stdout).ok
    clear = alice.clearsign_text("hello\n", fingerprint)
    assert clear.ok, clear.stderr or clear.error
    assert bob.verify_clearsigned_text(clear.stdout).ok
    time.sleep(1.05)
    assert bob.set_link(fingerprint, uid, False).ok
    assert not bob.verify_clearsigned_text(clear.stdout).ok


def test_sq_binary_atomic_files(sq_factory, tmp_path):
    service = sq_factory("alice")
    key = generate(service)
    original, cipher, plain, signature = [tmp_path / name for name in (
        "original.bin", "cipher.pgp", "plain.bin", "signature.pgp"
    )]
    original.write_bytes(bytes(range(256)) * 3)
    result = service.encrypt_file(str(original), str(original), [key.fingerprint], overwrite=True)
    assert not result.ok
    assert original.read_bytes() == bytes(range(256)) * 3
    result = service.encrypt_file(str(original), str(cipher), [key.fingerprint])
    assert result.ok, result.stderr or result.error
    result = service.decrypt_file(str(cipher), str(plain))
    assert result.decryption_ok, result.stderr or result.error
    assert plain.read_bytes() == original.read_bytes()
    assert plain.stat().st_mode & 0o777 == 0o600
    result = service.sign_file(str(original), str(signature), key.fingerprint, armor=False)
    assert result.ok, result.stderr or result.error
    assert service.verify_file_signature(str(original), str(signature)).ok
    encrypted = cipher.read_bytes()
    cipher.write_bytes(encrypted[:-7])
    result = service.decrypt_file(str(cipher), str(plain), overwrite=True)
    assert not result.decryption_ok
    assert plain.read_bytes() == original.read_bytes()
    service.password_provider = lambda: None
    cipher.write_bytes(encrypted)
    assert service.decrypt_file(str(cipher), str(plain), overwrite=True).returncode == 130
    assert plain.read_bytes() == original.read_bytes()


def test_sq_mixed_signature_summary_fails_closed(tmp_path):
    profile = BackendProfile("sq", "sq", "sq", "sq", "sq 1.5.1", str(tmp_path))

    def runner(command, data):
        return subprocess.CompletedProcess(
            command, 0, b"", "1\u00a0authenticated signature, 1\u00a0bad signature.\n".encode()
        )

    service = SqService(profile, runner)
    result = service.verify_clearsigned_text("mixed")
    assert not result.ok
    assert result.signature_warning
    assert "Bad or unverified signatures: 1" in result.summary
    assert result.signatures == []


@pytest.mark.parametrize("preset, signing_algorithm", [
    ("ML-KEM-768 + X25519 (encryption)", "EdDSA"),
    ("ML-KEM-768 + X25519 and ML-DSA-65 + Ed25519", "ML-DSA"),
])
def test_sq_rfc9980_encrypt_and_sign(sq_factory, tmp_path, preset, signing_algorithm):
    sender = sq_factory("sender")
    receiver = sq_factory("receiver")
    key = generate(receiver, "Receiver", preset)
    fpr = key.fingerprint
    key_file = tmp_path / "rfc9980.asc"
    assert receiver.export_public_key_to_file(fpr, str(key_file)).ok
    assert sender.import_key_file(str(key_file)).ok
    assert fpr in {cert.fingerprint for cert in sender.list_public_keys()}
    message = "  RFC 9980\n\n"
    ciphertext = sender.encrypt_text(message, [fpr])
    assert ciphertext.ok, ciphertext.stderr
    packets = sender._run(["packet", "dump"], ciphertext.stdout.encode()).stdout
    assert "ML-KEM-768+X25519" in packets
    plaintext = receiver.decrypt_text(ciphertext.stdout)
    assert plaintext.decryption_ok and plaintext.stdout == message
    signature = receiver.detach_sign_text(message, fpr)
    assert signature.ok, signature.stderr
    packets = sender._run(["packet", "dump"], signature.stdout.encode()).stdout
    assert signing_algorithm in packets
    assert sender.set_link(fpr, key.primary_uid, True).ok
    assert sender.verify_detached_signature(message, signature.stdout).ok
    assert not sender.verify_detached_signature(message + "!", signature.stdout).ok
