from __future__ import annotations

import re
import tempfile
from pathlib import Path

from .file_io import AtomicOutput
from .models import GPGKey, GPGResult
from .process import execute_process
from .profiles import BackendProfile


FINGERPRINT = r"(?:[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})"
ENCRYPTED = re.compile(r"Encrypted(?: and protected)? using [A-Z0-9-]+(?:/[A-Z0-9-]+)?")
REPORT = re.compile(
    r"(?P<trusted>[0-9]+)[ \u00a0]authenticated signatures?"
    r"(?P<rest>(?:, [0-9]+[ \u00a0][a-z -]+)*)\."
)


class SqService:
    classical_presets = {
        "Modern ECC": ("cv25519", "rfc4880"),
        "RSA 3072": ("rsa3k", "rfc4880"),
        "RSA 4096": ("rsa4k", "rfc4880"),
    }
    pq_presets = {
        "ML-KEM-768 + X25519 (encryption)": ("cv25519", "rfc4880"),
        "ML-KEM-768 + X25519 and ML-DSA-65 + Ed25519": ("mldsa65-ed25519", "rfc9580"),
    }
    unavailable = {"delete": "sq has no certificate-store deletion command."}

    def __init__(
        self, profile: BackendProfile, runner=execute_process, password_provider=lambda: "",
    ):
        if profile.backend != "sq":
            raise ValueError("sq requires a Sequoia profile.")
        self.profile = profile
        self.runner = runner
        self.password_provider = password_provider

    @property
    def _supports_pq_presets(self) -> bool:
        match = re.search(r"\(OpenSSL ([0-9]+)\.([0-9]+)\.", self.profile.version)
        return bool(match and tuple(map(int, match.groups())) >= (3, 5))

    @property
    def key_presets(self) -> tuple[str, ...]:
        return tuple(self.classical_presets) + (
            tuple(self.pq_presets) if self._supports_pq_presets else ()
        )

    @property
    def pq_status(self) -> str:
        policy = "sq has no CLI option requiring PQ encryption for every recipient."
        if self._supports_pq_presets:
            return f"RFC 9980 ML-KEM and ML-DSA key presets are available. {policy}"
        return f"PQ key presets require an sq build using OpenSSL 3.5 or later. {policy}"

    def _failure(self, message: str, code: int = 1) -> GPGResult:
        return GPGResult(False, "", "", code, error=message)

    def _command(self) -> list[str]:
        command = [self.profile.binary, "--cli-version", "1.5.1", "--batch"]
        if self.profile.home is None:
            return command
        home = Path(self.profile.home)
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
        return [
            "/usr/bin/env", "-u", "GPG_AGENT_INFO", "-u", "GNUPG_SOCK_DIR",
            "-u", "SEQUOIA_CERT_STORE", "-u", "SEQUOIA_KEY_STORE", "-u", "PGP_CERT_D",
            "LC_ALL=C", f"GNUPGHOME={home / 'gnupg'}", *command, "--home", str(home),
        ]

    def _run(
        self, args: list[str], data: bytes | None = None, password: str = "",
        *, decode_stdout: bool = True,
    ) -> GPGResult:
        try:
            command = self._command()
            with tempfile.TemporaryDirectory(prefix="gpgwrap-sq-") as directory:
                temp = Path(directory)
                if password:
                    passfile = temp / "password"
                    passfile.touch(mode=0o600)
                    passfile.write_bytes(password.encode("utf-8"))
                    if args[:2] == ["key", "generate"]:
                        args = [*args, "--new-password-file", str(passfile)]
                    else:
                        command.extend(["--password-file", str(passfile)])
                completed = self.runner([*command, *args], data)
            stderr = completed.stderr.decode("utf-8", errors="replace")
            if completed.returncode == 130:
                return self._failure("Operation cancelled.", 130)
            stdout = completed.stdout.decode("utf-8") if decode_stdout else ""
            return GPGResult(completed.returncode == 0, stdout, stderr, completed.returncode)
        except UnicodeDecodeError:
            return self._failure("Output is not valid UTF-8 text. Use File mode to preserve the original bytes.")
        except (OSError, ValueError, UnicodeError) as error:
            return self._failure(f"Could not run sq: {error}")

    def _run_private(self, args, data=None, *, decode_stdout=True):
        password = self.password_provider()
        if password is None:
            return self._failure("Operation cancelled.", 130)
        return self._run(args, data, password, decode_stdout=decode_stdout)

    def _write(self, args, output_file, input_file=None, overwrite=False, *,
               private=False, output_option="--output", decrypt=False):
        try:
            with AtomicOutput(output_file, input_file, overwrite) as output:
                command = [*args, output_option, str(output.temporary)]
                if input_file is not None:
                    command.append(str(Path(input_file).expanduser().resolve(strict=True)))
                run = self._run_private if private else self._run
                result = run(command)
                if decrypt:
                    self._decrypt_result(result)
                if result.ok:
                    output.commit()
                return result
        except (OSError, ValueError) as error:
            return self._failure(f"Could not save output: {error}")

    def _list(self, secret: bool) -> list[GPGKey]:
        args = ["key", "list"] if secret else ["cert", "list", "--amount", "0"]
        result = self._run(args)
        if not result.ok:
            return []
        keys = []
        current = None
        for line in result.stdout.split("\n"):
            entry = re.fullmatch(" - (" + FINGERPRINT + ")", line)
            if entry:
                fingerprint = entry[1]
                current = GPGKey(
                    "sec" if secret else "pub", fingerprint, fingerprint,
                    [], "", "", False, False, False,
                )
                keys.append(current)
                continue
            if line.startswith(" - "):
                current = None
            if current is None:
                continue
            uid = re.fullmatch(r"   - \[[^]]+\] (.*)", line)
            if uid is None and secret:
                uid = re.fullmatch(r"   - user ID: (.*) \((?:un)?authenticated\)", line)
            if uid is not None and uid[1] not in current.user_ids:
                current.user_ids.append(uid[1])
            current.expired |= line.startswith("   - expired ")
            current.revoked |= line.startswith("   - revoked")
        return keys

    def list_public_keys(self):
        return self._list(secret=False)

    def list_secret_keys(self):
        return self._list(secret=True)

    def _encrypt_args(self, recipients, signer, armor):
        if not recipients or any(not re.fullmatch(FINGERPRINT, fpr) for fpr in recipients):
            raise ValueError("Select recipients by full certificate fingerprint.")
        args = ["encrypt"]
        for recipient in recipients:
            args.extend(["--for", recipient])
        args.extend(["--signer", signer] if signer else ["--without-signature"])
        if not armor:
            args.append("--binary")
        return args

    def encrypt_text(self, text, recipients, sign_with=None):
        try:
            args = self._encrypt_args(recipients, sign_with, True)
            run = self._run_private if sign_with else self._run
            return run(args, text.encode("utf-8"))
        except (ValueError, UnicodeError) as error:
            return self._failure(str(error))

    def encrypt_file(self, input_file, output_file, recipients, armor=False, sign_with=None,
                     overwrite=False):
        try:
            args = self._encrypt_args(recipients, sign_with, armor)
            return self._write(args, output_file, input_file, overwrite, private=bool(sign_with))
        except ValueError as error:
            return self._failure(str(error))

    def _signature_summary(self, result: GPGResult, *, decrypt: bool) -> GPGResult:
        reports = [
            match for line in result.stderr.split("\n")
            if (match := REPORT.fullmatch(line))
        ]
        if len(reports) != 1:
            if result.ok:
                result.signature_warning = True
                result.summary = "sq did not provide a recognized signature summary."
            if not decrypt:
                result.ok = False
            return result
        report = reports[0]
        trusted = int(report["trusted"])
        valid_untrusted = 0
        other = 0
        for entry in report["rest"].split(", ")[1:]:
            count, state = re.split("[ \u00a0]", entry, maxsplit=1)
            if state in ("unauthenticated signature", "unauthenticated signatures"):
                valid_untrusted += int(count)
            else:
                other += int(count)
        result.signature_warning = bool(valid_untrusted or other)
        if not decrypt:
            result.ok = result.ok and trusted > 0 and not result.signature_warning
        summary = []
        if trusted:
            summary.append(f"Valid signatures with authenticated signers: {trusted}.")
        if valid_untrusted:
            summary.append(f"Valid signatures with unauthenticated signers: {valid_untrusted}.")
        if other:
            summary.append(f"Bad or unverified signatures: {other}. See the CLI diagnostics.")
        if not summary and not decrypt:
            summary.append("sq reported no verified signatures.")
        result.summary = "\n".join(summary)
        return result

    def _decrypt_result(self, result):
        has_encryption = any(ENCRYPTED.fullmatch(line) for line in result.stderr.split("\n"))
        result.decryption_ok = result.ok and has_encryption
        if result.ok and not has_encryption:
            result.ok = False
            result.error = "sq did not report decryption. Use Verify for signed-only data."
        if not result.decryption_ok:
            result.stdout = ""
        return self._signature_summary(result, decrypt=True)

    def decrypt_text(self, text):
        return self._decrypt_result(self._run_private(["decrypt"], text.encode("utf-8")))

    def decrypt_file(self, input_file, output_file, overwrite=False):
        return self._write(
            ["decrypt"], output_file, input_file, overwrite, private=True, decrypt=True,
        )

    def clearsign_text(self, text, signer):
        return self._run_private(["sign", "--signer", signer, "--cleartext"], text.encode("utf-8"))

    def detach_sign_text(self, text, signer):
        return self._run_private(
            ["sign", "--signer", signer, "--signature-file", "-"], text.encode("utf-8")
        )

    def sign_file(self, input_file, output_file, signer, detached=True, armor=True, overwrite=False):
        args = ["sign", "--signer", signer]
        if not armor:
            args.append("--binary")
        if not detached:
            args.append("--message")
        option = "--signature-file" if detached else "--output"
        return self._write(
            args, output_file, input_file, overwrite, private=True, output_option=option,
        )

    def _verify(self, args, data=None):
        result = self._run(args, data, decode_stdout=False)
        return self._signature_summary(result, decrypt=False)

    def verify_clearsigned_text(self, signed_text):
        return self._verify(["verify", "--cleartext"], signed_text.encode("utf-8"))

    def verify_detached_signature(self, text, signature):
        try:
            with tempfile.TemporaryDirectory(prefix="gpgwrap-verify-") as directory:
                path = Path(directory) / "signature.asc"
                path.write_bytes(signature.encode("utf-8"))
                return self._verify(["verify", "--signature-file", str(path)], text.encode("utf-8"))
        except (OSError, UnicodeError) as error:
            return self._failure(f"Could not prepare verification: {error}")

    def verify_file_signature(self, file_path, signature_path=None):
        source = str(Path(file_path).expanduser().absolute())
        if signature_path is not None:
            signature = str(Path(signature_path).expanduser().absolute())
            return self._verify(["verify", "--signature-file", signature, source])
        try:
            with tempfile.TemporaryDirectory(prefix="gpgwrap-verify-") as directory:
                temp = str(Path(directory) / "message")
                return self._verify(["verify", "--message", "--output", temp, source])
        except OSError as error:
            return self._failure(f"Could not prepare verification: {error}")

    def import_key_file(self, file_path):
        return self._run(["cert", "import", str(Path(file_path).expanduser().absolute())])

    def import_secret_key_file(self, file_path):
        return self._run(["key", "import", str(Path(file_path).expanduser().absolute())])

    def import_key_text(self, armored_text):
        return self._run(["cert", "import"], armored_text.encode("utf-8"))

    def export_public_key_ascii(self, fingerprint):
        return self._run(["cert", "export", "--cert", fingerprint])

    def export_public_key_to_file(self, fingerprint, output_file, overwrite=False):
        return self._write(["cert", "export", "--cert", fingerprint], output_file, overwrite=overwrite)

    def generate_key(self, name, email, comment, preset, expiry, passphrase):
        if not all((name.strip(), email.strip(), passphrase)):
            return self._failure("Name, email and passphrase are required.")
        if any(c in value for value in (name, email, comment) for c in "<>\r\n\0"):
            return self._failure("Key fields must not contain angle brackets, line breaks or NUL characters.")
        if preset not in self.key_presets:
            return self._failure("Unsupported key preset.")
        suite, profile = (self.classical_presets | self.pq_presets)[preset]
        algorithm = ["--encryption-algorithm", "mlkem768-x25519"] if preset in self.pq_presets else []
        if re.fullmatch(r"[1-9][0-9]*", expiry):
            expiry += "d"
        uid = f"{name} ({comment}) <{email}>" if comment else f"{name} <{email}>"
        return self._run([
            "key", "generate", "--own-key", "--userid", uid, "--cipher-suite", suite,
            "--profile", profile, *algorithm, "--expiration", "never" if expiry == "0" else expiry,
        ], password=passphrase)

    def set_link(self, fingerprint, user_id, trusted):
        if not re.fullmatch(FINGERPRINT, fingerprint) or not user_id:
            return self._failure("Select a certificate fingerprint and user ID.")
        return self._run([
            "pki", "link", "add" if trusted else "retract",
            "--cert", fingerprint, f"--userid={user_id}",
        ])

    def describe_verify_result(self, result):
        return result.error or result.summary or "sq could not verify the signature. See the CLI diagnostics."

    def describe_decrypt_result(self, result):
        if result.error:
            return result.error
        if not result.decryption_ok:
            return "sq rejected the encrypted message. See the CLI diagnostics for decryption and signature checks."
        return "\n".join(filter(None, ("Decryption successful.", result.summary)))

    def describe_encrypt_result(self, result):
        return "Encryption completed." if result.ok else self.describe_generic_failure(result)

    def describe_sign_result(self, result):
        return "Signing completed." if result.ok else self.describe_generic_failure(result)

    def describe_generic_failure(self, result):
        return result.error or "sq rejected the operation. See the CLI diagnostics."
