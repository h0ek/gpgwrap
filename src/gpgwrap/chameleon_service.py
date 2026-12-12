import os
from pathlib import Path

from .gpg_service import GPGService


class ChameleonService(GPGService):
    unavailable = {
        "certify": "Chameleon does not implement local or exportable key certification.",
        "delete": "Chameleon does not implement public or secret key deletion.",
    }

    def _profile_arguments(self) -> list[str]:
        if self.profile.backend != "chameleon":
            raise ValueError("Chameleon requires a Chameleon profile.")
        configured = self.profile.home or os.environ.get("GNUPGHOME")
        home = Path(configured) if configured else Path.home() / ".gnupg"
        if (home / "secring.gpg").exists():
            raise ValueError("Choose a Chameleon directory without a legacy secring.gpg to avoid CLI migration.")
        return super()._profile_arguments()

    def _assess_decryption(self, result):
        tags = self._status_tags(result)
        if "DECRYPTION_OKAY" in tags and "DECRYPTION_INFO" not in tags:
            result.error = "Chameleon did not report encryption. Use Verify for signed-only data."
        return super()._assess_decryption(result)

    def sign_public_key(self, target_fingerprint, signer, local_only=True):
        return self._failure(self.unavailable["certify"])

    def delete_key(self, fingerprint, secret_too=False):
        return self._failure(self.unavailable["delete"])
