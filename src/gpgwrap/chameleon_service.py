from pathlib import Path

from .gpg_service import GPGService


class ChameleonService(GPGService):
    unavailable = {
        "certify": "Chameleon does not implement local or exportable key certification.",
        "delete": "Chameleon does not implement public or secret key deletion.",
    }

    def _profile_arguments(self) -> list[str]:
        if self.profile.backend != "chameleon" or self.profile.home is None:
            raise ValueError("Chameleon requires an explicit profile and key directory.")
        if (Path(self.profile.home) / "secring.gpg").exists():
            raise ValueError("Choose a Chameleon directory without a legacy secring.gpg to avoid CLI migration.")
        return super()._profile_arguments()

    def sign_public_key(self, target_fingerprint, signer, local_only=True):
        return self._failure(self.unavailable["certify"])

    def delete_key(self, fingerprint, secret_too=False):
        return self._failure(self.unavailable["delete"])
