# GPGWrap 1.3.0

## Added

- Saved OpenPGP profiles with on-demand CLI detection and optional key-directory overrides.
- Encrypt / Decrypt, Sign / Verify, Keys, and Settings tabs.
- Native Sequoia `sq` operations, local trust links, and RFC 9980 key presets for hybrid ML-KEM encryption and ML-DSA signatures.
- Optional Sequoia Chameleon profile and verification of inline-signed files.

## Changed

- Switching profiles reloads keys and clears recipient and signer selections.
- Verification displays signature validity and signer trust separately. Sequoia reports aggregate results.

## Fixed

- Whole-message paste and untouched decrypted text preserve line endings and Unicode spacing.
- Mixed signatures and signed-only input receive distinct outcomes. Cancelled or failed operations leave existing files intact.
