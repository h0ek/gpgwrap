# GPGWrap

GPGWrap is a Linux desktop GUI for GnuPG (`gpg`) and Sequoia PGP (`sq`), with optional support for Sequoia Chameleon (`gpg-sq`). It lets you encrypt, decrypt, sign, and verify text or files, and manage keys using the selected backend.

Use **Settings → Detect backends** to find supported tools on your PATH, then switch between saved profiles from the main window. Each profile can use its own key directory or the backend’s default.

With a supported Sequoia `sq` version, GPGWrap offers RFC 9980 key presets for hybrid post-quantum encryption and signatures.

![GPGWrap screenshot](https://raw.githubusercontent.com/h0ek/gpgwrap/main/screenshot.webp)

## Features

The **Encrypt / Decrypt**, **Sign / Verify**, **Keys**, and **Settings** tabs
share a profile selector. Detection checks `gpg`, `gpg2`, `gpg-sq`, and `sq`.
Select a result to fill the form or enter an executable manually, then save the
profile. Leave **Key directory** blank to inherit the backend's environment.
Operations use the profile selected when they start. Switching profiles reloads
keys and clears recipients and signing keys.

### Text mode
- Encrypt text
- Decrypt text
- Sign text
- Verify clear-signed text
- Verify detached signatures

### File mode
- Encrypt files
- Decrypt files
- Sign files
- Verify detached signatures or inline-signed files

### Key management
- Import keys from file
- Import armored keys directly from clipboard
- Export public keys
- Copy public key to clipboard
- Generate passphrase-protected keys
- GnuPG: delete keys, certify keys locally or for export, and set ownertrust independently
- Sequoia `sq`: import public certificates and secret keys, and add or retract local trust links
- Chameleon: set ownertrust. Key certification and deletion are unavailable.

### Operation controls
- Responsive CLI operations with a cancel button
- Confirmation before replacing existing output files
- Main-window title bar: title and Close on Sway/Hyprland; standard decorations with Minimize, Maximize and Close requested on other desktops

## Requirements

- Linux desktop environment
- Python 3.10+
- PySide6 (installed with GPGWrap) and the system libraries required by Qt
- GnuPG `gpg`, `gpg-agent` and desktop `pinentry` for GnuPG profiles. Tested with
  Fedora GnuPG 2.4.9 and standalone upstream GnuPG 2.5.25. The System gpg
  profile keeps GnuPG's default key directory, including `GNUPGHOME`.
- Sequoia `sq` 1.5.1 or later in the 1.5 series for Sequoia profiles. Select a
  Sequoia home directory when you want a separate store. GPGWrap prompts for
  passphrases in the GUI.
- Optional Sequoia Chameleon 0.13.2 or later in the 0.13 series for a separate
  Chameleon profile. Select `gpg-sq` or its `gpg` alias. Use a directory
  without a legacy `secring.gpg`. Chameleon uses GnuPG's `gpg-agent` and stores
  public certificate imports in its `pubring.cert.d` overlay.

### Post-quantum keys

Sequoia profiles using OpenSSL 3.5 or later offer RFC 9980 presets for hybrid
ML-KEM-768 + X25519 encryption, with a choice of classical or hybrid
ML-DSA-65 + Ed25519 signatures. Use the regular presets for classical key
exchange across backends. RFC 9980 interoperability with GnuPG 2.5 and
an all-recipient post-quantum encryption requirement are unavailable in this
release.

## Install with pipx

```bash
pipx install gpgwrap
```

Install directly from GitHub:

```bash
pipx install git+https://github.com/h0ek/gpgwrap.git
```

## Run
```bash
gpgwrap
```

## Keyboard shortcuts

- `Ctrl+E` — switch to Encrypt and run the action in the current mode
- `Ctrl+D` — switch to Decrypt and run the action in the current mode

## Install desktop launcher and icon

After installation, you can install the desktop entry and icon for the current user:
```bash
gpgwrap-install-desktop
```
After that, GPGWrap should appear in your application menu.

## Notes
- The selected CLI manages keys, performs cryptographic operations and assesses trust.
- Use distinct directories when testing or running different CLI installations.
- Decryption and signature verification are reported separately. Successfully decrypted content can be shown or saved with an explicit signature warning; failed integrity checks discard the output.
- Text mode uses UTF-8. Whole messages pasted into the editor and untouched
  CLI output keep their original text. Editing can normalize paragraph breaks.
  Use File mode for binary data or byte-exact file signatures.
- Sequoia returns aggregate signature results. GnuPG profiles can show individual
  signatures and the signer trust reported by the CLI.
- Output files are written through a private temporary file. The input file and its links cannot be used as output, and existing output files are only replaced after a successful operation.
- Message contents are excluded from the operation log. Clear fields also clears the log.
- Cancellation stops the CLI process; keyring changes already made are retained.
- Set `GPGWRAP_DECORATIONS=on` to use the system title bar with all window controls, or `GPGWRAP_DECORATIONS=off` to hide the title bar. System title bars follow the desktop theme and window-manager rules.

## Upgrade

```bash
pipx upgrade gpgwrap
```

If you installed GPGWrap from GitHub, you may need to force reinstall to get the latest version:

```bash
pipx install --force git+https://github.com/h0ek/gpgwrap.git
```

## Uninstall

Remove the application:

```bash
pipx uninstall gpgwrap
```

Remove desktop entry and icon (optional):

```bash
rm ~/.local/share/applications/gpgwrap.desktop
rm ~/.local/share/icons/hicolor/256x256/apps/gpgwrap.png
```
