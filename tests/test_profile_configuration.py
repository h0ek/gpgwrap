import json
import os
import shutil
import threading
import time

import pytest
from PySide6.QtCore import QSettings, QThreadPool
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QDialog, QDialogButtonBox

from conftest import FIXTURES
from gpgwrap.chameleon_service import ChameleonService
from gpgwrap.gpg_service import GPGService
from gpgwrap.profile_settings import ProfileDialog, ProfileSettings
from gpgwrap.profiles import BackendProfile, DetectedBackend, discover_backends
from gpgwrap.sq_service import SqService


def wait_until(predicate):
    deadline = time.monotonic() + 5
    while not predicate() and time.monotonic() < deadline:
        QTest.qWait(10)
    assert predicate()


def test_detect_real_executables_without_opening_a_store(tmp_path, monkeypatch):
    programs = {
        "gpg": os.environ.get("GPGWRAP_CHAMELEON"),
        "gpg2": os.environ.get("GPGWRAP_GPG24"),
        "gpg-sq": os.environ.get("GPGWRAP_CHAMELEON"),
        "sq": os.environ.get("GPGWRAP_SQ"),
    }
    if not all(programs.values()):
        pytest.skip("Set GPGWRAP_CHAMELEON, GPGWRAP_GPG24 and GPGWRAP_SQ for real discovery.")
    path = tmp_path / "bin"
    path.mkdir()
    for name, program in programs.items():
        (path / name).symlink_to(program)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", str(path))
    for variable in (
        "HOME", "GNUPGHOME", "SEQUOIA_HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME",
        "SEQUOIA_CERT_STORE", "SEQUOIA_KEY_STORE", "PGP_CERT_D",
    ):
        monkeypatch.setenv(variable, str(tmp_path / variable))
    backends = discover_backends()
    assert [(backend.backend, backend.binary) for backend in backends] == [
        ("chameleon", str(path / "gpg")),
        ("gnupg", str(path / "gpg2")),
        ("sq", str(path / "sq")),
    ]
    assert all(backend.version for backend in backends)
    assert list(tmp_path.iterdir()) == [path]


def test_empty_path_and_invalid_executable(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    assert discover_backends() == []
    with pytest.raises(ValueError, match="could not be found"):
        BackendProfile.detect("Broken", str(tmp_path / "missing"))


def test_discovery_ignores_timed_out_executable(tmp_path, monkeypatch):
    executable = tmp_path / "gpg"
    executable.write_text("#!/bin/sh\nexec /usr/bin/sleep 30\n")
    executable.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr("gpgwrap.profiles.PROBE_TIMEOUT", 0.05)
    assert discover_backends() == []
    with pytest.raises(ValueError, match="timed out"):
        BackendProfile.detect("Slow", "gpg")


@pytest.mark.parametrize("explicit_home", [False, True])
def test_save_and_reopen_profile(app, tmp_path, explicit_home):
    settings_path = str(tmp_path / "settings.ini")
    dialog = ProfileDialog(None)
    dialog.label.setText("Test profile")
    dialog.binary.setText(shutil.which("gpg"))
    home = tmp_path / "keys"
    if explicit_home:
        dialog.home.setText(str(home))
    assert dialog.home.placeholderText() == "Leave blank to use the backend default"
    dialog.buttons.button(QDialogButtonBox.Save).click()
    wait_until(lambda: dialog.result() == QDialog.Accepted)
    assert not home.exists()
    created = dialog.profile

    store = ProfileSettings(QSettings(settings_path, QSettings.IniFormat))
    assert store.save([BackendProfile.system(), created])
    reopened = ProfileSettings(QSettings(settings_path, QSettings.IniFormat))
    assert reopened.load() == [BackendProfile.system(), created]
    assert not reopened.warning
    editor = ProfileDialog(reopened.load()[1])
    assert editor.home.text() == (str(home) if explicit_home else "")


def test_load_existing_profile_from_settings(tmp_path):
    settings = QSettings(str(tmp_path / "settings.ini"), QSettings.IniFormat)
    home = str(tmp_path / "legacy-home")
    saved = {
        "id": "existing", "label": "Existing", "backend": "gnupg",
        "binary": "/usr/bin/gpg", "version": "gpg (GnuPG) 2.4.9", "home": home,
    }
    settings.setValue("profiles", json.dumps([saved]))
    store = ProfileSettings(settings)
    assert store.load()[1] == BackendProfile(**saved)
    assert not store.warning


def test_detection_dialog_fills_fields_on_selection_without_saving(app, monkeypatch):
    gui_thread = threading.get_ident()
    worker_threads = []
    executable = shutil.which("gpg")
    result = DetectedBackend("gnupg", "gpg (GnuPG) 2.4.9", executable)

    def discover():
        worker_threads.append(threading.get_ident())
        return [result]

    monkeypatch.setattr("gpgwrap.profile_settings.discover_backends", discover)
    dialog = ProfileDialog(None, discover=True)
    wait_until(lambda: dialog.detected_backends.count() == 1)
    assert worker_threads and worker_threads[0] != gui_thread
    assert "GnuPG" in dialog.detected_backends.itemText(0)
    assert result.version in dialog.detected_backends.itemText(0)
    assert result.binary in dialog.detected_backends.itemText(0)
    assert not dialog.binary.text()
    dialog.detected_backends.activated.emit(0)
    assert dialog.binary.text() == result.binary
    assert dialog.label.text()
    assert not dialog.home.text()
    assert dialog.profile is None and dialog.result() != QDialog.Accepted
    dialog.reject()
    assert QThreadPool.globalInstance().waitForDone(5000)


def test_detection_dialog_explains_empty_path_and_bad_manual_path(app, tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    dialog = ProfileDialog(None, discover=True)
    wait_until(lambda: "No supported backend" in dialog.message.text())
    dialog.label.setText("Custom")
    dialog.binary.setText(str(tmp_path / "missing"))
    dialog.buttons.button(QDialogButtonBox.Save).click()
    wait_until(lambda: "could not be found" in dialog.message.text())
    assert dialog.profile is None and dialog.result() != QDialog.Accepted
    dialog.binary.setText("/manual/path/is/still/editable")
    assert dialog.binary.text() == "/manual/path/is/still/editable"


@pytest.mark.parametrize("variable, adapter", [
    ("GPGWRAP_GPG24", GPGService),
    ("GPGWRAP_CHAMELEON", ChameleonService),
    ("GPGWRAP_SQ", SqService),
])
def test_real_default_and_explicit_profiles_use_different_stores(
    variable, adapter, tmp_path, monkeypatch,
):
    executable = os.environ.get(variable)
    if not executable:
        pytest.skip(f"Set {variable} to test the real inherited store.")
    default_home = tmp_path / "inherited"
    default_home.mkdir(mode=0o700)
    explicit_home = tmp_path / "explicit"
    monkeypatch.setenv("GNUPGHOME", str(default_home))
    monkeypatch.setenv("SEQUOIA_HOME", str(default_home))
    default = adapter(profile=BackendProfile.detect("Default", executable))
    explicit = adapter(profile=BackendProfile.detect("Explicit", executable, str(explicit_home)))
    assert not explicit_home.exists()
    assert default.list_public_keys() == []
    assert explicit.list_public_keys() == []
    fixture = str(FIXTURES / "public.asc")
    result = default.import_key_file(fixture)
    assert result.ok, result.error or result.stderr
    assert len(default.list_public_keys()) == 1
    assert explicit.list_public_keys() == []
    result = explicit.import_key_file(fixture)
    assert result.ok, result.error or result.stderr
    assert len(explicit.list_public_keys()) == 1
