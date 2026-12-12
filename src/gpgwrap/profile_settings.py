from __future__ import annotations

import json
from dataclasses import asdict, fields
from functools import partial
from pathlib import Path

from PySide6.QtCore import QObject, QRunnable, QSettings, QThreadPool, Qt, Signal
from PySide6.QtWidgets import QComboBox, QDialog, QDialogButtonBox, QFormLayout, QLabel, QLineEdit

from .profiles import BACKEND_LABELS, BackendProfile, discover_backends


class ProfileSettings:
    def __init__(self, settings: QSettings | None = None):
        self.settings = settings if settings is not None else QSettings("GPGWrap", "GPGWrap")
        self.warning = ""

    def load(self) -> list[BackendProfile]:
        try:
            records = json.loads(self.settings.value("profiles", "[]", type=str))
            if not isinstance(records, list):
                raise ValueError
            profiles = []
            ids = {"system"}
            for record in records:
                if not isinstance(record, dict):
                    raise ValueError
                values = {
                    field.name: record[field.name]
                    for field in fields(BackendProfile) if field.name != "home"
                }
                if not all(isinstance(value, str) and value for value in values.values()):
                    raise ValueError
                home = record.get("home")
                if home is not None and not isinstance(home, str):
                    raise ValueError
                profile = BackendProfile(**values, home=home or None)
                if profile.id in ids:
                    raise ValueError
                ids.add(profile.id)
                profiles.append(profile)
            return [BackendProfile.system(), *profiles]
        except (ValueError, KeyError, TypeError):
            self.warning = "Saved profiles could not be read. Check the application settings."
            return [BackendProfile.system()]

    def save(self, profiles: list[BackendProfile]) -> bool:
        if self.warning:
            return False
        self.settings.setValue(
            "profiles", json.dumps([asdict(profile) for profile in profiles if profile.id != "system"])
        )
        self.settings.sync()
        return self.settings.status() == QSettings.NoError


class ProbeSignals(QObject):
    finished = Signal(object, str)


class ProfileProbe(QRunnable):
    def __init__(self, check):
        super().__init__()
        self.check = check
        self.signals = ProbeSignals()

    def run(self):
        try:
            result = self.check()
        except (OSError, ValueError) as error:
            self.signals.finished.emit(None, str(error))
        else:
            self.signals.finished.emit(result, "")


class ProfileDialog(QDialog):
    def __init__(self, existing: BackendProfile | None, parent=None, *, discover=False):
        super().__init__(parent)
        self.setWindowTitle("Edit profile" if existing else "Add profile")
        self.existing = existing
        self.profile = None
        self.label = QLineEdit(existing.label if existing else "")
        self.binary = QLineEdit(existing.binary if existing else "")
        self.home = QLineEdit((existing.home or "") if existing else "")
        self.binary.setPlaceholderText("gpg, gpg2, gpg-sq, sq, or an executable path")
        self.home.setPlaceholderText("Leave blank to use the backend default")
        form = QFormLayout(self)
        self.detected_backends = QComboBox()
        self.detected_backends.setPlaceholderText("Select a detected backend")
        self.detected_backends.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.detected_backends.setMinimumContentsLength(36)
        self.detected_backends.activated.connect(self._select_detected)
        if discover:
            form.addRow("Detected backend", self.detected_backends)
            self.detected_backends.setEnabled(False)
        else:
            self.detected_backends.hide()
        form.addRow("Label", self.label)
        form.addRow("CLI executable", self.binary)
        form.addRow("Key directory", self.home)
        self.message = QLabel()
        self.message.setTextFormat(Qt.PlainText)
        self.message.setWordWrap(True)
        form.addRow(self.message)
        self.buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        form.addRow(self.buttons)
        if discover:
            self.message.setText("Checking PATH for gpg, gpg2, gpg-sq and sq…")
            self._start_probe(discover_backends, self._discovery_finished)

    def _start_probe(self, check, finished):
        self.buttons.button(QDialogButtonBox.Save).setEnabled(False)
        probe = ProfileProbe(check)
        probe.signals.finished.connect(finished)
        QThreadPool.globalInstance().start(probe)

    def _discovery_finished(self, backends, error):
        self.buttons.button(QDialogButtonBox.Save).setEnabled(True)
        if not backends:
            self.message.setText(error or "No supported backend found in PATH. Enter an executable path manually.")
            return
        for index, result in enumerate(backends):
            label = f"{BACKEND_LABELS[result.backend]} | {result.version} | {result.binary}"
            self.detected_backends.addItem(label, result)
            self.detected_backends.setItemData(index, label, Qt.ToolTipRole)
        self.detected_backends.setCurrentIndex(-1)
        self.detected_backends.setEnabled(True)
        self.message.clear()

    def _select_detected(self, index):
        result = self.detected_backends.itemData(index)
        if result is not None:
            self.binary.setText(result.binary)
            self.label.setText(f"{BACKEND_LABELS[result.backend]} ({Path(result.binary).name})")
            self.binary.setFocus()

    def accept(self):
        if not self.buttons.button(QDialogButtonBox.Save).isEnabled():
            return
        self.message.setText("Checking the CLI executable…")
        self._start_probe(partial(
            BackendProfile.detect, self.label.text(), self.binary.text(), self.home.text(),
            self.existing.id if self.existing else None,
        ), self._validation_finished)

    def _validation_finished(self, profile, error):
        self.buttons.button(QDialogButtonBox.Save).setEnabled(True)
        if profile is None:
            self.message.setText(error)
            return
        self.profile = profile
        super().accept()
