from __future__ import annotations

import json
from dataclasses import asdict, fields

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QDialog, QDialogButtonBox, QFormLayout, QLineEdit, QMessageBox

from .profiles import BackendProfile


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
                values = {field.name: record[field.name] for field in fields(BackendProfile)}
                if not all(isinstance(value, str) and value for value in values.values()):
                    raise ValueError
                profile = BackendProfile(**values)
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


class ProfileDialog(QDialog):
    def __init__(self, existing: BackendProfile | None, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Edit profile" if existing else "Add profile")
        self.existing = existing
        self.profile = None
        self.label = QLineEdit(existing.label if existing else "")
        self.binary = QLineEdit(existing.binary if existing else "")
        self.home = QLineEdit(existing.home if existing else "")
        self.binary.setPlaceholderText("gpg or absolute executable path")
        self.home.setPlaceholderText("/path/to/key-directory")
        form = QFormLayout(self)
        form.addRow("Label", self.label)
        form.addRow("CLI executable", self.binary)
        form.addRow("Key directory", self.home)
        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)

    def accept(self):
        try:
            self.profile = BackendProfile.detect(
                self.label.text(), self.binary.text(), self.home.text(),
                self.existing.id if self.existing else None,
            )
        except ValueError as error:
            QMessageBox.warning(self, "Profile could not be saved", str(error))
            return
        super().accept()
