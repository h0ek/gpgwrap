from PySide6.QtWidgets import QPlainTextEdit


class MessageEditor(QPlainTextEdit):
    def __init__(self):
        super().__init__()
        self._original = None
        self.textChanged.connect(self._discard_original)

    def _discard_original(self):
        self._original = None

    def _whole_document(self):
        selection = self.textCursor()
        return (
            selection.selectionStart() == 0
            and selection.selectionEnd() == self.document().characterCount() - 1
        )

    def setPlainText(self, text):
        super().setPlainText(text)
        self._original = text

    def toPlainText(self):
        if self._original is not None:
            return self._original
        return self.document().toRawText().replace("\u2029", "\n")

    def insertFromMimeData(self, source):
        preserve = source.hasText() and self._whole_document()
        super().insertFromMimeData(source)
        if preserve:
            self._original = source.text()
