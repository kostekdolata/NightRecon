"""Test the offline preview's import, export, and audit UI without a display."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

try:
    from PySide6.QtWidgets import QApplication, QFrame, QScrollArea
except ImportError:
    QApplication = None


@unittest.skipIf(QApplication is None, "PySide6 is not installed")
class TestOfflinePreviewMenu(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.dict(os.environ, {"QT_QPA_PLATFORM": "offscreen"}):
            cls.app = QApplication.instance() or QApplication([])

    def test_dashboard_fits_compact_desktop_without_horizontal_scroll(self):
        from installer.windows import offline_preview as preview
        window = preview.build_window(enable_host_inventory=False)
        self.addCleanup(window.close)
        preview._bind_preview_menu(window)
        window.resize(1024, 768)
        window.show()
        self.app.processEvents()
        self.assertEqual(window.findChild(QScrollArea).horizontalScrollBar().maximum(), 0)

    def test_import_export_and_history_never_expose_source_content(self):
        from installer.windows import offline_preview as preview

        window = preview.build_window(enable_host_inventory=False)
        self.addCleanup(window.close)
        preview._bind_preview_menu(window)
        file_menu, audit_menu = (action.menu() for action in window.menuBar().actions())
        load, save = file_menu.actions()
        self.assertFalse(save.isEnabled())
        self.assertFalse(window.windowIcon().isNull())
        self.assertFalse(window.findChild(QFrame, "hero").art.isNull())
        self.assertTrue(all(button.isEnabled() for button in window.offline_shortcuts))

        with TemporaryDirectory() as path:
            report = Path(path) / "private-filename.sarif"
            export = Path(path) / "summary.json"
            report.write_text(json.dumps({
                "version": "2.1.0", "runs": [{
                    "tool": {"driver": {"name": "Fixture"}},
                    "results": [{"level": "warning", "message": {"text": "private body"}}],
                }],
            }), encoding="utf-8")
            with patch.object(preview.QFileDialog, "getOpenFileName", return_value=(str(report), "")):
                with patch.object(preview.QMessageBox, "information") as show:
                    window.offline_shortcuts[0].click()
                    body = show.call_args.args[2]
                    self.assertIn("Warning: 1", body)
                    self.assertNotIn("private", body)
            self.assertTrue(save.isEnabled())
            with patch.object(preview.QFileDialog, "getSaveFileName", return_value=(str(export), "")):
                save.trigger()
            text = export.read_text(encoding="utf-8")
            self.assertEqual(json.loads(text)["explicit_levels"]["warning"], 1)
            self.assertNotIn("private", text)
            with patch.object(preview.QMessageBox, "information") as show:
                window.offline_shortcuts[1].click()
                history = show.call_args.args[2]
                self.assertIn("SARIF summary imported", history)
                self.assertIn("Redacted SARIF summary exported", history)
                self.assertNotIn("private", history)
