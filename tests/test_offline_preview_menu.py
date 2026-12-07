"""Test the offline preview's import, export, and audit UI without a display."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

try:
    from PySide6.QtWidgets import QApplication, QFrame, QLineEdit, QProgressBar, QPushButton, QScrollArea
except ImportError:
    QApplication = None


@unittest.skipIf(QApplication is None, "PySide6 is not installed")
class TestOfflinePreviewMenu(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.dict(os.environ, {"QT_QPA_PLATFORM": os.environ.get("QT_QPA_PLATFORM", "offscreen")}):
            cls.app = QApplication.instance() or QApplication([])

    def test_dashboard_fits_compact_desktop_without_horizontal_scroll(self):
        from installer.windows import offline_preview as preview
        window = preview.build_window(enable_host_inventory=False)
        self.addCleanup(window.close)
        preview._bind_preview_menu(window)
        window.resize(1024, 768)
        window.show()
        self.app.processEvents()
        self.app.processEvents()
        self.assertEqual(window.findChild(QScrollArea).horizontalScrollBar().maximum(), 0)

    def test_wide_dashboard_matches_reference_panel_order(self):
        from installer.windows import offline_preview as preview
        window = preview.build_window(enable_host_inventory=False)
        self.addCleanup(window.close)
        preview._bind_preview_menu(window)
        window.resize(1440, 900)
        window.show()
        self.app.processEvents()
        self.app.processEvents()
        from PySide6.QtCore import QPoint
        def bounds(frame):
            return frame.rect().translated(frame.mapTo(window, QPoint()))
        cards = {frame.accessibleName(): bounds(frame) for frame in window.findChildren(QFrame)
                 if frame.accessibleName()}
        hero = bounds(window.findChild(QFrame, "hero"))
        status = cards["Session Status"]
        scroll = window.findChild(QScrollArea)
        self.assertEqual(scroll.horizontalScrollBar().maximum(), 0)
        viewport = scroll.viewport().size()
        self.assertEqual(hero.y(), status.y(), f"{window.size()=}, {viewport=}")
        self.assertLess(hero.right(), status.left())
        self.assertGreater(hero.width() / (hero.width() + status.width()), .61)
        self.assertLess(hero.width() / (hero.width() + status.width()), .69)
        metrics = [cards[name] for name in ("SARIF Runs", "Recorded Results",
                                           "Reported Errors", "Recent Session Events")]
        self.assertEqual(len({card.top() for card in metrics}), 1)
        self.assertEqual([card.x() for card in metrics], sorted(card.x() for card in metrics))
        panels = [cards[name] for name in ("Imported Result Levels", "Recent Activity", "Quick Tools")]
        self.assertEqual(len({panel.top() for panel in panels}), 1)
        self.assertGreater(panels[0].top(), metrics[0].bottom())
        self.assertLessEqual(panels[-1].bottom(), window.height())
        search = window.findChild(QLineEdit)
        search.setText("Reporting")
        search.returnPressed.emit()
        self.assertIn("READ-ONLY REPORT PREVIEW", window.activity.toPlainText())

    def test_real_tool_reports_import_render_and_export_without_raw_evidence(self):
        from installer.windows import offline_preview as preview

        fixtures = Path(__file__).resolve().parent / "fixtures" / "offline_sarif"
        for filename, expected in (
            ("ruff.sarif", (1, 0, 0, 0, 0)),
            ("semgrep.sarif", (0, 0, 0, 0, 1)),
        ):
            with self.subTest(tool=filename), TemporaryDirectory() as directory:
                source = fixtures / filename
                original = source.read_bytes()
                export = Path(directory) / "summary.json"
                window = preview.build_window(enable_host_inventory=False)
                preview._bind_preview_menu(window, choose_report=lambda _: str(source))
                try:
                    window.offline_shortcuts[0].click()
                    self.assertIn("SARIF summary imported", window.activity.toPlainText())
                    actual = {bar.accessibleName(): bar.value()
                              for bar in window.findChildren(QProgressBar)}
                    self.assertEqual(actual, dict(zip(("Error", "Warning", "Note", "None", "Not stated"),
                                                      expected)))
                    window.findChild(QPushButton, "quickReport").click()
                    self.assertIn("Recorded results: 1", window.activity.toPlainText())
                    for sensitive in ("interop_sample.py", "interop-demo-event", "Demo output statement"):
                        self.assertNotIn(sensitive, window.activity.toPlainText())
                    file_menu = window.menuBar().actions()[0].menu()
                    with patch.object(preview.QFileDialog, "getSaveFileName", return_value=(str(export), "")):
                        file_menu.actions()[1].trigger()
                    summary = json.loads(export.read_text(encoding="utf-8"))
                    self.assertEqual(summary, {
                        "schema": "rednight.offline-sarif-summary.v1",
                        "runs": 1,
                        "recorded_results": 1,
                        "explicit_levels": dict(zip(("error", "warning", "note", "none"), expected[:4])),
                        "level_not_stated": expected[-1],
                    })
                    self.assertEqual(source.read_bytes(), original)
                finally:
                    window.close()

    def test_local_checks_menus_are_manual_and_report_to_the_user(self):
        from PySide6.QtGui import QAction
        from PySide6.QtTest import QTest
        from PySide6.QtWidgets import QDialog, QPlainTextEdit
        from installer.windows import offline_preview as preview
        from unittest.mock import Mock

        inventory = Mock(return_value="Test host inventory")
        web = Mock(return_value="Test localhost response")
        events = []
        window = preview.build_window(enable_host_inventory=False)
        self.addCleanup(window.close)
        preview._bind_local_checks(window, events.append, inventory, web)
        window.show()
        host_action = window.findChild(QAction, "windowsHostInventoryAction")
        web_action = window.findChild(QAction, "localWebCheckAction")
        inventory.assert_not_called()
        web.assert_not_called()

        def verify_dialog(expected):
            for _ in range(100):
                details = window.findChild(QPlainTextEdit, "localCheckDetails")
                if details is not None and details.window().isVisible():
                    break
                QTest.qWait(25)
            else:
                self.fail("No local-check dialog appeared")
            self.assertTrue(details.isReadOnly())
            self.assertEqual(details.toPlainText(), expected)
            self.assertIsInstance(details.window(), QDialog)
            details.window().accept()

        host_action.trigger()
        self.assertFalse(web_action.isEnabled())
        verify_dialog("Test host inventory")
        inventory.assert_called_once_with()
        with patch.object(preview.QInputDialog, "getText", return_value=("http://192.0.2.1", True)), \
                patch.object(preview.QMessageBox, "warning") as warning:
            web_action.trigger()
        warning.assert_called_once()
        web.assert_not_called()
        with patch.object(preview.QInputDialog, "getText", return_value=("http://localhost:8080/health", True)):
            web_action.trigger()
        verify_dialog("Test localhost response")
        web.assert_called_once_with("http://localhost:8080/health")
        self.assertEqual(events, ["Windows host inventory finished", "Local web check finished"])

    def test_import_export_and_history_never_expose_source_content(self):
        from installer.windows import offline_preview as preview

        window = preview.build_window(enable_host_inventory=False)
        self.addCleanup(window.close)
        preview._bind_preview_menu(window)
        menus = {action.text(): action.menu() for action in window.menuBar().actions()}
        file_menu, audit_menu = menus["&File"], menus["&Audit"]
        load, save, clear = file_menu.actions()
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
            original = report.read_bytes()
            with patch.object(preview.QFileDialog, "getOpenFileName", return_value=(str(report), "")):
                window.offline_shortcuts[0].click()
            self.assertIn("SARIF summary imported", window.activity.toPlainText())
            self.assertEqual({bar.accessibleName(): bar.value() for bar in window.findChildren(QProgressBar)},
                             {"Error": 0, "Warning": 1, "Note": 0, "None": 0, "Not stated": 0})
            window.findChild(QPushButton, "quickFindings").click()
            self.assertIn("Warning: 1", window.activity.toPlainText())
            self.assertNotIn("private", window.activity.toPlainText())
            self.assertTrue(save.isEnabled())
            with patch.object(preview.QFileDialog, "getSaveFileName", return_value=(str(report), "")):
                with patch.object(preview.QMessageBox, "warning") as warn:
                    save.trigger()
                    self.assertIn("cannot replace", warn.call_args.args[2])
            self.assertEqual(report.read_bytes(), original)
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
            rejected = Path(path) / "invalid.sarif"
            rejected.write_text("not a SARIF report", encoding="utf-8")
            with patch.object(preview.QFileDialog, "getOpenFileName", return_value=(str(rejected), "")):
                with patch.object(preview.QMessageBox, "warning"):
                    load.trigger()
            self.assertTrue(save.isEnabled())
            self.assertIn("Warning: 1", window.activity.toPlainText())
            clear.trigger()
            self.assertFalse(save.isEnabled())
            self.assertFalse(clear.isEnabled())
            self.assertNotIn("Warning: 1", window.activity.toPlainText())
            self.assertTrue(window.findChild(QFrame, "offlineLevelChart").isHidden())
