"""Exercise the Qt preview's read-only shortcuts without a display or network."""
import os
import unittest
from unittest.mock import patch

from red_night_app.qt_operations_shell import NAVIGATION, build_window

try:
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication, QPushButton
except ImportError:
    QApplication = None


@unittest.skipIf(QApplication is None, "PySide6 is not installed")
class TestQtQuickTools(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.dict(os.environ, {"QT_QPA_PLATFORM": os.environ.get("QT_QPA_PLATFORM", "offscreen")}):
            cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        # These tests exercise navigation only, never the host inventory hook.
        with patch.object(QTimer, "singleShot"):
            self.window = build_window()
        self.addCleanup(self.window.close)

    def test_findings_and_report_buttons_select_the_matching_workspace(self):
        for name, workspace, expected in (
            ("quickFindings", "Findings", "Reviewed finding records"),
            ("quickReport", "Reporting", "READ-ONLY REPORT PREVIEW"),
        ):
            with self.subTest(workspace=workspace):
                button = self.window.findChild(QPushButton, name)
                self.assertIsNotNone(button)
                self.assertTrue(button.isEnabled())
                button.click()
                self.assertEqual(self.window.navigation.checkedId(), NAVIGATION.index(workspace))
                self.assertIn(expected, self.window.activity.toPlainText())

    def test_execution_shortcuts_stay_disabled(self):
        buttons = {button.text(): button for button in self.window.findChildren(QPushButton)}
        for label in ("◎  Run All", "⌁  Custom Engines"):
            with self.subTest(label=label):
                self.assertFalse(buttons[label].isEnabled())
