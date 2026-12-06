"""Windows entry point for the offline, read-only beta preview."""
from collections import deque
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys

from PySide6.QtCore import QIODevice, QSaveFile, QSize
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox, QPushButton, QScrollArea

from red_night_app.offline_sarif import SarifSummary, summarize_sarif

from red_night_app.operations_read_model import OperationsSnapshot
from red_night_app.qt_operations_shell import NAVIGATION, build_window


def _open_sarif(window, record) -> SarifSummary | None:
    selected, _ = QFileDialog.getOpenFileName(
        window, "Open a local SARIF report", "", "SARIF reports (*.sarif *.sarif.json);;JSON (*.json)"
    )
    if not selected:
        return
    try:
        summary = summarize_sarif(Path(selected))
    except OSError:
        record("SARIF import failed: file not readable")
        QMessageBox.warning(window, "Unable to read report", "The selected file could not be read.")
    except ValueError as exc:
        record("SARIF import rejected: unsupported report")
        QMessageBox.warning(window, "Unsupported report", str(exc))
    else:
        record("SARIF summary imported")
        QMessageBox.information(window, "Read-only SARIF summary", summary.describe())
        return summary
    return None


def _export_sarif(window, summary: SarifSummary, record) -> None:
    selected, _ = QFileDialog.getSaveFileName(
        window, "Save redacted SARIF summary", "sarif-summary.json", "JSON (*.json)"
    )
    if not selected:
        return
    output = QSaveFile(selected)
    payload = summary.to_json().encode("utf-8")
    saved = False
    if output.open(QIODevice.OpenModeFlag.WriteOnly):
        if output.write(payload) == len(payload):
            saved = output.commit()
        else:
            output.cancelWriting()
    if not saved:
        record("SARIF summary export failed")
        QMessageBox.warning(window, "Unable to save summary", "The summary could not be saved.")
        return
    record("Redacted SARIF summary exported")
    window.statusBar().showMessage("Redacted summary saved.", 5000)


def _bind_preview_menu(window) -> None:
    history: deque[str] = deque(maxlen=25)
    summary: SarifSummary | None = None

    def record(event: str) -> None:
        history.append(f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M:%SZ}  {event}")

    def load() -> None:
        nonlocal summary
        loaded = _open_sarif(window, record)
        if loaded is not None:
            summary = loaded
            export.setEnabled(True)

    def save() -> None:
        if summary is not None:
            _export_sarif(window, summary, record)

    file_menu = window.menuBar().addMenu("&File")
    file_menu.addAction("Open &SARIF report…", load)
    export = file_menu.addAction("Export last SARIF &summary…", save)
    export.setEnabled(False)
    audit_menu = window.menuBar().addMenu("&Audit")
    def show_audit() -> None:
        QMessageBox.information(
            window, "Local session history (not saved)",
            "\n".join(history) or "No imports or exports in this session.",
        )

    audit_menu.addAction("View session &history", show_audit)
    for button, label, icon, action in zip(window.offline_shortcuts, (
        "Open SARIF", "Session History",
    ), ("import", "audit"), (load, show_audit)):
        button.setText(label)
        button.setToolTip(label)
        button.setProperty("quickTile", True)
        button.setIcon(window.read_only_icon(icon))
        button.setIconSize(QSize(24, 24))
        button.setMinimumHeight(56)
        button.setEnabled(True)
        button.clicked.connect(action)



def main() -> int:
    smoke = os.environ.get("REDNIGHT_OFFLINE_PREVIEW_SMOKE") == "1"
    app = QApplication(sys.argv[:1])
    snapshot = None
    if smoke:
        snapshot = OperationsSnapshot(
            "synthetic-private-id", "EXPIRED", None, ("private audit event",),
            ("private finding body",), ("private limitation",),
        )
    window = build_window(operations_snapshot=snapshot, enable_host_inventory=False)
    window.setWindowTitle("Red Night Offline Preview")
    _bind_preview_menu(window)
    window.show()
    if not smoke:
        return app.exec()
    app.processEvents()
    if not window.isVisible() or window.host_refresh.isEnabled() or window.windowIcon().isNull():
        raise RuntimeError("Offline preview did not launch in the expected state")
    visual_snapshot = os.environ.get("REDNIGHT_OFFLINE_PREVIEW_SNAPSHOT")
    if visual_snapshot:
        window.resize(1440, 900)
        app.processEvents()
        if not window.fontMetrics().inFont("R"):
            raise RuntimeError("Cannot render the dashboard text on the visual test runner")
        if window.findChild(QScrollArea).horizontalScrollBar().maximum():
            raise RuntimeError("Dashboard is wider than the reference viewport")
        if not window.grab().save(visual_snapshot, "PNG"):
            raise RuntimeError("Could not capture the installed dashboard")
    for name, view, expected in (
        ("quickFindings", "Findings", "Reviewed finding records: 1"),
        ("quickReport", "Reporting", "READ-ONLY REPORT PREVIEW"),
    ):
        button = window.findChild(QPushButton, name)
        if button is None or not button.isEnabled():
            raise RuntimeError(f"Missing offline control: {name}")
        button.click()
        visible_text = window.activity.toPlainText()
        if window.navigation.checkedId() != NAVIGATION.index(view) or expected not in visible_text:
            raise RuntimeError(f"Wrong offline view: {view}")
        if "private" in visible_text or "synthetic-private-id" in visible_text:
            raise RuntimeError("Raw fixture content was visible")
    window.close()
    marker = Path(os.environ["TEMP"]) / "RedNightOfflinePreview.smoke.json"
    pending = marker.with_suffix(".tmp")
    pending.write_text(json.dumps({"findings": True, "report_preview": True}), encoding="utf-8")
    pending.replace(marker)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
