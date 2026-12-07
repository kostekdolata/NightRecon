"""Windows entry point for the offline, read-only beta preview."""
from collections import deque
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from queue import Empty, Queue
from threading import Thread
from time import sleep
import sys

from PySide6.QtCore import QElapsedTimer, QEventLoop, QIODevice, QSaveFile, QSize, Qt, QTimer
from PySide6.QtGui import QAction
from PySide6.QtWidgets import QApplication, QDialog, QFileDialog, QInputDialog, QMessageBox, QPlainTextEdit, QPushButton, QScrollArea, QVBoxLayout

from red_night_app.local_checks import check_loopback_http, loopback_endpoint, windows_inventory
from red_night_app.offline_sarif import SarifSummary, summarize_sarif

from red_night_app.qt_operations_shell import NAVIGATION, build_window


def _choose_report(window) -> str:
    return QFileDialog.getOpenFileName(
        window, "Open a local SARIF report", "", "SARIF reports (*.sarif *.sarif.json);;JSON (*.json)"
    )[0]


def _open_sarif(window, record, selected: str) -> tuple[SarifSummary, Path] | None:
    if not selected:
        return
    try:
        path = Path(selected).resolve(strict=True)
        summary = summarize_sarif(path)
    except (OSError, RuntimeError):
        record("SARIF import failed: file not readable")
        QMessageBox.warning(window, "Unable to read report", "The selected file could not be read.")
    except ValueError as exc:
        record("SARIF import rejected: unsupported report")
        QMessageBox.warning(window, "Unsupported report", str(exc))
    else:
        return summary, path
    return None


def _export_sarif(window, summary: SarifSummary, source: Path, record) -> None:
    selected, _ = QFileDialog.getSaveFileName(
        window, "Save redacted SARIF summary", "sarif-summary.json", "JSON (*.json)"
    )
    if not selected:
        return
    destination = Path(selected)
    try:
        same_input = destination.resolve() == source or (
            destination.exists() and source.exists() and destination.samefile(source))
    except (OSError, RuntimeError):
        record("SARIF summary export failed: path unavailable")
        QMessageBox.warning(window, "Unable to save summary", "The selected path could not be checked.")
        return
    if same_input:
        record("SARIF summary export blocked: destination is the source report")
        QMessageBox.warning(window, "Choose a different file", "Export cannot replace the imported SARIF report.")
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


def _display_check(window, title, output) -> None:
    dialog = QDialog(window)
    dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
    dialog.setWindowTitle(title)
    dialog.resize(650, 460)
    layout = QVBoxLayout(dialog)
    details = QPlainTextEdit(output)
    details.setObjectName("localCheckDetails")
    details.setReadOnly(True)
    layout.addWidget(details)
    button = QPushButton("Close")
    button.clicked.connect(dialog.accept)
    layout.addWidget(button)
    dialog.open()


def _bind_local_checks(window, record, inventory=windows_inventory, web=check_loopback_http) -> None:
    results = Queue(maxsize=1)
    timer = QTimer(window)
    timer.setInterval(100)

    def complete():
        try:
            title, output = results.get_nowait()
        except Empty:
            return
        timer.stop()
        host_action.setEnabled(True)
        web_action.setEnabled(True)
        window.statusBar().clearMessage()
        record(f"{title} finished")
        _display_check(window, title, output)

    timer.timeout.connect(complete)

    def start(title, action):
        def worker():
            try:
                output = action()
            except Exception:
                output = "The check could not be completed."
            results.put_nowait((title, output))
        host_action.setEnabled(False)
        web_action.setEnabled(False)
        window.statusBar().showMessage(f"{title} running…")
        Thread(target=worker, daemon=True, name="red-night-local-check").start()
        timer.start()

    def choose_local():
        url, accepted = QInputDialog.getText(
            window, "Local web / API check",
            "One local HTTP(S) URL. The check sends only HEAD and never follows redirects.",
        )
        if not accepted:
            return
        try:
            loopback_endpoint(url.strip())
        except ValueError:
            QMessageBox.warning(window, "Invalid local URL",
                                "Use http://localhost:port, http://127.0.0.1:port, or http://[::1]:port. HTTPS is also supported.")
            return
        start("Local web check", lambda: web(url.strip()))

    checks = window.menuBar().addMenu("&Checks")
    host_action = checks.addAction("&Windows host inventory", lambda: start("Windows host inventory", inventory))
    host_action.setObjectName("windowsHostInventoryAction")
    web_action = checks.addAction("&Local web / API check…", choose_local)
    web_action.setObjectName("localWebCheckAction")


def _bind_preview_menu(window, choose_report=_choose_report) -> None:
    history: deque[str] = deque(maxlen=25)
    latest: tuple[SarifSummary, Path] | None = None

    def refresh() -> None:
        window.update_offline_dashboard(latest[0] if latest else None, history)

    def record(event: str) -> None:
        history.append(f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M:%SZ}  {event}")
        refresh()

    def load() -> None:
        nonlocal latest
        loaded = _open_sarif(window, record, choose_report(window))
        if loaded is not None:
            latest = loaded
            export.setEnabled(True)
            clear.setEnabled(True)
            window.navigation.button(NAVIGATION.index("Operations")).click()
            record("SARIF summary imported")
            window.statusBar().showMessage("SARIF report loaded. Dashboard updated.", 5000)

    def save() -> None:
        if latest is not None:
            _export_sarif(window, *latest, record)

    def clear_latest() -> None:
        nonlocal latest
        latest = None
        export.setEnabled(False)
        clear.setEnabled(False)
        record("Imported SARIF summary cleared")

    file_menu = window.menuBar().addMenu("&File")
    file_menu.addAction("Open &SARIF report…", load)
    export = file_menu.addAction("Export last SARIF &summary…", save)
    export.setEnabled(False)
    clear = file_menu.addAction("&Clear imported summary", clear_latest)
    clear.setEnabled(False)
    refresh()
    audit_menu = window.menuBar().addMenu("&Audit")
    def show_audit() -> None:
        QMessageBox.information(
            window, "Local session history (not saved)",
            "\n".join(history) or "No imports or exports in this session.",
        )

    audit_menu.addAction("View session &history", show_audit)
    _bind_local_checks(window, record)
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
    window = build_window(enable_host_inventory=False)
    window.setWindowTitle("Red Night Offline Preview")
    if not smoke:
        _bind_preview_menu(window)
        window.show()
        return app.exec()
    from tempfile import TemporaryDirectory
    with TemporaryDirectory() as directory:
        fixture = Path(directory) / "offline-smoke.sarif"
        fixture.write_text(json.dumps({"version": "2.1.0", "runs": [
            {"results": [{"level": "warning", "message": {"text": "private fixture body"}}, {}]}
        ]}), encoding="utf-8")
        _bind_preview_menu(window, choose_report=lambda _window: str(fixture))
        window.show()
        app.processEvents()
        if not window.isVisible() or window.host_refresh.isEnabled() or window.windowIcon().isNull():
            raise RuntimeError("Offline preview did not launch in the expected state")
        window.offline_shortcuts[0].click()
    if "SARIF summary imported" not in window.activity.toPlainText():
        raise RuntimeError("Installed dashboard did not record the synthetic import")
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
        ("quickFindings", "Findings", "Recorded results: 2"),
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
    inventory_action = window.findChild(QAction, "windowsHostInventoryAction")
    if inventory_action is None:
        raise RuntimeError("Installed preview is missing Windows host inventory")
    inventory_action.trigger()
    deadline = QElapsedTimer()
    deadline.start()
    details = window.findChild(QPlainTextEdit, "localCheckDetails")
    while details is None and deadline.elapsed() < 25000:
        app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 100)
        sleep(0.025)
        details = window.findChild(QPlainTextEdit, "localCheckDetails")
    if details is None or "Windows Firewall (effective profile settings):" not in details.toPlainText():
        raise RuntimeError("Installed preview could not display Windows host inventory")
    if "No scan or settings changes were performed." not in details.toPlainText():
        raise RuntimeError("Installed inventory omitted the scope note")
    details.window().close()
    window.close()
    marker = Path(os.environ["TEMP"]) / "RedNightOfflinePreview.smoke.json"
    pending = marker.with_suffix(".tmp")
    pending.write_text(json.dumps({"findings": True, "report_preview": True, "host_inventory": True}), encoding="utf-8")
    pending.replace(marker)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
