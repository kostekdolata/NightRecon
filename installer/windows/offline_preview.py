"""Windows entry point for the offline, read-only beta preview."""
import json
import os
from pathlib import Path
import sys

from PySide6.QtWidgets import QApplication, QPushButton

from red_night_app.operations_read_model import OperationsSnapshot
from red_night_app.qt_operations_shell import NAVIGATION, build_window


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
    window.show()
    if not smoke:
        return app.exec()
    app.processEvents()
    if not window.isVisible() or window.host_refresh.isEnabled():
        raise RuntimeError("Offline preview did not launch in the expected state")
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
