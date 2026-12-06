"""Optional Qt visual shell for Red Night's approved black/crimson design.

This module is a display-only UI prototype. It does not execute scans.
PySide6 is deliberately imported only when the shell is launched.
"""
from __future__ import annotations

from pathlib import Path
from queue import Empty, Queue
from threading import Thread

from .host_preflight_view import describe_host_preflight

NAVIGATION = (
    "Operations", "Target Intelligence", "Engine Console", "Validation Lab",
    "Findings", "Reporting", "Audit & Control",
)
COLORS = {
    "background": "#07080D",
    "panel": "#0E1013",
    "panel_alt": "#131519",
    "accent": "#FF304D",
    "accent_dark": "#8A1426",
    "text": "#F3F5F9",
    "muted": "#A5ADB9",
    "border": "#1C1F25",
}
STYLESHEET = """
QMainWindow, QScrollArea, QWidget#root { background: #07080D; color: #F3F5F9; }
QWidget#sidebar { background: #0A0B0D; border-right: 1px solid #1C1F25; }
QWidget#content { background: #07080D; }
QLabel { color: #F3F5F9; background: transparent; }
QLabel#brand { font-size: 28px; font-weight: 800; }
QLabel#heading { font-size: 23px; font-weight: 700; }
QLabel#eyebrow { font-size: 11px; letter-spacing: 3px; color: #A5ADB9; }
QLabel#metricValue { font-size: 29px; font-weight: 750; color: #F3F5F9; }
QLabel#metricCaption { font-size: 12px; color: #A5ADB9; }
QLabel#sectionTitle { font-size: 15px; font-weight: 700; }
QLineEdit { padding: 10px 14px; border: 1px solid #242A34; border-radius: 12px; background: #111317; color: #E5E9F0; }
QFrame#topbar { background: #090A0D; border-bottom: 1px solid #171A20; }
QLabel#workspaceCaption { font-size: 10px; color: #A5ADB9; letter-spacing: 1px; }
QPushButton[quickTile="true"] { background: #121317; padding: 10px; }
QPushButton[quickTile="true"]:hover { background: #201016; border: 1px solid #8A1426; }
QFrame#card { background: #0E1013; border: 1px solid #1C1F25; border-radius: 14px; }
QFrame#hero { background: #100A10; border: 1px solid #2D1A24; border-radius: 12px; }
QPushButton#navigation { background: transparent; border: 1px solid transparent; padding: 9px 10px; }
QPushButton#navigation:hover { background: #131519; }
QPushButton#navigation:checked { color: #FF4A65; background: #151519;
    border-left: 2px solid #FF304D; }
QLabel#statusValue { font-size: 24px; font-weight: 650; }
QLabel#metricGlyph { background: #291017; border-radius: 13px; }
QTextEdit#activity { border: 0; background: transparent; font-family: "Segoe UI"; font-size: 13px; }
QMenuBar, QMenu, QStatusBar { background: #090B10; color: #DCE0E8; }
QMenuBar::item:selected, QMenu::item:selected { background: #281119; }
QPushButton { background: #131519; color: #F3F5F9; border: 1px solid #1C1F25;
    border-radius: 9px; padding: 11px 14px; text-align: left; }
QPushButton:hover { border-color: #FF304D; }
QPushButton:checked { color: #FF4A65; background: #1B1015; border-left: 3px solid #FF304D; }
QPushButton#primary { background: #8A1426; color: white; border-color: #FF304D; }
QPushButton:disabled { color: #86909D; background: #191C24; border-color: #343843; }
QScrollArea { border: 0; }
QScrollBar:vertical { width: 8px; background: #0A0B0D; margin: 0; }
QScrollBar:horizontal { height: 8px; background: #0A0B0D; margin: 0; }
QScrollBar::handle { background: #2A2D35; min-height: 24px; min-width: 24px; border-radius: 3px; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
QTextEdit { background: #0D0F12; color: #D9E2EE; border: 1px solid #1C1F25;
    border-radius: 9px; font-family: Consolas, monospace; font-size: 12px; }
QSplitter::handle { background: #1C1F25; }
QProgressBar#offlineLevel { border: none; border-radius: 3px; background: #1D2027; }
QProgressBar#offlineLevel::chunk { border-radius: 3px; background: #EC3050; }
"""


def build_window(operations_snapshot=None, *, enable_host_inventory=True):
    from .qt_operations_bridge import present_operations
    from .qt_workspace_views import workspace_summary
    view = present_operations(operations_snapshot)
    snapshot_warnings = operations_snapshot.warnings if operations_snapshot is not None else ()

    from PySide6.QtCore import QByteArray, QSize, Qt, QRectF, QTimer
    from PySide6.QtSvg import QSvgRenderer
    from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QLinearGradient, QPixmap, QPainterPath
    from PySide6.QtWidgets import (
        QBoxLayout, QButtonGroup, QCompleter, QFrame, QHBoxLayout, QLabel, QMainWindow, QPushButton,
        QProgressBar, QScrollArea, QSplitter, QTextEdit, QVBoxLayout, QWidget, QGridLayout, QLineEdit, QSizePolicy,
    )

    artwork = Path(__file__).with_name("artwork")
    icon = QPixmap(str(artwork / "red-night-icon.png"))

    class MoonHero(QFrame):
        """Draw the original concept's landscape under live Qt typography."""
        def __init__(self):
            super().__init__()
            self.setObjectName("hero")
            self.setMinimumHeight(216)
            self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
            self.art = QPixmap(str(artwork / "red-night-moon.png"))

        def paintEvent(self, event):
            super().paintEvent(event)
            painter = QPainter(self)
            painter.setRenderHint(QPainter.Antialiasing)
            painter.setRenderHint(QPainter.SmoothPixmapTransform)
            rect = QRectF(self.rect()).adjusted(1, 1, -1, -1)
            clip = QPainterPath()
            clip.addRoundedRect(rect, 11, 11)
            painter.setClipPath(clip)
            painter.fillRect(rect, QColor("#100A10"))
            if not self.art.isNull():
                art_width = rect.height() * self.art.width() / self.art.height()
                art_rect = QRectF(rect.right() - art_width, rect.top(), art_width, rect.height())
                painter.drawPixmap(art_rect, self.art, QRectF(self.art.rect()))
                shade = QLinearGradient(art_rect.left(), 0, art_rect.right(), 0)
                shade.setColorAt(0, QColor("#100A10"))
                shade.setColorAt(.34, QColor(16, 10, 16, 50))
                shade.setColorAt(.53, QColor(16, 10, 16, 0))
                painter.fillRect(art_rect, shade)
            painter.end()

    line_icons = {
        "home": "M3 11l9-8 9 8M5 10v10h14V10M9 20v-6h6v6",
        "assets": "M4 4h16v6H4zM4 14h16v6H4zM8 7h.1M8 17h.1M12 7h5M12 17h5",
        "terminal": "M3 5h18v14H3zM7 9l3 3-3 3m6 0h4",
        "lab": "M9 3h6M10 3v6l-5 9a2 2 0 0 0 2 3h10a2 2 0 0 0 2-3l-5-9V3M8 14h8",
        "shield": "M12 2l8 4v6c0 4-4 8-8 10-4-2-8-6-8-10V6zM9 12l2 2 4-4",
        "report": "M6 3h8l4 4v14H6zM14 3v5h4M9 12h6m-6 4h6",
        "audit": "M12 8v4l3 2M3 12a9 9 0 1 0 2.5-6M3 4v5h5",
        "ports": "M4 4h16v12h-4v4H8v-4H4zM8 8v4m4-4v4m4-4v4",
        "import": "M12 3v12m-5-5 5 5 5-5M5 15v6h14v-6",
    }

    def line_pixmap(name, color):
        # Native Qt SVG rendering gives consistently shaped icons across system fonts.
        svg = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
               f'<path fill="none" stroke="{color}" stroke-width="1.65" '
               f'stroke-linecap="round" stroke-linejoin="round" d="{line_icons[name]}"/>'
               '</svg>')
        pixmap = QPixmap(48, 48)
        pixmap.fill(Qt.transparent)
        painter = QPainter(pixmap)
        QSvgRenderer(QByteArray(svg.encode("ascii"))).render(painter)
        painter.end()
        pixmap.setDevicePixelRatio(2)
        return pixmap

    def line_icon(name, color="#E0E3EA", selected="#FF304D"):
        result = QIcon()
        result.addPixmap(line_pixmap(name, color), QIcon.Normal, QIcon.Off)
        result.addPixmap(line_pixmap(name, selected), QIcon.Normal, QIcon.On)
        return result

    class DashboardScroll(QScrollArea):
        """Reflow the dashboard rather than squeezing desktop columns."""
        on_width_changed = None

        def resizeEvent(self, event):
            super().resizeEvent(event)
            if self.on_width_changed is not None:
                self._reflow_after_layout()
                QTimer.singleShot(0, self, self._reflow_after_layout)

        def _reflow_after_layout(self):
            if self.on_width_changed is not None:
                self.on_width_changed(self.viewport().width())

    class RedNightWindow(QMainWindow):
        def __init__(self):
            super().__init__()
            self.setWindowTitle("Red Night | Professional Assessment Operations")
            self.resize(1440, 900)
            base_font = QFont("Segoe UI")
            base_font.setPixelSize(13)
            self.setFont(base_font)
            self.setStyleSheet(STYLESHEET)
            if not icon.isNull():
                self.setWindowIcon(QIcon(icon))
            central = QWidget()
            central.setObjectName("root")
            self.setCentralWidget(central)
            root_layout = QVBoxLayout(central)
            root_layout.setContentsMargins(0, 0, 0, 0)
            root_layout.setSpacing(0)

            topbar = QFrame()
            topbar.setObjectName("topbar")
            topbar.setMinimumHeight(74)
            top = QHBoxLayout(topbar)
            top.setContentsMargins(19, 10, 21, 10)
            top.setSpacing(12)
            mark = QLabel()
            mark.setObjectName("brandIcon")
            mark.setFixedSize(46, 46)
            if not icon.isNull():
                mark.setPixmap(icon.scaled(46, 46, Qt.KeepAspectRatio, Qt.SmoothTransformation))
            top.addWidget(mark)
            mark_text = QVBoxLayout()
            mark_text.setSpacing(1)
            brand = QLabel('<b style="color:#FF304D">Red</b> Night')
            brand.setObjectName("brand")
            brand.setStyleSheet("font-size: 28px; font-weight: 400;")
            mark_text.addWidget(brand)
            heading = QLabel("Assessment Operations")
            heading.setObjectName("workspaceCaption")
            mark_text.addWidget(heading)
            top.addLayout(mark_text)
            top.addStretch()
            search = QLineEdit()
            search.setPlaceholderText("Find a workspace…")
            search.setAccessibleName("Find a workspace")
            search.setMinimumWidth(180)
            search.setMaximumWidth(310)
            completer = QCompleter(list(NAVIGATION), search)
            completer.setCaseSensitivity(Qt.CaseInsensitive)
            completer.setFilterMode(Qt.MatchContains)
            search.setCompleter(completer)

            def open_workspace():
                needle = search.text().strip().casefold()
                matches = [i for i, name in enumerate(NAVIGATION) if needle in name.casefold()]
                if needle and len(matches) == 1:
                    self._navigate(matches[0])
                    search.clear()

            search.returnPressed.connect(open_workspace)
            completer.activated.connect(lambda _: open_workspace())
            top.addWidget(search, 1)
            mode = QLabel()
            mode.setPixmap(line_pixmap("shield", "#FF304D"))
            top.addWidget(mode)
            badge = QLabel("Read-only")
            badge.setStyleSheet("color: #E7E7EC; font-weight: 650;")
            top.addWidget(badge)
            root_layout.addWidget(topbar)

            splitter = QSplitter(Qt.Horizontal)
            root_layout.addWidget(splitter, 1)
            sidebar = QWidget()
            sidebar.setObjectName("sidebar")
            sidebar_layout = QVBoxLayout(sidebar)
            sidebar_layout.setContentsMargins(12, 14, 12, 18)
            sidebar_layout.setSpacing(5)
            self.navigation = QButtonGroup(self)
            self.navigation.setExclusive(True)
            for index, (label, symbol) in enumerate(zip(NAVIGATION,
                    ("home", "assets", "terminal", "lab", "shield", "report", "audit"))):
                button = QPushButton(label.replace("&", "&&"))
                button.setAccessibleName(label)
                button.setObjectName("navigation")
                button.setIcon(line_icon(symbol))
                button.setIconSize(QSize(18, 18))
                button.setMinimumHeight(37)
                button.setCheckable(True)
                button.setChecked(index == 0)
                self.navigation.addButton(button, index)
                sidebar_layout.addWidget(button)
            sidebar_layout.addStretch()
            footer = QHBoxLayout()
            mini_mark = QLabel()
            if not icon.isNull():
                mini_mark.setPixmap(icon.scaled(28, 28, Qt.KeepAspectRatio, Qt.SmoothTransformation))
            footer.addWidget(mini_mark)
            footer_label = QLabel('<b style="color:#FF304D">Red</b> Night<br/><small>Offline preview</small>')
            footer.addWidget(footer_label)
            footer.addStretch()
            sidebar_layout.addLayout(footer)
            splitter.addWidget(sidebar)

            scroller = DashboardScroll()
            scroller.setWidgetResizable(True)
            scroller.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
            scroller.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
            content = QWidget()
            content.setObjectName("content")
            layout = QVBoxLayout(content)
            layout.setContentsMargins(16, 14, 17, 16)
            layout.setSpacing(13)
            scroller.setWidget(content)
            splitter.addWidget(scroller)
            splitter.setSizes([195, 1245])
            splitter.setChildrenCollapsible(False)

            hero = MoonHero()
            hero_layout = QVBoxLayout(hero)
            hero_layout.setContentsMargins(31, 30, 28, 26)
            hero_layout.setSpacing(11)
            tagline = QLabel("ASSESSMENT WORKSPACE")
            tagline.setObjectName("eyebrow")
            hero_layout.addStretch()
            hero_layout.addWidget(tagline)
            hero_title = QLabel('<span style="color:#FF304D">Red</span> Night')
            hero_title.setObjectName("brand")
            hero_title.setStyleSheet(
                "color: #F5F6FA; font-size: 49px; font-weight: 800;")
            hero_layout.addWidget(hero_title)
            hero_text = QLabel("Review evidence. Build your report.")
            hero_text.setStyleSheet("color: #CAD0DB; letter-spacing: 2px; font-size: 13px;")
            hero_layout.addWidget(hero_text)
            hero_layout.addStretch()
            hero_row = QBoxLayout(QBoxLayout.LeftToRight)
            hero_row.setSpacing(13)
            hero_row.addWidget(hero, 65)
            status = QFrame()
            status.setObjectName("card")
            status.setAccessibleName("Session Status")
            status.setMinimumWidth(165)
            status_layout = QVBoxLayout(status)
            status_layout.setContentsMargins(20, 20, 20, 20)
            status_title = QLabel("SESSION STATUS")
            status_title.setObjectName("eyebrow")
            status_top = QHBoxLayout()
            status_top.addWidget(status_title)
            status_top.addStretch()
            status_icon = QLabel()
            status_icon.setPixmap(line_pixmap("shield", "#E7E7EC"))
            status_top.addWidget(status_icon)
            status_layout.addLayout(status_top)
            status_value = QLabel("Read-only")
            status_value.setObjectName("statusValue")
            status_layout.addWidget(status_value)
            status_layout.addStretch()
            detail = QLabel(view.status_message)
            detail.setWordWrap(True)
            detail.setStyleSheet("color: #A5ADB9;")
            status_layout.addWidget(detail)
            hero_row.addWidget(status, 35)
            layout.addLayout(hero_row, 3)

            summary = QGridLayout()
            metric_cards = []
            self._metrics = []
            summary.setHorizontalSpacing(13)
            summary.setVerticalSpacing(13)
            for col, (value, title, symbol) in enumerate((
                ("—", "Discovered Assets", "assets"),
                ("—", "Open Ports", "ports"),
                (view.findings_label, "Recorded Findings", "shield"),
                (view.events_label, "Recorded Events", "audit"),
            )):
                card = QFrame()
                card.setObjectName("card")
                card.setAccessibleName(title)
                card.setMinimumHeight(107)
                card_layout = QVBoxLayout(card)
                card_layout.setContentsMargins(11, 12, 11, 12)
                row = QHBoxLayout()
                row.setSpacing(8)
                glyph = QLabel()
                glyph.setPixmap(line_pixmap(symbol, "#FF334D"))
                glyph.setObjectName("metricGlyph")
                glyph.setFixedSize(38, 38)
                glyph.setAlignment(Qt.AlignCenter)
                row.addWidget(glyph)
                stat = QVBoxLayout()
                stat.setSpacing(0)
                caption = QLabel(title)
                caption.setObjectName("metricCaption")
                caption.setWordWrap(True)
                stat.addWidget(caption)
                metric = QLabel(value)
                metric.setObjectName("metricValue")
                stat.addWidget(metric)
                row.addLayout(stat, 1)
                card_layout.addLayout(row)
                accent_line = QFrame()
                accent_line.setFixedHeight(1)
                accent_line.setStyleSheet(
                    "background: qlineargradient(x1:0,y1:0,x2:1,y2:0,"
                    "stop:0 #FA304C,stop:0.55 #A21B35,stop:1 transparent);")
                card_layout.addWidget(accent_line)
                metric_cards.append(card)
                self._metrics.append((card, caption, metric))
                summary.addWidget(card, 0, col)
                summary.setColumnStretch(col, 1)
            layout.addLayout(summary)

            lower = QSplitter(Qt.Horizontal)
            def make_panel(title):
                panel = QFrame()
                panel.setObjectName("card")
                panel.setAccessibleName(title)
                inner = QVBoxLayout(panel)
                inner.setContentsMargins(18, 17, 18, 17)
                inner.setSpacing(13)
                caption = QLabel(title)
                caption.setObjectName("sectionTitle")
                inner.addWidget(caption)
                return panel, inner, caption

            telemetry, telemetry_layout, self._telemetry_title = make_panel("Assessment Telemetry")
            class EmptyTelemetry(QFrame):
                def paintEvent(self, event):
                    super().paintEvent(event)
                    painter = QPainter(self)
                    painter.setPen(QColor("#1B1E25"))
                    left, top = 8, 8
                    width, height = self.width() - 16, self.height() - 16
                    for column in range(9):
                        x = left + width * column // 8
                        painter.drawLine(x, top, x, top + height)
                    for row in range(5):
                        y = top + height * row // 4
                        painter.drawLine(left, y, left + width, y)
                    painter.end()

            visual = EmptyTelemetry()
            visual.setMinimumHeight(155)
            empty = QVBoxLayout(visual)
            empty.setContentsMargins(15, 15, 15, 15)
            message = QLabel("No recorded time-series data")
            message.setAlignment(Qt.AlignCenter)
            message.setWordWrap(True)
            message.setStyleSheet("color: #A5ADB9; background: #0E1013; padding: 8px;")
            empty.addWidget(message, 0, Qt.AlignCenter)
            self._telemetry = telemetry
            self._empty_chart = visual
            self._chart_message = message
            telemetry_layout.addWidget(visual, 1)
            self._level_chart = QFrame()
            self._level_chart.setObjectName("offlineLevelChart")
            level_layout = QGridLayout(self._level_chart)
            level_layout.setHorizontalSpacing(8)
            level_layout.setVerticalSpacing(8)
            level_layout.setContentsMargins(4, 3, 4, 3)
            self._level_rows = []
            for row, level in enumerate(("Error", "Warning", "Note", "None", "Not stated")):
                label = QLabel(level)
                bar = QProgressBar()
                bar.setObjectName("offlineLevel")
                bar.setAccessibleName(level)
                bar.setTextVisible(False)
                bar.setFixedHeight(7)
                count = QLabel()
                count.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
                level_layout.addWidget(label, row, 0)
                level_layout.addWidget(bar, row, 1)
                level_layout.addWidget(count, row, 2)
                self._level_rows.append((bar, count))
            level_layout.setColumnStretch(1, 1)
            self._level_chart.hide()
            telemetry_layout.addWidget(self._level_chart, 1)
            self._has_offline_dashboard = False
            self._offline_summary = None
            self._offline_events = ()
            lower.addWidget(telemetry)

            activity, activity_layout, self._activity_title = make_panel("Recent Activity")
            self.activity = QTextEdit()
            self.activity.setObjectName("activity")
            self.activity.setReadOnly(True)
            self.activity.setPlainText(workspace_summary(0, view, warnings=snapshot_warnings))
            self.activity.setMinimumHeight(190)
            activity_layout.addWidget(self.activity)
            lower.addWidget(activity)

            self.read_only_icon = lambda name: line_icon(name, "#FF304D")
            tools, tools_layout, _tools_title = make_panel("Quick Tools")
            quick_grid = QGridLayout()
            quick_grid.setSpacing(8)
            tools_layout.addLayout(quick_grid)
            self.offline_shortcuts = []
            for column, label in enumerate(("◎  Run All", "⌁  Custom Engines")):
                control = QPushButton(label)
                control.setEnabled(False)
                control.setToolTip("Not yet connected to the governed backend")
                quick_grid.addWidget(control, 1, column)
                self.offline_shortcuts.append(control)
            for column, (name, label, workspace) in enumerate((
                ("quickFindings", "Review Findings", "Findings"),
                ("quickReport", "Preview Report", "Reporting"),
            )):
                button = QPushButton(label)
                button.setObjectName(name)
                button.setProperty("quickTile", True)
                button.setIcon(self.read_only_icon("shield" if workspace == "Findings" else "report"))
                button.setIconSize(QSize(24, 24))
                button.setToolTip("Open the read-only workspace")
                index = NAVIGATION.index(workspace)
                button.clicked.connect(lambda _checked=False, index=index: self._navigate(index))
                button.setMinimumHeight(56)
                quick_grid.addWidget(button, 0, column)
            tools_layout.addStretch()
            lower.addWidget(tools)
            lower.setChildrenCollapsible(False)
            lower.setSizes([415, 350, 315])
            layout.addWidget(lower, 4)

            host_card = QFrame()
            host_card.setObjectName("card")
            host_layout = QVBoxLayout(host_card)
            host_layout.setContentsMargins(18, 17, 18, 17)
            host_header = QHBoxLayout()
            host_header.addWidget(QLabel("LOCAL HOST INTELLIGENCE — PASSIVE PREFLIGHT"))
            host_header.addStretch()
            self.host_refresh = QPushButton("Refresh inventory")
            self.host_refresh.setToolTip("Read local host facts only; no scan is started")
            self.host_refresh.clicked.connect(self._start_host_preflight)
            self.host_refresh.setEnabled(enable_host_inventory)
            host_header.addWidget(self.host_refresh)
            host_layout.addLayout(host_header)
            self.host_details = QTextEdit()
            self.host_details.setReadOnly(True)
            self.host_details.setMinimumHeight(180)
            self.host_details.setPlainText(
                "Local inventory has not started." if enable_host_inventory
                else "Local inventory is unavailable in the offline preview."
            )
            host_layout.addWidget(self.host_details)
            if enable_host_inventory:
                layout.addWidget(host_card)
            else:
                host_card.setParent(content)
                host_card.hide()

            notice = QLabel("Offline preview  ·  No live assessment data")
            notice.setObjectName("eyebrow")
            notice.setWordWrap(True)
            layout.addWidget(notice)

            current_columns = None

            def reflow(width):
                nonlocal current_columns
                columns = 4 if width >= 1080 else 2 if width >= 520 else 1
                if columns == current_columns:
                    return
                current_columns = columns
                desktop = columns == 4
                hero_row.setDirection(QBoxLayout.LeftToRight if desktop
                                      else QBoxLayout.TopToBottom)
                lower.setOrientation(Qt.Horizontal if desktop else Qt.Vertical)
                lower.setSizes([415, 350, 280] if desktop else [235, 250, 200])
                lower.setMinimumHeight(265 if desktop else 670)
                search.setVisible(desktop)
                for col in range(4):
                    summary.setColumnStretch(col, int(col < columns))
                for index, card in enumerate(metric_cards):
                    summary.removeWidget(card)
                    summary.addWidget(card, index // columns, index % columns)

            scroller.on_width_changed = reflow

            self._workspace_label = heading
            self.navigation.idClicked.connect(self._navigate)
            self.statusBar().showMessage(view.status_message)
            self._host_queue = Queue(maxsize=1)
            self._host_busy = False
            self._host_poll = QTimer(self)
            self._host_poll.setInterval(150)
            self._host_poll.timeout.connect(self._poll_host_preflight)
            if enable_host_inventory:
                QTimer.singleShot(0, self._start_host_preflight)

        def _start_host_preflight(self):
            if self._host_busy:
                return
            self._host_busy = True
            self.host_refresh.setEnabled(False)
            self.host_details.setPlainText("Collecting passive local host inventory...")

            def collect():
                try:
                    from nightrecon_red_engine.host_preflight import collect_host_preflight
                    result = ("ok", collect_host_preflight().as_dict())
                except Exception:
                    result = ("error", None)
                self._host_queue.put(result)

            Thread(target=collect, daemon=True, name="rednight-host-preflight").start()
            self._host_poll.start()

        def _poll_host_preflight(self):
            try:
                status, result = self._host_queue.get_nowait()
            except Empty:
                return
            self._host_poll.stop()
            self._host_busy = False
            self.host_refresh.setEnabled(True)
            if status == "ok":
                self.host_details.setPlainText(describe_host_preflight(result))
            else:
                self.host_details.setPlainText(
                    "Local preflight unavailable. No scan performed."
                )

        def update_offline_dashboard(self, summary, events):
            """Accept only the redacted report summary and app-generated audit lines."""
            self._has_offline_dashboard = True
            self._offline_summary = summary
            self._offline_events = tuple(events)
            values = ("—", "—", "—") if summary is None else (
                str(summary.runs), str(summary.results), str(summary.counts[0]))
            for (card, caption, metric), label, value in zip(self._metrics, (
                "SARIF Runs", "Recorded Results", "Reported Errors", "Recent Session Events",
            ), (*values, str(len(self._offline_events)))):
                card.setAccessibleName(label)
                caption.setText(label)
                metric.setText(value)
            self._telemetry.setAccessibleName("Imported Result Levels")
            self._telemetry_title.setText("Imported Result Levels")
            self._chart_message.setText("Open a SARIF report to see its result levels")
            self._empty_chart.setVisible(summary is None)
            self._level_chart.setVisible(summary is not None)
            if summary is not None:
                maximum = max(1, summary.results)
                for (bar, count), (label, value) in zip(self._level_rows, summary.level_rows()):
                    bar.setRange(0, maximum)
                    bar.setValue(value)
                    bar.setAccessibleDescription(f"{label}: {value}")
                    count.setText(str(value))
            self._navigate(self.navigation.checkedId())

        def _navigate(self, index):
            self.navigation.button(index).setChecked(True)
            self._workspace_label.setText(NAVIGATION[index])
            if self._has_offline_dashboard and index in (0, 6):
                self._activity_title.setText("Recent Activity" if index == 0 else "Session History")
                self.activity.setPlainText("\n".join(reversed(self._offline_events))
                                           or "No imports or exports in this session.")
                return
            self._activity_title.setText(NAVIGATION[index])
            if self._offline_summary is not None and index in (4, 5):
                title = "IMPORTED RESULTS" if index == 4 else "READ-ONLY REPORT PREVIEW"
                self.activity.setPlainText(f"{title}\n\n{self._offline_summary.describe()}")
                return
            self.activity.setPlainText(workspace_summary(index, view, warnings=snapshot_warnings))

    return RedNightWindow()


def main() -> None:
    from PySide6.QtWidgets import QApplication
    import sys
    app = QApplication.instance() or QApplication(sys.argv)
    window = build_window()
    window.show()
    app.exec()


if __name__ == "__main__":
    main()
