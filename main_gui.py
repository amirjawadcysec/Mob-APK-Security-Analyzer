"""
main_gui.py - Mobile App Security Tester
PyQt5 GUI with ML-powered APK analysis
"""

import sys
import os
import time
import threading
import traceback
from pathlib import Path

# ── Ensure project root is on path ──────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QFileDialog, QProgressBar, QTextEdit,
    QScrollArea, QFrame, QSizePolicy, QTabWidget, QLineEdit,
    QGridLayout, QGroupBox, QSplitter, QMessageBox, QGraphicsDropShadowEffect
)
from PyQt5.QtCore import (
    Qt, QThread, pyqtSignal, QPropertyAnimation, QEasingCurve,
    QTimer, QSize, QRect
)
from PyQt5.QtGui import (
    QFont, QColor, QPalette, QPixmap, QPainter, QBrush,
    QLinearGradient, QIcon, QPen, QFontMetrics, QTextCursor
)

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.backends.backend_qt5agg import FigureCanvasQTAgg as FigureCanvas
import numpy as np

# ── Colour palette ───────────────────────────────────────────────────────────
DARK_BG      = "#0d0f14"
PANEL_BG     = "#141720"
CARD_BG      = "#1a1e2a"
BORDER       = "#252a3a"
ACCENT_BLUE  = "#4f8ef7"
ACCENT_GREEN = "#00c896"
ACCENT_AMBER = "#f0a500"
ACCENT_RED   = "#e84040"
TEXT_PRIMARY = "#e8ecf4"
TEXT_MUTED   = "#8892a4"
TEXT_DIM     = "#4a5568"

STYLE_SHEET = f"""
QMainWindow, QWidget {{
    background-color: {DARK_BG};
    color: {TEXT_PRIMARY};
    font-family: 'Segoe UI', 'SF Pro Display', 'Inter', sans-serif;
}}
QLabel {{
    color: {TEXT_PRIMARY};
    background: transparent;
}}
QLabel#muted {{
    color: {TEXT_MUTED};
    font-size: 12px;
}}
QPushButton {{
    border-radius: 8px;
    padding: 10px 22px;
    font-size: 13px;
    font-weight: 600;
    letter-spacing: 0.4px;
    border: none;
    cursor: pointer;
}}
QPushButton#primary {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #3d7ef5, stop:1 #6b56f5);
    color: white;
}}
QPushButton#primary:hover {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #5590ff, stop:1 #7d6aff);
}}
QPushButton#primary:pressed {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #2d6ee5, stop:1 #5b46e5);
}}
QPushButton#secondary {{
    background: {CARD_BG};
    color: {TEXT_PRIMARY};
    border: 1px solid {BORDER};
}}
QPushButton#secondary:hover {{
    background: {BORDER};
}}
QPushButton#danger {{
    background: transparent;
    color: {ACCENT_RED};
    border: 1px solid {ACCENT_RED};
}}
QPushButton#danger:hover {{
    background: rgba(232,64,64,0.15);
}}
QPushButton:disabled {{
    background: {BORDER};
    color: {TEXT_DIM};
}}
QProgressBar {{
    border-radius: 6px;
    background: {CARD_BG};
    border: 1px solid {BORDER};
    height: 8px;
    text-align: center;
    color: transparent;
}}
QProgressBar::chunk {{
    border-radius: 6px;
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #3d7ef5, stop:1 #6b56f5);
}}
QTextEdit {{
    background: {CARD_BG};
    color: {TEXT_PRIMARY};
    border: 1px solid {BORDER};
    border-radius: 8px;
    padding: 10px;
    font-family: 'JetBrains Mono', 'Consolas', 'Courier New', monospace;
    font-size: 12px;
    line-height: 1.6;
}}
QScrollBar:vertical {{
    background: {PANEL_BG};
    width: 6px;
    border-radius: 3px;
}}
QScrollBar::handle:vertical {{
    background: {BORDER};
    border-radius: 3px;
}}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    height: 0;
}}
QTabWidget::pane {{
    border: 1px solid {BORDER};
    border-radius: 8px;
    background: {CARD_BG};
    top: -1px;
}}
QTabBar::tab {{
    background: {PANEL_BG};
    color: {TEXT_MUTED};
    border: 1px solid {BORDER};
    border-bottom: none;
    padding: 8px 18px;
    margin-right: 3px;
    border-top-left-radius: 7px;
    border-top-right-radius: 7px;
    font-size: 12px;
}}
QTabBar::tab:selected {{
    background: {CARD_BG};
    color: {TEXT_PRIMARY};
    border-bottom: 2px solid {ACCENT_BLUE};
}}
QLineEdit {{
    background: {CARD_BG};
    color: {TEXT_PRIMARY};
    border: 1px solid {BORDER};
    border-radius: 7px;
    padding: 8px 12px;
    font-size: 12px;
}}
QLineEdit:focus {{
    border-color: {ACCENT_BLUE};
}}
QGroupBox {{
    color: {TEXT_MUTED};
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.8px;
    text-transform: uppercase;
    border: 1px solid {BORDER};
    border-radius: 10px;
    margin-top: 14px;
    padding-top: 12px;
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    subcontrol-position: top left;
    padding: 0 8px;
    left: 12px;
    color: {TEXT_MUTED};
}}
QSplitter::handle {{
    background: {BORDER};
}}
"""


# ─── Worker thread ────────────────────────────────────────────────────────────
class AnalysisWorker(QThread):
    progress_update = pyqtSignal(str, int)
    analysis_done   = pyqtSignal(dict)
    analysis_error  = pyqtSignal(str)

    def __init__(self, apk_path: str, vt_key: str = ""):
        super().__init__()
        self.apk_path = apk_path
        self.vt_key   = vt_key

    def run(self):
        try:
            from apk_extractor import extract_features, features_to_vector
            from ml_analyzer   import analyze

            self.progress_update.emit("Extracting APK features…", 5)
            raw = extract_features(self.apk_path, self._cb)

            self.progress_update.emit("Building feature vector…", 75)
            fv = features_to_vector(raw)

            self.progress_update.emit("Running ML classifier…", 85)
            ml_result = analyze(fv)

            vt_result = None
            if self.vt_key.strip():
                self.progress_update.emit("Querying VirusTotal…", 90)
                from virustotal import check_hash
                vt_result = check_hash(raw.get("sha256", ""), self.vt_key.strip())

            self.progress_update.emit("Generating report…", 97)
            self.analysis_done.emit({
                "raw": raw,
                "feature_vector": fv,
                "ml": ml_result,
                "virustotal": vt_result,
            })

        except Exception as e:
            self.analysis_error.emit(f"{type(e).__name__}: {e}\n\n{traceback.format_exc()}")

    def _cb(self, msg: str, pct: int):
        self.progress_update.emit(msg, pct)


# ─── Gauge Widget ─────────────────────────────────────────────────────────────
class GaugeWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._score = 0.0
        self._color = ACCENT_GREEN
        self.setMinimumSize(200, 200)

    def set_score(self, score: float, color: str):
        self._score = score
        self._color = color
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        w, h = self.width(), self.height()
        side = min(w, h) - 20
        x, y = (w - side) // 2, (h - side) // 2

        # Background arc
        pen = QPen(QColor(BORDER), 16, Qt.SolidLine, Qt.RoundCap)
        painter.setPen(pen)
        painter.drawArc(x, y, side, side, 210 * 16, -240 * 16)

        # Filled arc
        angle = int((self._score / 100) * 240)
        pen2 = QPen(QColor(self._color), 16, Qt.SolidLine, Qt.RoundCap)
        painter.setPen(pen2)
        painter.drawArc(x, y, side, side, 210 * 16, -angle * 16)

        # Center text
        painter.setPen(QPen(QColor(TEXT_PRIMARY)))
        font = QFont("Segoe UI", int(side * 0.18), QFont.Bold)
        painter.setFont(font)
        painter.drawText(QRect(x, y, side, side), Qt.AlignCenter, f"{self._score:.0f}")
        font2 = QFont("Segoe UI", int(side * 0.065))
        painter.setFont(font2)
        painter.setPen(QPen(QColor(TEXT_MUTED)))
        painter.drawText(QRect(x, y + int(side * 0.55), side, int(side * 0.25)),
                         Qt.AlignCenter, "RISK SCORE")


# ─── Badge Widget ─────────────────────────────────────────────────────────────
class Badge(QLabel):
    def __init__(self, text: str, color: str, parent=None):
        super().__init__(text, parent)
        self.setAlignment(Qt.AlignCenter)
        self.setFixedHeight(26)
        self.setFont(QFont("Segoe UI", 10, QFont.Bold))
        self.setStyleSheet(f"""
            background: {color}22;
            color: {color};
            border: 1px solid {color}66;
            border-radius: 13px;
            padding: 0 12px;
        """)


# ─── Stat Card ────────────────────────────────────────────────────────────────
class StatCard(QFrame):
    def __init__(self, icon: str, label: str, value: str = "—",
                 accent: str = ACCENT_BLUE, parent=None):
        super().__init__(parent)
        self.setObjectName("statCard")
        self.setStyleSheet(f"""
            QFrame#statCard {{
                background: {CARD_BG};
                border: 1px solid {BORDER};
                border-radius: 12px;
                padding: 4px;
            }}
        """)
        lay = QVBoxLayout(self)
        lay.setSpacing(4)
        lay.setContentsMargins(16, 14, 16, 14)

        icon_lbl = QLabel(icon)
        icon_lbl.setFont(QFont("Segoe UI", 20))
        icon_lbl.setAlignment(Qt.AlignCenter)

        self.val_lbl = QLabel(value)
        self.val_lbl.setFont(QFont("Segoe UI", 22, QFont.Bold))
        self.val_lbl.setAlignment(Qt.AlignCenter)
        self.val_lbl.setStyleSheet(f"color: {accent};")

        lbl_lbl = QLabel(label)
        lbl_lbl.setObjectName("muted")
        lbl_lbl.setAlignment(Qt.AlignCenter)
        lbl_lbl.setFont(QFont("Segoe UI", 10))

        lay.addWidget(icon_lbl)
        lay.addWidget(self.val_lbl)
        lay.addWidget(lbl_lbl)

    def set_value(self, v: str, color: str = None):
        self.val_lbl.setText(v)
        if color:
            self.val_lbl.setStyleSheet(f"color: {color};")


# ─── Main Window ─────────────────────────────────────────────────────────────
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("APK Security Tester  ·  ML-Powered Analysis")
        self.resize(1280, 820)
        self.setMinimumSize(900, 600)

        self._apk_path = ""
        self._worker   = None
        self._result   = None

        self._setup_ui()
        self._train_model_if_needed()

    # ── Build UI ──────────────────────────────────────────────────────────────
    def _setup_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setSpacing(0)
        root.setContentsMargins(0, 0, 0, 0)

        root.addWidget(self._build_header())

        content = QWidget()
        content_lay = QHBoxLayout(content)
        content_lay.setSpacing(0)
        content_lay.setContentsMargins(0, 0, 0, 0)
        content_lay.addWidget(self._build_sidebar())
        content_lay.addWidget(self._build_main_panel())
        root.addWidget(content)

        root.addWidget(self._build_statusbar())

    def _build_header(self) -> QWidget:
        bar = QFrame()
        bar.setFixedHeight(64)
        bar.setStyleSheet(f"""
            background: {PANEL_BG};
            border-bottom: 1px solid {BORDER};
        """)
        lay = QHBoxLayout(bar)
        lay.setContentsMargins(24, 0, 24, 0)

        icon = QLabel("🛡️")
        icon.setFont(QFont("Segoe UI", 22))

        title = QLabel("APK Security Tester")
        title.setFont(QFont("Segoe UI", 16, QFont.Bold))
        title.setStyleSheet(f"color: {TEXT_PRIMARY}; letter-spacing: 0.5px;")

        tag = Badge("ML-Powered", ACCENT_BLUE)

        lay.addWidget(icon)
        lay.addSpacing(10)
        lay.addWidget(title)
        lay.addSpacing(12)
        lay.addWidget(tag)
        lay.addStretch()

        version = QLabel("v2.0  ·  Random Forest Classifier")
        version.setObjectName("muted")
        lay.addWidget(version)

        return bar

    def _build_sidebar(self) -> QWidget:
        sidebar = QFrame()
        sidebar.setFixedWidth(310)
        sidebar.setStyleSheet(f"""
            background: {PANEL_BG};
            border-right: 1px solid {BORDER};
        """)
        lay = QVBoxLayout(sidebar)
        lay.setContentsMargins(18, 20, 18, 20)
        lay.setSpacing(14)

        # ── Upload zone ────────────────────────────────────────────────────
        upload_grp = QGroupBox("APK File")
        upload_lay = QVBoxLayout(upload_grp)
        upload_lay.setSpacing(10)

        self.drop_zone = QFrame()
        self.drop_zone.setMinimumHeight(120)
        self.drop_zone.setStyleSheet(f"""
            background: {CARD_BG};
            border: 2px dashed {BORDER};
            border-radius: 12px;
        """)
        drop_inner = QVBoxLayout(self.drop_zone)
        drop_inner.setAlignment(Qt.AlignCenter)

        drop_icon = QLabel("📁")
        drop_icon.setFont(QFont("Segoe UI", 28))
        drop_icon.setAlignment(Qt.AlignCenter)

        self.file_hint = QLabel("No file selected")
        self.file_hint.setObjectName("muted")
        self.file_hint.setAlignment(Qt.AlignCenter)
        self.file_hint.setWordWrap(True)
        self.file_hint.setFont(QFont("Segoe UI", 11))

        drop_inner.addWidget(drop_icon)
        drop_inner.addWidget(self.file_hint)

        self.browse_btn = QPushButton("Browse APK File")
        self.browse_btn.setObjectName("secondary")
        self.browse_btn.clicked.connect(self._browse_apk)

        upload_lay.addWidget(self.drop_zone)
        upload_lay.addWidget(self.browse_btn)
        lay.addWidget(upload_grp)

        # ── File info ──────────────────────────────────────────────────────
        self.file_info_frame = QFrame()
        self.file_info_frame.setVisible(False)
        self.file_info_frame.setStyleSheet(f"""
            background: {CARD_BG};
            border: 1px solid {BORDER};
            border-radius: 10px;
            padding: 4px;
        """)
        fi_lay = QVBoxLayout(self.file_info_frame)
        fi_lay.setContentsMargins(12, 10, 12, 10)
        fi_lay.setSpacing(4)

        self.fi_name  = QLabel()
        self.fi_name.setFont(QFont("Segoe UI", 11, QFont.Bold))
        self.fi_size  = QLabel()
        self.fi_size.setObjectName("muted")
        self.fi_size.setFont(QFont("Segoe UI", 10))
        self.fi_path  = QLabel()
        self.fi_path.setObjectName("muted")
        self.fi_path.setFont(QFont("Segoe UI", 9))
        self.fi_path.setWordWrap(True)

        fi_lay.addWidget(self.fi_name)
        fi_lay.addWidget(self.fi_size)
        fi_lay.addWidget(self.fi_path)
        lay.addWidget(self.file_info_frame)

        # ── VirusTotal ─────────────────────────────────────────────────────
        vt_grp = QGroupBox("VirusTotal (Optional)")
        vt_lay = QVBoxLayout(vt_grp)
        vt_note = QLabel("Enter your free API key to cross-validate results:")
        vt_note.setObjectName("muted")
        vt_note.setWordWrap(True)
        vt_note.setFont(QFont("Segoe UI", 10))
        self.vt_key_input = QLineEdit()
        self.vt_key_input.setPlaceholderText("VirusTotal API key…")
        self.vt_key_input.setEchoMode(QLineEdit.Password)
        vt_lay.addWidget(vt_note)
        vt_lay.addWidget(self.vt_key_input)
        lay.addWidget(vt_grp)

        # ── Scan button ────────────────────────────────────────────────────
        self.scan_btn = QPushButton("  🔍  Analyze APK")
        self.scan_btn.setObjectName("primary")
        self.scan_btn.setFixedHeight(46)
        self.scan_btn.setFont(QFont("Segoe UI", 13, QFont.Bold))
        self.scan_btn.setEnabled(False)
        self.scan_btn.clicked.connect(self._start_analysis)
        lay.addWidget(self.scan_btn)

        self.clear_btn = QPushButton("Clear")
        self.clear_btn.setObjectName("secondary")
        self.clear_btn.clicked.connect(self._clear)
        lay.addWidget(self.clear_btn)

        lay.addStretch()

        # ── Model info ─────────────────────────────────────────────────────
        model_info = QLabel("Model: Random Forest · 200 trees\nDataset: 3,000 labeled APKs\nFeatures: 22 security indicators")
        model_info.setObjectName("muted")
        model_info.setFont(QFont("Segoe UI", 9))
        model_info.setAlignment(Qt.AlignCenter)
        lay.addWidget(model_info)

        return sidebar

    def _build_main_panel(self) -> QWidget:
        self.stack = QWidget()
        stack_lay = QVBoxLayout(self.stack)
        stack_lay.setContentsMargins(0, 0, 0, 0)
        stack_lay.setSpacing(0)

        # Progress section
        self.progress_frame = QFrame()
        self.progress_frame.setVisible(False)
        self.progress_frame.setStyleSheet(f"background: {DARK_BG};")
        prog_lay = QVBoxLayout(self.progress_frame)
        prog_lay.setContentsMargins(30, 20, 30, 20)
        prog_lay.setSpacing(12)

        self.progress_label = QLabel("Initializing…")
        self.progress_label.setFont(QFont("Segoe UI", 12))
        self.progress_label.setStyleSheet(f"color: {ACCENT_BLUE};")

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setFixedHeight(8)
        self.progress_bar.setTextVisible(False)

        prog_lay.addWidget(self.progress_label)
        prog_lay.addWidget(self.progress_bar)
        stack_lay.addWidget(self.progress_frame)

        # Welcome screen
        self.welcome_frame = self._build_welcome()
        stack_lay.addWidget(self.welcome_frame)

        # Results area
        self.results_frame = QWidget()
        self.results_frame.setVisible(False)
        results_lay = QVBoxLayout(self.results_frame)
        results_lay.setContentsMargins(20, 16, 20, 16)
        results_lay.setSpacing(14)

        self.tabs = QTabWidget()
        results_lay.addWidget(self.tabs)

        # ── Developer social bar (shown below tabs in results view) ────────
        results_lay.addWidget(self._build_social_bar(compact=True))

        stack_lay.addWidget(self.results_frame)

        return self.stack

    def _build_welcome(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setAlignment(Qt.AlignCenter)
        lay.setSpacing(16)

        shield = QLabel("🛡️")
        shield.setFont(QFont("Segoe UI", 64))
        shield.setAlignment(Qt.AlignCenter)

        heading = QLabel("Mobile App Security Tester")
        heading.setFont(QFont("Segoe UI", 24, QFont.Bold))
        heading.setAlignment(Qt.AlignCenter)
        heading.setStyleSheet(f"color: {TEXT_PRIMARY};")

        sub = QLabel("Upload an APK file and click Analyze to detect security threats\n using machine learning powered by a Random Forest classifier.")
        sub.setFont(QFont("Segoe UI", 12))
        sub.setAlignment(Qt.AlignCenter)
        sub.setStyleSheet(f"color: {TEXT_MUTED};")
        sub.setWordWrap(True)

        features = QFrame()
        features.setStyleSheet(f"""
            background: {CARD_BG};
            border: 1px solid {BORDER};
            border-radius: 14px;
        """)
        feat_lay = QHBoxLayout(features)
        feat_lay.setContentsMargins(30, 20, 30, 20)
        feat_lay.setSpacing(30)

        for icon, title, desc in [
            ("🔬", "Feature Extraction", "22 security\nindicators"),
            ("🤖", "ML Classification", "Random Forest\nclassifier"),
            ("📊", "Risk Scoring", "Low / Medium\n/ High risk"),
            ("🔗", "VirusTotal", "Optional API\nvalidation"),
        ]:
            col = QWidget()
            col_lay = QVBoxLayout(col)
            col_lay.setAlignment(Qt.AlignCenter)
            col_lay.setSpacing(6)
            ic = QLabel(icon)
            ic.setFont(QFont("Segoe UI", 26))
            ic.setAlignment(Qt.AlignCenter)
            ti = QLabel(title)
            ti.setFont(QFont("Segoe UI", 11, QFont.Bold))
            ti.setAlignment(Qt.AlignCenter)
            de = QLabel(desc)
            de.setFont(QFont("Segoe UI", 10))
            de.setAlignment(Qt.AlignCenter)
            de.setStyleSheet(f"color: {TEXT_MUTED};")
            col_lay.addWidget(ic)
            col_lay.addWidget(ti)
            col_lay.addWidget(de)
            feat_lay.addWidget(col)

        lay.addStretch()
        lay.addWidget(shield)
        lay.addWidget(heading)
        lay.addWidget(sub)
        lay.addSpacing(24)
        lay.addWidget(features)
        lay.addSpacing(20)
        lay.addWidget(self._build_social_bar(compact=False))
        lay.addStretch()

        return w

    def _build_social_bar(self, compact: bool = False) -> QWidget:
        """Developer credit bar with clickable platform icons."""
        bar = QWidget()
        lay = QVBoxLayout(bar)
        lay.setContentsMargins(0, 8, 0, 8)
        lay.setSpacing(6)
        lay.setAlignment(Qt.AlignCenter)

        if not compact:
            dev_lbl = QLabel("Developed by  <b>AMIR JAWAD</b>")
            dev_lbl.setFont(QFont("Segoe UI", 11))
            dev_lbl.setStyleSheet(f"color: {TEXT_MUTED};")
            dev_lbl.setAlignment(Qt.AlignCenter)
            dev_lbl.setTextFormat(Qt.RichText)
            lay.addWidget(dev_lbl)

        icons_row = QHBoxLayout()
        icons_row.setSpacing(12)
        icons_row.setAlignment(Qt.AlignCenter)

        social_links = [
            ("in",  "#0077B5", "https://www.linkedin.com/in/amirjawadcysec",
             "LinkedIn"),
            ("gh",  "#e8ecf4", "https://github.com/amirjawadcysec",
             "GitHub"),
            ("fb",  "#1877F2", "https://www.facebook.com/amirjawadcysec",
             "Facebook"),
            ("cr",  "#FF6B00", "https://www.credly.com/users/amirjawadcysec",
             "Credly"),
        ]

        SVG_ICONS = {
            "in": (
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="#0077B5">'
                '<path d="M20.447 20.452H16.89v-5.569c0-1.328-.027-3.037-1.852-3.037-'
                '1.853 0-2.136 1.445-2.136 2.939v5.667H9.351V9h3.414v1.561h.046c.477-'
                '.9 1.637-1.85 3.37-1.85 3.601 0 4.267 2.37 4.267 5.455v6.286zM5.337 '
                '7.433a1.977 1.977 0 01-1.972-1.977 1.977 1.977 0 011.972-1.977 1.977 '
                '1.977 0 011.974 1.977 1.977 1.977 0 01-1.974 1.977zm1.707 13.019H3.63'
                'V9h3.414v11.452zM22.225 0H1.771C.792 0 0 .774 0 1.729v20.542C0 23.227'
                '.792 24 1.771 24h20.451C23.2 24 24 23.227 24 22.271V1.729C24 .774 23.2'
                ' 0 22.222 0h.003z"/></svg>'
            ),
            "gh": (
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="#e8ecf4">'
                '<path d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385'
                '.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-'
                '4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-'
                '.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998'
                '.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465'
                '-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23'
                '.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23'
                ' 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 '
                '4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-'
                '.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627'
                '-5.373-12-12-12"/></svg>'
            ),
            "fb": (
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="#1877F2">'
                '<path d="M24 12.073c0-6.627-5.373-12-12-12s-12 5.373-12 12c0 5.99 4.388'
                ' 10.954 10.125 11.854v-8.385H7.078v-3.47h3.047V9.43c0-3.007 1.792-4.669'
                ' 4.533-4.669 1.312 0 2.686.235 2.686.235v2.953H15.83c-1.491 0-1.956.925'
                '-1.956 1.874v2.25h3.328l-.532 3.47h-2.796v8.385C19.612 23.027 24 18.062'
                ' 24 12.073z"/></svg>'
            ),
            "cr": (
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="#FF6B00">'
                '<path d="M12 0C5.373 0 0 5.373 0 12s5.373 12 12 12 12-5.373 12-12S18.627'
                ' 0 12 0zm0 4.5a7.5 7.5 0 110 15 7.5 7.5 0 010-15zm0 2.5a5 5 0 100 10A5'
                ' 5 0 0012 7zm0 2a3 3 0 110 6 3 3 0 010-6z"/></svg>'
            ),
        }

        for key, color, url, tooltip in social_links:
            svg_data = SVG_ICONS[key].encode("utf-8")
            pixmap = QPixmap()
            pixmap.loadFromData(svg_data, "SVG")
            if pixmap.isNull():
                # Fallback: colored text button
                btn = QPushButton(key.upper())
                btn.setFixedSize(32, 32)
                btn.setStyleSheet(f"""
                    QPushButton {{
                        background: {color}22;
                        color: {color};
                        border: 1px solid {color}66;
                        border-radius: 16px;
                        font-size: 10px;
                        font-weight: bold;
                    }}
                    QPushButton:hover {{ background: {color}44; }}
                """)
            else:
                pixmap = pixmap.scaled(24, 24, Qt.KeepAspectRatio, Qt.SmoothTransformation)
                btn = QPushButton()
                btn.setIcon(QIcon(pixmap))
                btn.setIconSize(QSize(22, 22))
                btn.setFixedSize(36, 36)
                btn.setStyleSheet(f"""
                    QPushButton {{
                        background: {color}18;
                        border: 1px solid {color}55;
                        border-radius: 18px;
                    }}
                    QPushButton:hover {{
                        background: {color}38;
                        border: 1px solid {color}aa;
                    }}
                """)

            btn.setToolTip(f"{tooltip}: {url}")
            btn.setCursor(Qt.PointingHandCursor)
            # Capture url in closure
            btn.clicked.connect(lambda checked, u=url: __import__('webbrowser').open(u))
            icons_row.addWidget(btn)

        if compact:
            # Also show small "Dev by" text inline before icons
            dev_lbl2 = QLabel("Developed by <b>AMIR JAWAD</b>")
            dev_lbl2.setFont(QFont("Segoe UI", 9))
            dev_lbl2.setStyleSheet(f"color: {TEXT_DIM};")
            dev_lbl2.setTextFormat(Qt.RichText)
            icons_row.insertWidget(0, dev_lbl2)
            icons_row.insertSpacing(1, 10)

        icons_widget = QWidget()
        icons_widget.setLayout(icons_row)
        lay.addWidget(icons_widget)

        return bar

    def _build_statusbar(self) -> QWidget:
        bar = QFrame()
        bar.setFixedHeight(30)
        bar.setStyleSheet(f"""
            background: {PANEL_BG};
            border-top: 1px solid {BORDER};
        """)
        lay = QHBoxLayout(bar)
        lay.setContentsMargins(16, 0, 16, 0)

        self.status_lbl = QLabel("Ready  ·  No file loaded")
        self.status_lbl.setObjectName("muted")
        self.status_lbl.setFont(QFont("Segoe UI", 9))
        lay.addWidget(self.status_lbl)
        lay.addStretch()

        self.model_status = QLabel("⚙  Model loading…")
        self.model_status.setFont(QFont("Segoe UI", 9))
        self.model_status.setStyleSheet(f"color: {ACCENT_AMBER};")
        lay.addWidget(self.model_status)

        return bar

    # ── Model training ────────────────────────────────────────────────────────
    def _train_model_if_needed(self):
        model_path = os.path.join(BASE_DIR, "models", "rf_model.pkl")
        if os.path.exists(model_path):
            self.model_status.setText("✓  Model ready")
            self.model_status.setStyleSheet(f"color: {ACCENT_GREEN};")
            return

        self.model_status.setText("⚙  Training model…")
        self.model_status.setStyleSheet(f"color: {ACCENT_AMBER};")

        def _train():
            try:
                import train_model as tm
                tm.train_and_save_model(os.path.join(BASE_DIR, "models"))
                self.model_status.setText("✓  Model ready")
                self.model_status.setStyleSheet(f"color: {ACCENT_GREEN};")
            except Exception as e:
                self.model_status.setText(f"✗  Model error: {e}")
                self.model_status.setStyleSheet(f"color: {ACCENT_RED};")

        t = threading.Thread(target=_train, daemon=True)
        t.start()

    # ── File browsing ─────────────────────────────────────────────────────────
    def _browse_apk(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Select APK File", "", "Android Package (*.apk);;All Files (*)"
        )
        if path:
            self._load_apk(path)

    def _load_apk(self, path: str):
        self._apk_path = path
        name = os.path.basename(path)
        size_mb = os.path.getsize(path) / (1024 * 1024)

        self.file_hint.setText(name)
        self.fi_name.setText(name)
        self.fi_size.setText(f"{size_mb:.2f} MB")
        self.fi_path.setText(path)
        self.file_info_frame.setVisible(True)
        self.drop_zone.setStyleSheet(f"""
            background: {CARD_BG};
            border: 2px solid {ACCENT_BLUE};
            border-radius: 12px;
        """)
        self.scan_btn.setEnabled(True)
        self.status_lbl.setText(f"File loaded: {name}  ({size_mb:.2f} MB)")

    # ── Analysis ──────────────────────────────────────────────────────────────
    def _start_analysis(self):
        if not self._apk_path:
            return
        if not os.path.exists(os.path.join(BASE_DIR, "models", "rf_model.pkl")):
            QMessageBox.warning(self, "Model Not Ready",
                                "ML model is still training. Please wait a moment and try again.")
            return

        self.scan_btn.setEnabled(False)
        self.browse_btn.setEnabled(False)
        self.welcome_frame.setVisible(False)
        self.results_frame.setVisible(False)
        self.progress_frame.setVisible(True)
        self.progress_bar.setValue(0)
        self.progress_label.setText("Starting analysis…")

        vt_key = self.vt_key_input.text().strip()
        self._worker = AnalysisWorker(self._apk_path, vt_key)
        self._worker.progress_update.connect(self._on_progress)
        self._worker.analysis_done.connect(self._on_done)
        self._worker.analysis_error.connect(self._on_error)
        self._worker.start()

    def _on_progress(self, msg: str, pct: int):
        self.progress_label.setText(msg)
        self.progress_bar.setValue(pct)
        self.status_lbl.setText(msg)

    def _on_done(self, result: dict):
        self._result = result
        self.progress_frame.setVisible(False)
        self.results_frame.setVisible(True)
        self.scan_btn.setEnabled(True)
        self.browse_btn.setEnabled(True)
        self._build_results(result)
        ml = result["ml"]
        self.status_lbl.setText(
            f"Analysis complete  ·  {ml['label']}  ·  Risk: {ml['risk_level']}  ·  Score: {ml['risk_score']}"
        )

    def _on_error(self, error: str):
        self.progress_frame.setVisible(False)
        self.welcome_frame.setVisible(True)
        self.scan_btn.setEnabled(True)
        self.browse_btn.setEnabled(True)
        self.status_lbl.setText("Analysis failed")
        QMessageBox.critical(self, "Analysis Error", error)

    # ── Build result tabs ─────────────────────────────────────────────────────
    def _build_results(self, result: dict):
        self.tabs.clear()

        raw = result["raw"]
        fv  = result["feature_vector"]
        ml  = result["ml"]
        vt  = result.get("virustotal")

        self.tabs.addTab(self._build_overview_tab(raw, fv, ml, vt), "  📊 Overview  ")
        self.tabs.addTab(self._build_permissions_tab(raw),           "  🔐 Permissions  ")
        self.tabs.addTab(self._build_apis_tab(raw),                  "  ⚙ APIs & Features  ")
        self.tabs.addTab(self._build_charts_tab(fv, ml),             "  📈 Charts  ")
        self.tabs.addTab(self._build_raw_tab(raw, fv, ml),           "  📄 Raw Report  ")
        if vt:
            self.tabs.addTab(self._build_vt_tab(vt), "  🔗 VirusTotal  ")

    def _build_overview_tab(self, raw, fv, ml, vt) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(16)

        # ── Top row: gauge + verdict ──────────────────────────────────────
        top = QHBoxLayout()
        top.setSpacing(20)

        gauge = GaugeWidget()
        gauge.setFixedSize(200, 200)
        gauge.set_score(ml["risk_score"], ml["risk_color"])
        top.addWidget(gauge)

        verdict_frame = QFrame()
        verdict_frame.setStyleSheet(f"""
            background: {CARD_BG};
            border: 1px solid {BORDER};
            border-radius: 14px;
        """)
        vf_lay = QVBoxLayout(verdict_frame)
        vf_lay.setContentsMargins(24, 20, 24, 20)
        vf_lay.setSpacing(10)

        color = ml["risk_color"]
        verdict_icon = QLabel("✅" if ml["prediction"] == 0 else "⚠️")
        verdict_icon.setFont(QFont("Segoe UI", 36))

        verdict_lbl = QLabel(ml["label"].upper())
        verdict_lbl.setFont(QFont("Segoe UI", 28, QFont.Bold))
        verdict_lbl.setStyleSheet(f"color: {color};")

        risk_lbl = QLabel(f"Risk Level: {ml['risk_level']}")
        risk_lbl.setFont(QFont("Segoe UI", 14))
        risk_lbl.setStyleSheet(f"color: {color};")

        prob_lbl = QLabel(f"Malicious Probability: {ml['malicious_probability']*100:.1f}%")
        prob_lbl.setFont(QFont("Segoe UI", 11))
        prob_lbl.setStyleSheet(f"color: {TEXT_MUTED};")

        vf_lay.addWidget(verdict_icon)
        vf_lay.addWidget(verdict_lbl)
        vf_lay.addWidget(risk_lbl)
        vf_lay.addWidget(prob_lbl)
        if vt and vt.get("found"):
            det = vt["malicious"]
            tot = vt["total"]
            vt_lbl = QLabel(f"VirusTotal: {det}/{tot} engines flagged")
            vt_lbl.setFont(QFont("Segoe UI", 11))
            vt_lbl.setStyleSheet(f"color: {ACCENT_RED if det > 0 else ACCENT_GREEN};")
            vf_lay.addWidget(vt_lbl)

        top.addWidget(verdict_frame, stretch=1)
        lay.addLayout(top)

        # ── Stat cards ────────────────────────────────────────────────────
        grid = QGridLayout()
        grid.setSpacing(12)
        self._perm_card   = StatCard("🔑", "Permissions",    str(fv["perm_count"]))
        self._danger_card = StatCard("⚠️",  "Dangerous Perms",str(fv["dangerous_perm_count"]), ACCENT_AMBER)
        self._api_card    = StatCard("⚙",  "Suspicious APIs",str(fv["suspicious_api_count"]), ACCENT_RED)
        self._srv_card    = StatCard("🔄", "Services",       str(fv["services_count"]))
        self._act_card    = StatCard("📱", "Activities",     str(fv["activities_count"]))
        self._rcv_card    = StatCard("📡", "Receivers",      str(fv["receivers_count"]))

        cards = [self._perm_card, self._danger_card, self._api_card,
                 self._srv_card, self._act_card, self._rcv_card]
        for i, c in enumerate(cards):
            grid.addWidget(c, i // 3, i % 3)
        lay.addLayout(grid)

        # ── App info ──────────────────────────────────────────────────────
        info_grp = QGroupBox("Application Info")
        info_lay = QGridLayout(info_grp)
        info_lay.setSpacing(8)

        fields = [
            ("App Name",    raw.get("app_name", "N/A")),
            ("Package",     raw.get("package", "N/A")),
            ("Version",     raw.get("version", "N/A")),
            ("Min SDK",     raw.get("min_sdk", "N/A")),
            ("Target SDK",  raw.get("target_sdk", "N/A")),
            ("APK Size",    f"{raw.get('apk_size_mb', 0):.2f} MB"),
            ("SHA-256",     raw.get("sha256", "N/A")[:32] + "…"),
        ]
        flags = []
        if fv["native_code"]:       flags.append("Native Code (.so)")
        if fv["obfuscated"]:        flags.append("Obfuscated")
        if fv["dynamic_code_loading"]: flags.append("Dynamic Code Loading")
        if fv["device_admin"]:      flags.append("Device Admin")
        if fv["accessibility_service"]: flags.append("Accessibility Service")
        if fv["install_packages"]:  flags.append("Can Install Packages")

        for row, (k, v) in enumerate(fields):
            kl = QLabel(k + ":")
            kl.setStyleSheet(f"color: {TEXT_MUTED}; font-size: 11px;")
            vl = QLabel(v)
            vl.setFont(QFont("Segoe UI", 11))
            vl.setWordWrap(True)
            info_lay.addWidget(kl, row, 0)
            info_lay.addWidget(vl, row, 1)

        flag_lay = QHBoxLayout()
        flag_lay.setSpacing(8)
        for f in flags:
            b = Badge(f, ACCENT_RED)
            flag_lay.addWidget(b)
        flag_lay.addStretch()
        info_lay.addLayout(flag_lay, len(fields), 0, 1, 2)

        lay.addWidget(info_grp)

        return w

    def _build_permissions_tab(self, raw) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)

        perms = raw.get("permissions", [])
        danger_set = set(raw.get("dangerous_permissions", []))

        info = QLabel(f"Total Permissions: {len(perms)}  ·  Dangerous: {len(danger_set)}")
        info.setFont(QFont("Segoe UI", 12, QFont.Bold))
        lay.addWidget(info)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { border: none; }")
        inner = QWidget()
        inner_lay = QVBoxLayout(inner)
        inner_lay.setSpacing(6)
        inner_lay.setContentsMargins(4, 4, 4, 4)

        for perm in sorted(perms):
            row = QFrame()
            row.setStyleSheet(f"""
                background: {CARD_BG};
                border: 1px solid {BORDER};
                border-radius: 8px;
                padding: 2px;
            """)
            row_lay = QHBoxLayout(row)
            row_lay.setContentsMargins(12, 8, 12, 8)
            row_lay.setSpacing(10)

            is_dangerous = perm in danger_set
            icon = QLabel("⚠️" if is_dangerous else "✓")
            icon.setFixedWidth(20)

            name = QLabel(perm.replace("android.permission.", ""))
            name.setFont(QFont("Segoe UI", 11))
            if is_dangerous:
                name.setStyleSheet(f"color: {ACCENT_AMBER};")

            full = QLabel(perm)
            full.setFont(QFont("Segoe UI", 9))
            full.setStyleSheet(f"color: {TEXT_DIM};")

            row_lay.addWidget(icon)
            row_lay.addWidget(name)
            row_lay.addStretch()
            row_lay.addWidget(full)
            inner_lay.addWidget(row)

        inner_lay.addStretch()
        scroll.setWidget(inner)
        lay.addWidget(scroll)

        return w

    def _build_apis_tab(self, raw) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(16)

        suspicious = raw.get("suspicious_apis", [])

        grp = QGroupBox(f"Suspicious API Calls Detected ({len(suspicious)})")
        grp_lay = QVBoxLayout(grp)

        if suspicious:
            for api in suspicious[:40]:
                lbl = QLabel(f"  🔴  {api}")
                lbl.setFont(QFont("JetBrains Mono", 10))
                lbl.setStyleSheet(f"color: {ACCENT_RED}; padding: 3px 0;")
                grp_lay.addWidget(lbl)
        else:
            lbl = QLabel("  ✅  No suspicious API calls detected")
            lbl.setFont(QFont("Segoe UI", 11))
            lbl.setStyleSheet(f"color: {ACCENT_GREEN};")
            grp_lay.addWidget(lbl)

        lay.addWidget(grp)

        # Feature flags
        flags_grp = QGroupBox("Binary Feature Flags")
        flags_lay = QGridLayout(flags_grp)
        flags_lay.setSpacing(10)

        fv = {
            "Native Code (.so)": raw.get("native_code", False),
            "Code Obfuscation": raw.get("obfuscated", False),
            "Dynamic Code Loading": raw.get("dynamic_code_loading", False),
            "Reflection Usage": raw.get("reflection_usage", False),
            "Crypto/Cipher Usage": raw.get("crypto_usage", False),
            "Device Admin": raw.get("device_admin", False),
            "Accessibility Service": raw.get("accessibility_service", False),
            "Install Packages": raw.get("install_packages", False),
        }

        for i, (name, val) in enumerate(fv.items()):
            icon = QLabel("⚠️" if val else "✓")
            icon.setFixedWidth(24)
            lbl = QLabel(name)
            lbl.setFont(QFont("Segoe UI", 11))
            status = Badge("YES" if val else "NO",
                           ACCENT_RED if val else ACCENT_GREEN)
            status.setFixedWidth(50)
            row_w = QFrame()
            row_w.setStyleSheet(f"""
                background: {CARD_BG};
                border: 1px solid {BORDER};
                border-radius: 8px;
            """)
            row_l = QHBoxLayout(row_w)
            row_l.setContentsMargins(10, 6, 10, 6)
            row_l.addWidget(icon)
            row_l.addWidget(lbl)
            row_l.addStretch()
            row_l.addWidget(status)
            flags_lay.addWidget(row_w, i // 2, i % 2)

        lay.addWidget(flags_grp)
        lay.addStretch()

        return w

    def _build_charts_tab(self, fv, ml) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(16, 12, 16, 12)

        fig, axes = plt.subplots(1, 3, figsize=(12, 4))
        fig.patch.set_facecolor("#1a1e2a")

        # # ── Chart 1: Risk gauge bar ───────────────────────────────────────
        ax = axes[0]
        ax.set_facecolor("#1a1e2a")
        score = ml["risk_score"]
        color = ml["risk_color"]
        bars = ax.barh(["Risk Score"], [score], color=color, height=0.4)
        ax.barh(["Risk Score"], [100 - score], left=[score],
                color="#252a3a", height=0.4)
        ax.set_xlim(0, 100)
        ax.set_title("Risk Score", color="#e8ecf4", fontsize=11)
        ax.tick_params(colors="#8892a4")
        for spine in ax.spines.values():
            spine.set_color("#252a3a")
        ax.text(score / 2, 0, f"{score:.0f}/100", ha="center", va="center",
                color="white", fontsize=12, fontweight="bold")
        
      


        # ── Chart 2: Feature breakdown ────────────────────────────────────
        ax2 = axes[1]
        ax2.set_facecolor("#1a1e2a")
        cats = ["Perms", "Danger\nPerms", "Susp.\nAPIs", "Network\nCalls"]
        vals = [fv["perm_count"], fv["dangerous_perm_count"],
                fv["suspicious_api_count"], fv["network_calls"]]
        colors2 = [ACCENT_BLUE, ACCENT_AMBER, ACCENT_RED, "#a855f7"]
        bars2 = ax2.bar(cats, vals, color=colors2, width=0.6)
        ax2.set_title("Feature Breakdown", color="#e8ecf4", fontsize=11)
        ax2.tick_params(colors="#8892a4")
        for spine in ax2.spines.values():
            spine.set_color("#252a3a")
        for bar, val in zip(bars2, vals):
            ax2.text(bar.get_x() + bar.get_width() / 2,
                     bar.get_height() + 0.1, str(val),
                     ha="center", color="#e8ecf4", fontsize=10)

        # ── Chart 3: Binary flags pie ─────────────────────────────────────
        ax3 = axes[2]
        ax3.set_facecolor("#1a1e2a")
        flags = {
            "Native Code": fv["native_code"],
            "Obfuscated": fv["obfuscated"],
            "Dyn. Code": fv["dynamic_code_loading"],
            "Crypto": fv["crypto_usage"],
            "Reflection": fv["reflection_usage"],
            "Dev. Admin": fv["device_admin"],
        }
        labels = [k for k, v in flags.items() if v]
        safe_count = sum(1 for v in flags.values() if not v)
        if labels:
            pie_vals = [1] * len(labels) + [safe_count]
            pie_lbls = labels + [f"{safe_count} clean"]
            pie_colors = [ACCENT_RED] * len(labels) + [ACCENT_GREEN]
        else:
            pie_vals = [1]
            pie_lbls = ["All clean"]
            pie_colors = [ACCENT_GREEN]
        ax3.pie(pie_vals, labels=pie_lbls, colors=pie_colors,
                textprops={"color": "#e8ecf4", "fontsize": 9},
                startangle=90)
        ax3.set_title("Risk Flags", color="#e8ecf4", fontsize=11)

        plt.tight_layout(pad=2.0)
        canvas = FigureCanvas(fig)
        canvas.setStyleSheet("background: transparent;")
        lay.addWidget(canvas)
        plt.close(fig)

        # ── Feature importances bar ───────────────────────────────────────
        importances = ml.get("feature_importances", [])
        if importances:
            fig2, ax4 = plt.subplots(figsize=(12, 3))
            fig2.patch.set_facecolor("#1a1e2a")
            ax4.set_facecolor("#1a1e2a")
            names = [i[0].replace("_", " ").title() for i in importances[:8]]
            vals2 = [i[1] for i in importances[:8]]
            ax4.barh(names[::-1], vals2[::-1], color=ACCENT_BLUE)
            ax4.set_title("Top Feature Importances (Random Forest)",
                          color="#e8ecf4", fontsize=11)
            ax4.tick_params(colors="#8892a4", labelsize=9)
            for spine in ax4.spines.values():
                spine.set_color("#252a3a")
            plt.tight_layout()
            canvas2 = FigureCanvas(fig2)
            lay.addWidget(canvas2)
            plt.close(fig2)

        return w

    def _build_raw_tab(self, raw, fv, ml) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(16, 12, 16, 12)

        te = QTextEdit()
        te.setReadOnly(True)

        report = self._generate_report(raw, fv, ml)
        te.setPlainText(report)
        lay.addWidget(te)

        copy_btn = QPushButton("Copy Report")
        copy_btn.setObjectName("secondary")
        copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(report))
        lay.addWidget(copy_btn)

        return w

    def _build_vt_tab(self, vt) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(14)

        if vt and vt.get("found"):
            det = vt["malicious"]
            sus = vt["suspicious"]
            tot = vt["total"]
            safe = vt["harmless"]
            undet = vt["undetected"]

            color = ACCENT_RED if det > 0 else ACCENT_GREEN
            verdict = QLabel(f"{'🔴 DETECTED' if det > 0 else '🟢 CLEAN'}")
            verdict.setFont(QFont("Segoe UI", 20, QFont.Bold))
            verdict.setStyleSheet(f"color: {color};")
            lay.addWidget(verdict)

            for label, val, col in [
                ("Malicious Engines", str(det), ACCENT_RED),
                ("Suspicious",        str(sus), ACCENT_AMBER),
                ("Harmless",          str(safe), ACCENT_GREEN),
                ("Undetected",        str(undet), TEXT_MUTED),
                ("Total Engines",     str(tot), ACCENT_BLUE),
            ]:
                row = QFrame()
                row.setStyleSheet(f"background: {CARD_BG}; border: 1px solid {BORDER}; border-radius: 8px;")
                rl = QHBoxLayout(row)
                rl.setContentsMargins(16, 10, 16, 10)
                ll = QLabel(label)
                ll.setFont(QFont("Segoe UI", 12))
                vl = QLabel(val)
                vl.setFont(QFont("Segoe UI", 14, QFont.Bold))
                vl.setStyleSheet(f"color: {col};")
                rl.addWidget(ll)
                rl.addStretch()
                rl.addWidget(vl)
                lay.addWidget(row)

            if vt.get("permalink"):
                link = QLabel(f'<a href="{vt["permalink"]}" style="color:{ACCENT_BLUE};">View on VirusTotal ↗</a>')
                link.setOpenExternalLinks(True)
                link.setFont(QFont("Segoe UI", 11))
                lay.addWidget(link)
        else:
            err = vt.get("error", "Hash not found in VirusTotal.") if vt else "No VT result."
            lbl = QLabel(f"⚠  {err}")
            lbl.setFont(QFont("Segoe UI", 12))
            lbl.setStyleSheet(f"color: {ACCENT_AMBER};")
            lay.addWidget(lbl)

        lay.addStretch()
        return w

    # ── Report generation ─────────────────────────────────────────────────────
    def _generate_report(self, raw, fv, ml) -> str:
        lines = [
            "=" * 64,
            "  APK SECURITY ANALYSIS REPORT",
            "  Mobile App Security Tester · ML-Powered",
            "=" * 64,
            "",
            "APPLICATION INFO",
            "-" * 40,
            f"  App Name    : {raw.get('app_name', 'N/A')}",
            f"  Package     : {raw.get('package', 'N/A')}",
            f"  Version     : {raw.get('version', 'N/A')}",
            f"  Min SDK     : {raw.get('min_sdk', 'N/A')}",
            f"  Target SDK  : {raw.get('target_sdk', 'N/A')}",
            f"  APK Size    : {raw.get('apk_size_mb', 0):.2f} MB",
            f"  SHA-256     : {raw.get('sha256', 'N/A')}",
            "",
            "ML ANALYSIS RESULT",
            "-" * 40,
            f"  Verdict            : {ml['label'].upper()}",
            f"  Risk Level         : {ml['risk_level']}",
            f"  Risk Score         : {ml['risk_score']} / 100",
            f"  Malicious Prob.    : {ml['malicious_probability']*100:.2f}%",
            "",
            "PERMISSIONS",
            "-" * 40,
            f"  Total: {len(raw.get('permissions', []))}",
            f"  Dangerous: {len(raw.get('dangerous_permissions', []))}",
        ]
        for p in raw.get("dangerous_permissions", []):
            lines.append(f"    ⚠  {p}")

        lines += [
            "",
            "SUSPICIOUS APIs",
            "-" * 40,
        ]
        for a in raw.get("suspicious_apis", []):
            lines.append(f"    •  {a}")

        lines += [
            "",
            "BINARY FEATURE FLAGS",
            "-" * 40,
            f"  Native Code           : {'YES' if fv['native_code'] else 'NO'}",
            f"  Obfuscated            : {'YES' if fv['obfuscated'] else 'NO'}",
            f"  Dynamic Code Loading  : {'YES' if fv['dynamic_code_loading'] else 'NO'}",
            f"  Reflection Usage      : {'YES' if fv['reflection_usage'] else 'NO'}",
            f"  Crypto Usage          : {'YES' if fv['crypto_usage'] else 'NO'}",
            f"  Device Admin          : {'YES' if fv['device_admin'] else 'NO'}",
            f"  Accessibility Service : {'YES' if fv['accessibility_service'] else 'NO'}",
            f"  Install Packages      : {'YES' if fv['install_packages'] else 'NO'}",
            "",
            "COMPONENTS",
            "-" * 40,
            f"  Activities  : {len(raw.get('activities', []))}",
            f"  Services    : {len(raw.get('services', []))}",
            f"  Receivers   : {len(raw.get('receivers', []))}",
            f"  Providers   : {len(raw.get('providers', []))}",
            "",
            "=" * 64,
            "  END OF REPORT",
            "=" * 64,
        ]
        return "\n".join(lines)

    # ── Clear ─────────────────────────────────────────────────────────────────
    def _clear(self):
        self._apk_path = ""
        self._result   = None
        self.file_hint.setText("No file selected")
        self.file_info_frame.setVisible(False)
        self.drop_zone.setStyleSheet(f"""
            background: {CARD_BG};
            border: 2px dashed {BORDER};
            border-radius: 12px;
        """)
        self.scan_btn.setEnabled(False)
        self.progress_frame.setVisible(False)
        self.results_frame.setVisible(False)
        self.welcome_frame.setVisible(True)
        self.status_lbl.setText("Ready  ·  No file loaded")
        self.tabs.clear()
        self.vt_key_input.clear()


# ─── Entry point ──────────────────────────────────────────────────────────────
def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")

    palette = QPalette()
    palette.setColor(QPalette.Window, QColor(DARK_BG))
    palette.setColor(QPalette.WindowText, QColor(TEXT_PRIMARY))
    palette.setColor(QPalette.Base, QColor(CARD_BG))
    palette.setColor(QPalette.AlternateBase, QColor(PANEL_BG))
    palette.setColor(QPalette.Text, QColor(TEXT_PRIMARY))
    palette.setColor(QPalette.Button, QColor(PANEL_BG))
    palette.setColor(QPalette.ButtonText, QColor(TEXT_PRIMARY))
    palette.setColor(QPalette.Highlight, QColor(ACCENT_BLUE))
    palette.setColor(QPalette.HighlightedText, QColor("white"))
    app.setPalette(palette)
    app.setStyleSheet(STYLE_SHEET)

    win = MainWindow()
    win.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
