"""
main_gui.py  —  APK Security Tester v2.0
Professional Edition | Developed by Amir Jawad
"""

import sys, os
from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QFileDialog, QProgressBar, QTextEdit,
    QFrame, QTabWidget, QLineEdit, QGridLayout, QMessageBox
)
from PyQt5.QtCore  import Qt, QThread, pyqtSignal, QUrl, QSize
from PyQt5.QtGui   import QFont, QColor, QDesktopServices, QIcon

# --- Branding Palette ---
BG, SIDEBAR, BORDER = "#0F172A", "#1E293B", "#334155"
PRIMARY, TEXT_H, TEXT_M = "#3B82F6", "#F8FAFC", "#94A3B8"
ACCENT_RISK = "#F59E0B"

QSS = f"""
QMainWindow, QWidget {{ background: {BG}; color: {TEXT_H}; font-family: 'Segoe UI'; }}
QFrame#Sidebar {{ background: {SIDEBAR}; border-right: 1px solid {BORDER}; }}
QPushButton#primary {{ background: {PRIMARY}; color: white; border-radius: 8px; font-weight: bold; padding: 12px; border: none; }}
QPushButton#primary:hover {{ background: #2563EB; }}

QFrame#StatCard {{ 
    background: #1E293B; 
    border: 1px solid {BORDER}; 
    border-radius: 12px; 
    padding: 15px; 
}}

QLabel#RiskCircle {{ 
    border: 6px solid {ACCENT_RISK}; 
    border-radius: 70px; 
    font-size: 48px; 
    font-weight: bold; 
    color: {ACCENT_RISK};
}}
"""

class AnalysisWorker(QThread):
    progress_update = pyqtSignal(str, int)
    analysis_done   = pyqtSignal(dict)
    analysis_error  = pyqtSignal(str)

    def __init__(self, apk_path, vt_key=""):
        super().__init__()
        self.apk_path = apk_path
        self.vt_key = vt_key

    def run(self):
        try:
            # Dynamically importing your existing tools
            from apk_extractor import extract_features, features_to_vector
            from ml_analyzer import analyze
            
            self.progress_update.emit("Extracting features...", 30)
            raw_features = extract_features(self.apk_path)
            
            self.progress_update.emit("Processing ML Model...", 70)
            vector = features_to_vector(raw_features)
            ml_results = analyze(vector)
            
            # Send the real data back to the UI
            self.analysis_done.emit({"raw": raw_features, "ml": ml_results})
        except Exception as e:
            self.analysis_error.emit(str(e))

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("APK Security Tester Professional v2.0")
        self.resize(1300, 900)
        self.setStyleSheet(QSS)
        self.apk_path = None
        self.init_ui()

    def init_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QHBoxLayout(central)
        main_layout.setContentsMargins(0, 0, 0, 0)

        # --- SIDEBAR ---
        sidebar = QFrame(); sidebar.setObjectName("Sidebar"); sidebar.setFixedWidth(280)
        side_lay = QVBoxLayout(sidebar)
        
        title = QLabel("APK TESTER PRO"); title.setStyleSheet("font-weight: bold; font-size: 20px; color: #60A5FA;")
        ver = QLabel("v2.0 | Developed by Amir Jawad"); ver.setStyleSheet(f"color: {TEXT_M}; font-size: 10px; margin-bottom: 20px;")
        side_lay.addWidget(title); side_lay.addWidget(ver)

        self.btn_browse = QPushButton("📁 Select APK File")
        self.btn_browse.clicked.connect(self.on_browse)
        side_lay.addWidget(self.btn_browse)
        
        self.lbl_file = QLabel("Ready for analysis..."); self.lbl_file.setStyleSheet(f"color: {TEXT_M};")
        side_lay.addWidget(self.lbl_file)

        side_lay.addSpacing(20)
        self.btn_analyze = QPushButton("🚀 START ANALYSIS"); self.btn_analyze.setObjectName("primary")
        self.btn_analyze.setEnabled(False)
        self.btn_analyze.clicked.connect(self.start_analysis)
        side_lay.addWidget(self.btn_analyze)

        self.pbar = QProgressBar(); self.pbar.setVisible(False)
        side_lay.addWidget(self.pbar)

        side_lay.addStretch()
        side_lay.addWidget(QLabel("Developed by Amir Jawad"), alignment=Qt.AlignCenter)

        main_layout.addWidget(sidebar)

        # --- MAIN CONTENT ---
        self.container = QWidget()
        self.cont_lay = QVBoxLayout(self.container)
        main_layout.addWidget(self.container, stretch=1)
        
        self.welcome_screen = QLabel("🛡️\nUpload an APK and click Analyze to generate report")
        self.welcome_screen.setAlignment(Qt.AlignCenter); self.welcome_screen.setStyleSheet("font-size: 18px; color: #64748B;")
        self.cont_lay.addWidget(self.welcome_screen)

    def on_browse(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select APK", "", "*.apk")
        if path:
            self.apk_path = path
            self.lbl_file.setText(os.path.basename(path))
            self.btn_analyze.setEnabled(True)

    def start_analysis(self):
        self.btn_analyze.setEnabled(False)
        self.pbar.setVisible(True)
        self.worker = AnalysisWorker(self.apk_path)
        self.worker.progress_update.connect(lambda m, v: self.pbar.setValue(v))
        self.worker.analysis_done.connect(self.on_done)
        self.worker.start()

    def on_done(self, data):
        self.pbar.setVisible(False); self.btn_analyze.setEnabled(True); self.welcome_screen.hide()
        
        # Clear UI for fresh results
        for i in reversed(range(self.cont_lay.count())): 
            if self.cont_lay.itemAt(i).widget(): self.cont_lay.itemAt(i).widget().setParent(None)

        # DYNAMIC SCORE from ML results
        real_score = data['ml'].get('risk_score', 0)
        real_verdict = data['ml'].get('label', 'UNKNOWN')

        # 1. RISK HEADER
        risk_header = QFrame(); risk_header.setStyleSheet("background: #1E293B; border-radius: 15px; border: 1px solid #334155;")
        risk_lay = QHBoxLayout(risk_header)
        
        score_lbl = QLabel(str(real_score))
        score_lbl.setObjectName("RiskCircle"); score_lbl.setFixedSize(140, 140); score_lbl.setAlignment(Qt.AlignCenter)
        
        verdict_lay = QVBoxLayout()
        v_title = QLabel(real_verdict); v_title.setStyleSheet(f"font-size: 36px; font-weight: bold; color: {ACCENT_RISK};")
        v_sub = QLabel(f"Risk Level: {data['ml'].get('risk_level', 'MEDIUM')} | Probability: {data['ml'].get('probability', '0%')}")
        verdict_lay.addWidget(v_title); verdict_lay.addWidget(v_sub)
        
        risk_lay.addWidget(score_lbl); risk_lay.addLayout(verdict_lay); risk_lay.addStretch()
        self.cont_lay.addWidget(risk_header)

        # 2. DYNAMIC STATS GRID
        grid = QGridLayout()
        stats = [
            ("🔑", str(len(data['raw'].get('permissions', []))), "Permissions"),
            ("⚠️", str(data['raw'].get('dangerous_perms_count', 0)), "Dangerous Perms"),
            ("⚙️", str(data['raw'].get('suspicious_apis_count', 0)), "Suspicious APIs"),
            ("🔄", str(len(data['raw'].get('services', []))), "Services"),
            ("📱", str(len(data['raw'].get('activities', []))), "Activities"),
            ("📡", str(len(data['raw'].get('receivers', []))), "Receivers")
        ]
        for i, (icon, val, name) in enumerate(stats):
            card = QFrame(); card.setObjectName("StatCard")
            cl = QVBoxLayout(card); cl.setAlignment(Qt.AlignCenter)
            cl.addWidget(QLabel(icon), alignment=Qt.AlignCenter)
            v = QLabel(val); v.setStyleSheet("font-size: 24px; font-weight: bold;"); cl.addWidget(v, alignment=Qt.AlignCenter)
            cl.addWidget(QLabel(name), alignment=Qt.AlignCenter)
            grid.addWidget(card, i // 3, i % 3)
        self.cont_lay.addLayout(grid)

        # 3. SOCIAL MEDIA & BRANDING (MIDDLE BOTTOM)
        self.cont_lay.addStretch()
        social_lay = QHBoxLayout(); social_lay.setAlignment(Qt.AlignCenter)
        socials = [
            ("LinkedIn", "https://www.linkedin.com/in/amirjawadcysec", "#0077B5"),
            ("Facebook", "https://www.facebook.com/amirjawadcysec", "#1877F2"),
            ("Instagram", "https://www.instagram.com/amirjawadcysec", "#E4405F"),
            ("TikTok", "https://tiktok.com/@amirjawadcysec", "#000000")
        ]
        for name, url, color in socials:
            s_btn = QPushButton(name[0]); s_btn.setFixedSize(45, 45)
            s_btn.setStyleSheet(f"background: {color}; border-radius: 22px; color: white; font-weight: bold;")
            s_btn.clicked.connect(lambda ch, u=url: QDesktopServices.openUrl(QUrl(u)))
            social_lay.addWidget(s_btn)
        self.cont_lay.addLayout(social_lay)
        
        dev_brand = QLabel("Developed by Amir Jawad")
        dev_brand.setStyleSheet("font-size: 16px; font-weight: bold; color: #60A5FA; margin-bottom: 20px;")
        dev_brand.setAlignment(Qt.AlignCenter)
        self.cont_lay.addWidget(dev_brand)

if __name__ == "__main__":
    app = QApplication(sys.argv)
    win = MainWindow(); win.show()
    sys.exit(app.exec_())