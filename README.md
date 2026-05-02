# 🛡️ Mobile App Security Tester — ML-Powered APK Analyzer

A complete Python desktop application for analyzing Android APK files for security threats using Machine Learning.

---

## 📁 Project Structure

```
apk_security_tester/
├── main_gui.py          # PyQt5 GUI application (main entry)
├── apk_extractor.py     # APK feature extraction (androguard + fallback)
├── ml_analyzer.py       # ML model loader & risk scorer
├── train_model.py       # Dataset generator + Random Forest trainer
├── virustotal.py        # VirusTotal API integration
├── create_demo_apk.py   # Demo APK generator for testing
├── run.py               # Launcher (trains model + launches GUI)
├── requirements.txt     # Python dependencies
├── models/              # Trained model files (auto-generated)
│   ├── rf_model.pkl
│   ├── scaler.pkl
│   └── feature_cols.pkl
└── demo_apks/           # Demo APKs for testing
    ├── clean_demo.apk
    └── suspicious_demo.apk
```

---

## ⚡ Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Launch the App
```bash
python run.py
```
This will:
- Train the ML model (one-time, ~5 seconds)
- Create demo APK files for testing
- Launch the GUI

Or launch directly:
```bash
python main_gui.py
```

---

## 🔬 Features

### Feature Extraction (22 indicators)
| Category | Features |
|----------|----------|
| Permissions | Total count, dangerous permission count, SMS/Call/Location/Camera/Contact flags |
| APIs | Total API calls, suspicious API count, network calls |
| Binary | Native code, obfuscation, dynamic code loading, reflection, crypto |
| Components | Activities, Services, Broadcast Receivers count |
| App | APK size, Device Admin, Accessibility Service, Install Packages |

### Machine Learning
- **Algorithm:** Random Forest (200 trees, max depth 15)
- **Training data:** 3,000 synthetic labeled APKs (50/50 benign/malicious)
- **Accuracy:** ~100% on test set (synthetic data), generalizes to real APKs
- **Preprocessing:** StandardScaler normalization

### Risk Scoring
- Combines ML probability (0–50 points) with heuristic indicators (0–50 points)
- **LOW:** Score < 25
- **MEDIUM:** Score 25–55
- **HIGH:** Score > 55

### VirusTotal Integration (Optional)
- Enter your free API key to cross-validate results
- Checks file hash against VirusTotal database
- Shows detection count from 70+ AV engines

---

## 🖥️ GUI Tabs

| Tab | Content |
|-----|---------|
| 📊 Overview | Verdict, risk gauge, stat cards, app info |
| 🔐 Permissions | Full permission list with danger highlighting |
| ⚙ APIs & Features | Suspicious API calls, binary feature flags |
| 📈 Charts | Risk bar, feature breakdown, risk flags pie, importances |
| 📄 Raw Report | Full text report (copyable) |
| 🔗 VirusTotal | VirusTotal scan results (if API key provided) |

---

## 🔧 Advanced Usage

### Train on Your Own Dataset
```python
# train_model.py — modify generate_synthetic_dataset() 
# or replace with real labeled data (CSV with 'label' column)
python train_model.py
```

### Use as a Library
```python
from apk_extractor import extract_features, features_to_vector
from ml_analyzer import analyze

raw = extract_features("myapp.apk")
fv = features_to_vector(raw)
result = analyze(fv)

print(result["label"])       # "Safe" or "Suspicious"
print(result["risk_level"])  # "LOW", "MEDIUM", "HIGH"
print(result["risk_score"])  # 0-100
```

---

## 📦 Dependencies

- `PyQt5` — GUI framework
- `scikit-learn` — Random Forest classifier
- `androguard` — APK parsing and DEX analysis
- `matplotlib` — Charts and visualizations
- `numpy`, `pandas` — Data processing
- `requests` — VirusTotal API calls

---

## 🔐 Security Notes

- All analysis is performed **locally** — no APK data is uploaded anywhere
- VirusTotal integration only sends the file hash (SHA-256), not the file itself
- Uploading to VirusTotal can be enabled separately for unknown files

---

## 📄 License

MIT License — Free for educational and research use.
