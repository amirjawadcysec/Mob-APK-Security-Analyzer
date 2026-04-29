#!/usr/bin/env python3
"""
run.py - Launcher for APK Security Tester
Trains model if needed, creates demo APKs, then launches GUI
"""

import os
import sys

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)


def check_dependencies():
    missing = []
    for pkg in ["PyQt5", "sklearn", "androguard", "matplotlib", "numpy", "pandas"]:
        try:
            __import__(pkg if pkg != "sklearn" else "sklearn")
        except ImportError:
            missing.append(pkg)
    return missing


def main():
    print("=" * 55)
    print("  APK Security Tester · ML-Powered")
    print("=" * 55)

    missing = check_dependencies()
    if missing:
        print(f"[!] Missing packages: {', '.join(missing)}")
        print("Install with: pip install " + " ".join(missing))
        sys.exit(1)

    # Train model if needed
    model_path = os.path.join(BASE, "models", "rf_model.pkl")
    if not os.path.exists(model_path):
        print("[*] Training ML model (one-time setup)…")
        import train_model
        train_model.train_and_save_model(os.path.join(BASE, "models"))
    else:
        print("[+] ML model already trained")

    # Create demo APKs
    demo_dir = os.path.join(BASE, "demo_apks")
    if not os.path.exists(demo_dir):
        print("[*] Creating demo APK files…")
        import create_demo_apk
        os.makedirs(demo_dir, exist_ok=True)
        create_demo_apk.create_demo_apk(
            os.path.join(demo_dir, "clean_demo.apk"), suspicious=False)
        create_demo_apk.create_demo_apk(
            os.path.join(demo_dir, "suspicious_demo.apk"), suspicious=True)

    print("[+] Launching GUI…\n")
    from main_gui import main as gui_main
    gui_main()


if __name__ == "__main__":
    main()
