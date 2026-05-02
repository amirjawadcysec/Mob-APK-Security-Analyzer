"""
train_model.py - Train ML model on synthetic APK security dataset
Generates labeled data and trains Random Forest classifier
"""

import numpy as np
import pandas as pd
import pickle
import os
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score

# ─── ALL ANDROID PERMISSIONS ────────────────────────────────────────────────
DANGEROUS_PERMISSIONS = [
    "SEND_SMS", "RECEIVE_SMS", "READ_SMS", "WRITE_SMS",
    "CALL_PHONE", "READ_CALL_LOG", "WRITE_CALL_LOG",
    "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS",
    "READ_PHONE_STATE", "PROCESS_OUTGOING_CALLS",
    "CAMERA", "RECORD_AUDIO",
    "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
    "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
    "RECEIVE_BOOT_COMPLETED", "SYSTEM_ALERT_WINDOW",
    "BIND_DEVICE_ADMIN", "INSTALL_PACKAGES", "DELETE_PACKAGES",
    "MOUNT_UNMOUNT_FILESYSTEMS", "CHANGE_WIFI_STATE",
    "INTERNET", "ACCESS_NETWORK_STATE", "ACCESS_WIFI_STATE",
    "BLUETOOTH", "BLUETOOTH_ADMIN", "VIBRATE",
    "WAKE_LOCK", "USE_BIOMETRIC", "USE_FINGERPRINT",
    "FOREGROUND_SERVICE", "REQUEST_INSTALL_PACKAGES",
    "KILL_BACKGROUND_PROCESSES", "RECEIVE_MMS",
    "NFC", "CHANGE_NETWORK_STATE", "DISABLE_KEYGUARD",
    "EXPAND_STATUS_BAR", "PACKAGE_USAGE_STATS",
    "MANAGE_EXTERNAL_STORAGE", "HIDE_OVERLAY_WINDOWS",
]

SAFE_PERMISSIONS = [
    "FLASHLIGHT", "SET_ALARM", "SET_WALLPAPER",
    "CHANGE_AUDIO_SETTINGS", "MODIFY_AUDIO_SETTINGS",
    "READ_SYNC_SETTINGS", "WRITE_SYNC_SETTINGS",
]

SUSPICIOUS_APIS = [
    "Runtime.exec", "ProcessBuilder", "getDeviceId",
    "getSubscriberId", "getImei", "getLine1Number",
    "sendTextMessage", "SmsManager", "TelephonyManager",
    "PackageInstaller", "DevicePolicyManager",
    "AccessibilityService", "KeyEvent", "getPassword",
    "getAccounts", "AccountManager", "ContentResolver",
    "getContacts", "Camera.open", "MediaRecorder",
    "LocationManager", "getLastKnownLocation",
    "Socket", "HttpURLConnection", "OkHttpClient",
    "DexClassLoader", "ClassLoader", "Reflection",
    "Cipher", "SecretKey", "CryptoObject",
    "PowerManager", "WakeLock", "AlarmManager",
    "BroadcastReceiver", "JobScheduler",
]


def generate_synthetic_dataset(n_samples=2000, random_state=42):
    """Generate realistic synthetic APK dataset"""
    np.random.seed(random_state)
    n_benign = n_samples // 2
    n_malicious = n_samples - n_benign

    records = []

    # ── Benign apps ──────────────────────────────────────────────────────────
    for _ in range(n_benign):
        perm_count = np.random.randint(2, 15)
        danger_perm = np.random.randint(0, 5)
        api_count = np.random.randint(5, 40)
        suspicious_api = np.random.randint(0, 3)
        services = np.random.randint(0, 4)
        activities = np.random.randint(1, 10)
        receivers = np.random.randint(0, 3)
        apk_size = np.random.uniform(0.5, 30)
        native_code = np.random.choice([0, 1], p=[0.85, 0.15])
        obfuscated = np.random.choice([0, 1], p=[0.9, 0.1])
        dynamic_code = np.random.choice([0, 1], p=[0.95, 0.05])
        network_calls = np.random.randint(0, 20)
        crypto_usage = np.random.choice([0, 1], p=[0.7, 0.3])
        reflection = np.random.choice([0, 1], p=[0.92, 0.08])
        sms_perm = 0
        call_perm = 0
        location_perm = np.random.choice([0, 1], p=[0.7, 0.3])
        camera_perm = np.random.choice([0, 1], p=[0.8, 0.2])
        contact_perm = np.random.choice([0, 1], p=[0.85, 0.15])
        device_admin = 0
        accessibility = 0
        install_pkg = 0

        records.append({
            'perm_count': perm_count,
            'dangerous_perm_count': danger_perm,
            'api_count': api_count,
            'suspicious_api_count': suspicious_api,
            'services_count': services,
            'activities_count': activities,
            'receivers_count': receivers,
            'apk_size_mb': apk_size,
            'native_code': native_code,
            'obfuscated': obfuscated,
            'dynamic_code_loading': dynamic_code,
            'network_calls': network_calls,
            'crypto_usage': crypto_usage,
            'reflection_usage': reflection,
            'sms_permission': sms_perm,
            'call_permission': call_perm,
            'location_permission': location_perm,
            'camera_permission': camera_perm,
            'contact_permission': contact_perm,
            'device_admin': device_admin,
            'accessibility_service': accessibility,
            'install_packages': install_pkg,
            'label': 0
        })

    # ── Malicious apps ───────────────────────────────────────────────────────
    for _ in range(n_malicious):
        perm_count = np.random.randint(10, 45)
        danger_perm = np.random.randint(5, 20)
        api_count = np.random.randint(20, 100)
        suspicious_api = np.random.randint(5, 30)
        services = np.random.randint(2, 12)
        activities = np.random.randint(1, 6)
        receivers = np.random.randint(2, 10)
        apk_size = np.random.uniform(0.1, 15)
        native_code = np.random.choice([0, 1], p=[0.4, 0.6])
        obfuscated = np.random.choice([0, 1], p=[0.2, 0.8])
        dynamic_code = np.random.choice([0, 1], p=[0.3, 0.7])
        network_calls = np.random.randint(10, 80)
        crypto_usage = np.random.choice([0, 1], p=[0.3, 0.7])
        reflection = np.random.choice([0, 1], p=[0.3, 0.7])
        sms_perm = np.random.choice([0, 1], p=[0.4, 0.6])
        call_perm = np.random.choice([0, 1], p=[0.5, 0.5])
        location_perm = np.random.choice([0, 1], p=[0.3, 0.7])
        camera_perm = np.random.choice([0, 1], p=[0.5, 0.5])
        contact_perm = np.random.choice([0, 1], p=[0.4, 0.6])
        device_admin = np.random.choice([0, 1], p=[0.6, 0.4])
        accessibility = np.random.choice([0, 1], p=[0.6, 0.4])
        install_pkg = np.random.choice([0, 1], p=[0.5, 0.5])

        records.append({
            'perm_count': perm_count,
            'dangerous_perm_count': danger_perm,
            'api_count': api_count,
            'suspicious_api_count': suspicious_api,
            'services_count': services,
            'activities_count': activities,
            'receivers_count': receivers,
            'apk_size_mb': apk_size,
            'native_code': native_code,
            'obfuscated': obfuscated,
            'dynamic_code_loading': dynamic_code,
            'network_calls': network_calls,
            'crypto_usage': crypto_usage,
            'reflection_usage': reflection,
            'sms_permission': sms_perm,
            'call_permission': call_perm,
            'location_permission': location_perm,
            'camera_permission': camera_perm,
            'contact_permission': contact_perm,
            'device_admin': device_admin,
            'accessibility_service': accessibility,
            'install_packages': install_pkg,
            'label': 1
        })

    df = pd.DataFrame(records)
    df = df.sample(frac=1, random_state=random_state).reset_index(drop=True)
    return df


def train_and_save_model(output_dir="models"):
    os.makedirs(output_dir, exist_ok=True)
    print("[*] Generating synthetic dataset...")
    df = generate_synthetic_dataset(n_samples=3000)

    feature_cols = [c for c in df.columns if c != 'label']
    X = df[feature_cols].values
    y = df['label'].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s  = scaler.transform(X_test)

    print("[*] Training Random Forest classifier...")
    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=15,
        min_samples_split=5,
        random_state=42,
        n_jobs=-1
    )
    clf.fit(X_train_s, y_train)
    y_pred = clf.predict(X_test_s)

    acc = accuracy_score(y_test, y_pred)
    print(f"[+] Test Accuracy: {acc:.4f}")
    print(classification_report(y_test, y_pred, target_names=["Benign", "Malicious"]))

    # Save artifacts
    with open(f"{output_dir}/rf_model.pkl", "wb") as f:
        pickle.dump(clf, f)
    with open(f"{output_dir}/scaler.pkl", "wb") as f:
        pickle.dump(scaler, f)
    with open(f"{output_dir}/feature_cols.pkl", "wb") as f:
        pickle.dump(feature_cols, f)

    print(f"[+] Model saved to {output_dir}/")
    return clf, scaler, feature_cols


if __name__ == "__main__":
    train_and_save_model()
