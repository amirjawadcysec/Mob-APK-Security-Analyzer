"""
apk_extractor.py - Extract security-relevant features from APK files
Uses androguard for deep analysis with fallback to zip-based extraction
"""

import os
import re
import zipfile
import struct
import hashlib
from pathlib import Path


# ── Known risky permission sets ─────────────────────────────────────────────
DANGEROUS_PERMISSIONS = {
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_SMS",
    "android.permission.WRITE_SMS",
    "android.permission.CALL_PHONE",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS",
    "android.permission.READ_PHONE_STATE",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.RECEIVE_BOOT_COMPLETED",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.BIND_DEVICE_ADMIN",
    "android.permission.INSTALL_PACKAGES",
    "android.permission.DELETE_PACKAGES",
    "android.permission.PACKAGE_USAGE_STATS",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.INTERNET",
    "android.permission.CHANGE_WIFI_STATE",
}

SUSPICIOUS_API_PATTERNS = [
    "Runtime", "ProcessBuilder", "exec(",
    "getDeviceId", "getSubscriberId", "getImei", "getLine1Number",
    "sendTextMessage", "SmsManager", "TelephonyManager",
    "PackageInstaller", "DevicePolicyManager",
    "AccessibilityService", "getPassword", "getAccounts",
    "AccountManager", "Camera", "MediaRecorder",
    "LocationManager", "getLastKnownLocation",
    "DexClassLoader", "PathClassLoader", "Cipher",
    "SecretKey", "KeyGenerator", "PowerManager",
    "WakeLock", "AlarmManager", "Reflection",
    "getDeclaredMethod", "setAccessible", "invoke(",
    "HttpURLConnection", "OkHttpClient", "Socket(",
    "ServerSocket", "DataOutputStream", "getSystemService",
    "ContentResolver", "Binder", "IInterface",
]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def _parse_manifest_bytes(data: bytes) -> dict:
    """Basic binary XML parser for AndroidManifest.xml (AXML format)."""
    result = {
        "package": "unknown",
        "version_name": "unknown",
        "permissions": [],
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
    }
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception:
        return result

    # Try regex extraction from decoded string
    pkg = re.search(r'package[=\s"]+([a-zA-Z0-9_.]+)', text)
    if pkg:
        result["package"] = pkg.group(1)

    ver = re.search(r'versionName[=\s"]+([0-9a-zA-Z._-]+)', text)
    if ver:
        result["version_name"] = ver.group(1)

    perms = re.findall(r'android\.permission\.([A-Z_]+)', text)
    result["permissions"] = ["android.permission." + p for p in set(perms)]

    return result


def extract_with_androguard(apk_path: str, progress_cb=None) -> dict:
    """Primary extraction using androguard library."""
    from androguard.misc import AnalyzeAPK

    if progress_cb:
        progress_cb("Loading APK with androguard…", 10)

    a, d, dx = AnalyzeAPK(apk_path)

    if progress_cb:
        progress_cb("Extracting permissions and metadata…", 30)

    permissions = list(a.get_permissions() or [])
    declared_perms = list(a.get_declared_permissions() or [])
    activities = list(a.get_activities() or [])
    services = list(a.get_services() or [])
    receivers = list(a.get_receivers() or [])
    providers = list(a.get_providers() or [])
    app_name = a.get_app_name() or a.get_package() or "Unknown"
    package = a.get_package() or "unknown"
    version = a.get_androidversion_name() or "N/A"
    min_sdk = str(a.get_min_sdk_version() or "N/A")
    target_sdk = str(a.get_target_sdk_version() or "N/A")

    if progress_cb:
        progress_cb("Scanning for suspicious API calls…", 50)

    # Collect all method calls via dx
    suspicious_apis_found = []
    all_api_calls = []
    if dx:
        for cls in dx.get_classes():
            cname = cls.name.replace("/", ".").lstrip("L").rstrip(";")
            for meth in cls.get_methods():
                try:
                    mn = meth.name
                    for _, call, _ in meth.get_xref_to():
                        called = f"{call.class_name.replace('/', '.').lstrip('L').rstrip(';')}.{call.name}"
                        all_api_calls.append(called)
                        for pattern in SUSPICIOUS_API_PATTERNS:
                            if pattern.lower() in called.lower():
                                if called not in suspicious_apis_found:
                                    suspicious_apis_found.append(called)
                                break
                except Exception:
                    pass

    if progress_cb:
        progress_cb("Analyzing binary characteristics…", 70)

    # Native code detection
    files_in_apk = list(a.get_files() or [])
    native_code = any(f.endswith(".so") for f in files_in_apk)
    # Obfuscation heuristic: short class names
    class_names = [c.name for c in (dx.get_classes() if dx else [])]
    short_names = sum(1 for cn in class_names if len(cn.strip("L;").split("/")[-1]) <= 2)
    obfuscated = (short_names / max(len(class_names), 1)) > 0.3

    # Dynamic code loading
    dynamic_code = any("DexClassLoader" in api or "PathClassLoader" in api
                        for api in suspicious_apis_found)
    # Reflection
    reflection = any("getDeclaredMethod" in api or "setAccessible" in api
                      for api in suspicious_apis_found)
    # Network
    network_calls = sum(1 for api in suspicious_apis_found
                        if any(k in api for k in ["Http", "Socket", "URL", "Url"]))
    crypto = any("Cipher" in api or "SecretKey" in api or "Crypto" in api
                 for api in suspicious_apis_found)

    # Categorise permissions
    danger_perms = [p for p in permissions if p in DANGEROUS_PERMISSIONS]
    apk_size = os.path.getsize(apk_path) / (1024 * 1024)

    device_admin = any("BIND_DEVICE_ADMIN" in p for p in permissions)
    accessibility = any("BIND_ACCESSIBILITY_SERVICE" in p for p in permissions)
    install_pkg = any("INSTALL_PACKAGES" in p or "REQUEST_INSTALL_PACKAGES" in p
                      for p in permissions)

    return {
        "app_name": app_name,
        "package": package,
        "version": version,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "apk_size_mb": round(apk_size, 2),
        "sha256": sha256_file(apk_path),
        "permissions": permissions,
        "declared_permissions": declared_perms,
        "dangerous_permissions": danger_perms,
        "activities": activities,
        "services": services,
        "receivers": receivers,
        "providers": providers,
        "files_in_apk": files_in_apk[:50],
        "suspicious_apis": suspicious_apis_found[:50],
        "all_api_count": len(set(all_api_calls)),
        "native_code": native_code,
        "obfuscated": obfuscated,
        "dynamic_code_loading": dynamic_code,
        "reflection_usage": reflection,
        "network_calls": network_calls,
        "crypto_usage": crypto,
        "device_admin": device_admin,
        "accessibility_service": accessibility,
        "install_packages": install_pkg,
    }


def extract_with_zipfile(apk_path: str, progress_cb=None) -> dict:
    """Fallback extraction using zipfile + regex parsing."""
    if progress_cb:
        progress_cb("Reading APK structure…", 15)

    result = {
        "app_name": Path(apk_path).stem,
        "package": "unknown",
        "version": "N/A",
        "min_sdk": "N/A",
        "target_sdk": "N/A",
        "apk_size_mb": round(os.path.getsize(apk_path) / (1024 * 1024), 2),
        "sha256": sha256_file(apk_path),
        "permissions": [],
        "declared_permissions": [],
        "dangerous_permissions": [],
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
        "files_in_apk": [],
        "suspicious_apis": [],
        "all_api_count": 0,
        "native_code": False,
        "obfuscated": False,
        "dynamic_code_loading": False,
        "reflection_usage": False,
        "network_calls": 0,
        "crypto_usage": False,
        "device_admin": False,
        "accessibility_service": False,
        "install_packages": False,
    }

    try:
        with zipfile.ZipFile(apk_path, "r") as z:
            names = z.namelist()
            result["files_in_apk"] = names[:50]
            result["native_code"] = any(n.endswith(".so") for n in names)

            if progress_cb:
                progress_cb("Parsing AndroidManifest.xml…", 30)

            if "AndroidManifest.xml" in names:
                raw = z.read("AndroidManifest.xml")
                parsed = _parse_manifest_bytes(raw)
                result["package"] = parsed.get("package", "unknown")
                result["permissions"] = parsed.get("permissions", [])
                result["activities"] = parsed.get("activities", [])
                result["services"] = parsed.get("services", [])
                result["receivers"] = parsed.get("receivers", [])

            if progress_cb:
                progress_cb("Scanning DEX files for suspicious APIs…", 55)

            dex_files = [n for n in names if n.endswith(".dex")]
            suspicious = []
            api_count = 0
            for dex_name in dex_files[:3]:
                try:
                    dex_data = z.read(dex_name)
                    text = dex_data.decode("latin-1", errors="replace")
                    for pattern in SUSPICIOUS_API_PATTERNS:
                        if pattern in text and pattern not in suspicious:
                            suspicious.append(pattern)
                    api_count += text.count("invoke-virtual") + text.count("invoke-static")
                except Exception:
                    pass

            result["suspicious_apis"] = suspicious
            result["all_api_count"] = api_count
            result["dangerous_permissions"] = [
                p for p in result["permissions"] if p in DANGEROUS_PERMISSIONS
            ]
            result["dynamic_code_loading"] = "DexClassLoader" in suspicious
            result["reflection_usage"] = "getDeclaredMethod" in suspicious
            result["network_calls"] = sum(1 for s in suspicious
                                          if any(k in s for k in ["Http", "Socket", "URL"]))
            result["crypto_usage"] = any(k in suspicious for k in ["Cipher", "SecretKey"])
            result["device_admin"] = "BIND_DEVICE_ADMIN" in str(result["permissions"])
            result["accessibility_service"] = "BIND_ACCESSIBILITY_SERVICE" in str(result["permissions"])
            result["install_packages"] = any(
                "INSTALL_PACKAGES" in p or "REQUEST_INSTALL_PACKAGES" in p
                for p in result["permissions"]
            )

    except zipfile.BadZipFile:
        raise ValueError("Invalid or corrupted APK file.")

    return result


def extract_features(apk_path: str, progress_cb=None) -> dict:
    """Main entry: try androguard first, fall back to zip parsing."""
    if not os.path.exists(apk_path):
        raise FileNotFoundError(f"File not found: {apk_path}")
    if os.path.getsize(apk_path) < 100:
        raise ValueError("File is too small to be a valid APK.")

    try:
        return extract_with_androguard(apk_path, progress_cb)
    except ImportError:
        return extract_with_zipfile(apk_path, progress_cb)
    except Exception as e:
        print(f"[!] androguard failed ({e}), falling back to zip parser")
        return extract_with_zipfile(apk_path, progress_cb)


def features_to_vector(raw: dict) -> dict:
    """Convert raw extraction dict to ML-ready numerical features."""
    permissions = raw.get("permissions", [])
    danger_perms = raw.get("dangerous_permissions", [])
    suspicious_apis = raw.get("suspicious_apis", [])

    sms_perm = int(any("SMS" in p for p in permissions))
    call_perm = int(any("CALL" in p for p in permissions))
    location_perm = int(any("LOCATION" in p for p in permissions))
    camera_perm = int(any("CAMERA" in p for p in permissions))
    contact_perm = int(any("CONTACTS" in p for p in permissions))

    return {
        "perm_count": len(permissions),
        "dangerous_perm_count": len(danger_perms),
        "api_count": raw.get("all_api_count", 0),
        "suspicious_api_count": len(suspicious_apis),
        "services_count": len(raw.get("services", [])),
        "activities_count": len(raw.get("activities", [])),
        "receivers_count": len(raw.get("receivers", [])),
        "apk_size_mb": raw.get("apk_size_mb", 0),
        "native_code": int(raw.get("native_code", False)),
        "obfuscated": int(raw.get("obfuscated", False)),
        "dynamic_code_loading": int(raw.get("dynamic_code_loading", False)),
        "network_calls": raw.get("network_calls", 0),
        "crypto_usage": int(raw.get("crypto_usage", False)),
        "reflection_usage": int(raw.get("reflection_usage", False)),
        "sms_permission": sms_perm,
        "call_permission": call_perm,
        "location_permission": location_perm,
        "camera_permission": camera_perm,
        "contact_permission": contact_perm,
        "device_admin": int(raw.get("device_admin", False)),
        "accessibility_service": int(raw.get("accessibility_service", False)),
        "install_packages": int(raw.get("install_packages", False)),
    }
