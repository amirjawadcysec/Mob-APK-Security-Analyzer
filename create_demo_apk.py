"""
create_demo_apk.py - Generate a synthetic APK-like zip for demo/testing
"""

import zipfile
import os
import struct
import random

MANIFEST_TEMPLATE = b"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.demo.sampleapp"
    android:versionCode="1"
    android:versionName="1.0">

    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
    <uses-permission android:name="android.permission.READ_EXTERNAL_STORAGE" />
    <uses-permission android:name="android.permission.CAMERA" />
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />

    <application android:label="Demo App" android:icon="@mipmap/ic_launcher">
        <activity android:name=".MainActivity">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <service android:name=".BackgroundService" />
        <receiver android:name=".BootReceiver">
            <intent-filter>
                <action android:name="android.intent.action.BOOT_COMPLETED" />
            </intent-filter>
        </receiver>
    </application>
</manifest>
"""

SUSPICIOUS_DEX_CONTENT = b"""
classes: com/demo/sampleapp/MainActivity
classes: com/demo/sampleapp/NetworkHelper
methods: Runtime.exec getDeviceId getSubscriberId
apis: TelephonyManager SmsManager Camera LocationManager
calls: HttpURLConnection DexClassLoader getDeclaredMethod
strings: invoke-virtual invoke-static DexClassLoader
android.permission.SEND_SMS android.permission.RECORD_AUDIO
android.permission.READ_CONTACTS android.permission.WRITE_CONTACTS
DevicePolicyManager AccessibilityService SecretKey Cipher
"""


def create_demo_apk(output_path: str, suspicious: bool = False):
    """Create a minimal APK-like zip file for testing."""
    with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as z:
        # AndroidManifest.xml (as text for zip-based parser)
        manifest = MANIFEST_TEMPLATE
        if suspicious:
            manifest += b"""
    <uses-permission android:name="android.permission.SEND_SMS" />
    <uses-permission android:name="android.permission.READ_SMS" />
    <uses-permission android:name="android.permission.CALL_PHONE" />
    <uses-permission android:name="android.permission.RECORD_AUDIO" />
    <uses-permission android:name="android.permission.READ_CONTACTS" />
    <uses-permission android:name="android.permission.WRITE_CONTACTS" />
    <uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED" />
    <uses-permission android:name="android.permission.BIND_DEVICE_ADMIN" />
    <uses-permission android:name="android.permission.INSTALL_PACKAGES" />
"""
        z.writestr("AndroidManifest.xml", manifest)

        # Fake DEX file
        dex_content = SUSPICIOUS_DEX_CONTENT if suspicious else b"classes: com.demo.sampleapp.MainActivity"
        z.writestr("classes.dex", b"dex\n035\x00" + dex_content)

        # Resources
        z.writestr("res/layout/activity_main.xml", b"<LinearLayout/>")
        z.writestr("resources.arsc", b"\x00" * 128)
        z.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")
        z.writestr("META-INF/CERT.RSA", b"\x00" * 64)
        z.writestr("META-INF/CERT.SF", b"SHA-256-Digest-Manifest: abc123\n")

        # Assets
        z.writestr("assets/config.json", b'{"version": "1.0", "debug": false}')

        # Native lib if suspicious
        if suspicious:
            z.writestr("lib/armeabi-v7a/libnative.so", b"\x7fELF" + b"\x00" * 64)

    print(f"[+] Demo APK created: {output_path} ({'suspicious' if suspicious else 'clean'})")


if __name__ == "__main__":
    os.makedirs("demo_apks", exist_ok=True)
    create_demo_apk("demo_apks/clean_demo.apk", suspicious=False)
    create_demo_apk("demo_apks/suspicious_demo.apk", suspicious=True)
    print("\nDemo APKs created in demo_apks/ directory")
    print("Use these to test the analyzer GUI")
