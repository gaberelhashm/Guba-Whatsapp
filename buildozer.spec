[app]
title = GUBA WhatsApp Guard
package.name = whatsguard
package.domain = org.guba
source.dir = .
source.include_exts = py
source.exclude_dirs = .github, bin, .buildozer
version = 1.0
requirements = python3,kivy==2.2.1,requests,certifi,urllib3,idna,charset-normalizer,openssl,cryptography
orientation = portrait
fullscreen = 0

# Pin python-for-android to a release that uses Python 3.11 (the newest master uses Python 3.14, which breaks Kivy).
p4a.branch = v2024.01.21

android.permissions = INTERNET,READ_EXTERNAL_STORAGE,WRITE_EXTERNAL_STORAGE,READ_MEDIA_IMAGES,ACCESS_MEDIA_LOCATION,MANAGE_EXTERNAL_STORAGE,QUERY_ALL_PACKAGES,POST_NOTIFICATIONS,FOREGROUND_SERVICE,REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,WAKE_LOCK
android.api = 33
android.minapi = 24
android.ndk = 25b
android.archs = arm64-v8a
android.accept_sdk_license = True
android.allow_backup = False

services = waguard:waservice.py:foreground:sticky
android.add_src = java
android.manifest.intent_filters = wa_share.xml
p4a.source_dir = p4a-src

[buildozer]
log_level = 2
warn_on_root = 1
