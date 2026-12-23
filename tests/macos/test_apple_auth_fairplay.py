#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Static checks for the iOS FairPlay/Store compatibility addon."""
from __future__ import annotations

from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
PATCH = ROOT / "profiles/os/macos-27.3-26C5035r/patches/xnu-12377/owner-compat-inject.patch"
BUILD = ROOT / "scripts/apple-auth-compat/build.py"
STORE = ROOT / "scripts/apple-auth-compat/fairplay/inject_store26.m"


class AppleAuthFairPlayTests(unittest.TestCase):
    def test_kernel_patch_loads_fairplay_dylibs(self):
        text = PATCH.read_text()
        self.assertIn('"ios-fairplay-compat"', text)
        self.assertIn("libunixnu_fairplay_fp.dylib", text)
        self.assertIn("libunixnu_fairplay_store.dylib", text)
        for name in (
            "com.apple.installd",
            "com.apple.installcoordinationd",
            "com.apple.fileproviderd",
            "com.apple.MobileInstallationHelperService",
            "com.apple.AppStore",
            "com.apple.appstored",
        ):
            self.assertIn(name, text)

    def test_store_uses_unixnu_auth_paths(self):
        text = STORE.read_text()
        self.assertIn('../anisetted/unixnu_anisette_util.h', text)
        self.assertIn("RW_ANISETTE_URL_PATH", text)
        self.assertIn("disable_auth_compat", text)
        self.assertNotIn("/private/var/hakios_sapd", text)

    def test_build_emits_both_fairplay_libraries(self):
        text = BUILD.read_text()
        self.assertIn("libunixnu_fairplay_fp.dylib", text)
        self.assertIn("libunixnu_fairplay_store.dylib", text)
        self.assertIn("org.unixnu.fairplay-fp", text)
        self.assertIn("org.unixnu.fairplay-store", text)


if __name__ == "__main__":
    unittest.main()
