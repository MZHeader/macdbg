import filecmp
from pathlib import Path
import plistlib
import unittest

from macdbg import __version__


ROOT = Path(__file__).resolve().parents[1]
CONTENTS = ROOT / "macdbg.app" / "Contents"


class AppBundleTests(unittest.TestCase):
    def test_launcher_matches_native_window(self):
        info = plistlib.loads((CONTENTS / "Info.plist").read_bytes())
        self.assertEqual(info["CFBundleShortVersionString"], __version__)
        self.assertEqual(info["CFBundleVersion"], __version__)
        icon = CONTENTS / "Resources" / info["CFBundleIconFile"]
        self.assertTrue(
            filecmp.cmp(icon, ROOT / "GUI/macdbg.icns", shallow=False),
            "Rebuild macdbg.app with GUI/build_app.sh to match the Dock and About icon",
        )
