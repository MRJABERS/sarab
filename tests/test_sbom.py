"""The list of everything inside the Windows app."""
import json
import re
import sys
import unittest
from importlib.metadata import version
from pathlib import Path
from unittest import mock

from sarab import __version__

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import sbom  # noqa: E402

PACKAGES = [n for n in sbom.tree("sarab") if n != "sarab"]


class PartsTests(unittest.TestCase):
    def setUp(self):
        """The app is built from the locked versions, but these tests also run with newer ones."""
        patch = mock.patch.object(sbom, "locked", lambda: {n: version(n) for n in [*PACKAGES, "packaging"]})
        patch.start()
        self.addCleanup(patch.stop)

    def test_every_package_is_in_it_once_with_its_version(self):
        doc = sbom.build("packaging")
        parts = {c["name"]: c["version"] for c in doc["components"]}
        self.assertEqual(len(parts), len(doc["components"]))
        self.assertEqual(set(parts), {*PACKAGES, "packaging", "python"})
        self.assertTrue({"pysigma", "pyyaml", "python-bidi", "evtx"} <= set(parts))
        self.assertEqual(doc["metadata"]["component"]["version"], __version__)
        self.assertRegex(doc["serialNumber"], r"^urn:uuid:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
        for part in doc["components"]:
            self.assertTrue(part.get("licenses"), part["name"])

    def test_every_reference_leads_somewhere(self):
        doc = sbom.build("packaging")
        known = {c["bom-ref"] for c in doc["components"]} | {doc["metadata"]["component"]["bom-ref"]}
        for one in doc["dependencies"]:
            self.assertLessEqual({one["ref"], *one["dependsOn"]}, known)

    def test_same_again_and_nothing_about_this_computer(self):
        text = json.dumps(sbom.build("packaging"))
        self.assertEqual(json.dumps(sbom.build("packaging")), text)
        self.assertFalse(re.search(r"[A-Z]:\\|/home/|/Users/|timestamp", text))

    def test_stops_when_a_package_is_not_the_locked_one(self):
        with mock.patch.object(sbom, "locked", lambda: {n: "0.0.1" for n in PACKAGES}), \
                self.assertRaisesRegex(SystemExit, "is not the locked"):
            sbom.build("packaging")

    def test_the_lock_files_have_every_part(self):
        mock.patch.stopall()
        self.assertLessEqual({"pyinstaller", *PACKAGES}, set(sbom.locked()))


if __name__ == "__main__":
    unittest.main()
