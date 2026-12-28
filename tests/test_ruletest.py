"""Automated unit and integration tests for DetectionBlind."""
import base64
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import ruletest
import variants as vmod

ZIRCOLITE_DIR = ROOT / "Zircolite"
SIGMA_PROC_DIR = ROOT / "sigma/rules/windows/process_creation"
FIXED_DIR = ROOT / "rules/fixed"


class TestVariantsAndEvents(unittest.TestCase):
    def test_payload_decodes_to_harmless_command(self):
        decoded = base64.b64decode(vmod.PAYLOAD).decode("utf-16le")
        self.assertEqual(decoded, "$a='ruletest-ok';Write-Output $a")
        self.assertTrue(vmod.PAYLOAD.startswith("JAB"))

    def test_variant_and_normal_counts(self):
        attacks = vmod.variants()
        self.assertEqual(len(attacks), 19)
        self.assertEqual(len(vmod.NORMAL), 16)

    def test_variants_json_matches_python_source(self):
        exported = json.loads((ROOT / "variants.json").read_text(encoding="utf-8"))
        expected = [
            {"name": name, "args": args, "renamed": renamed}
            for name, (args, renamed) in vmod.variants().items()
        ]
        self.assertEqual(exported, expected)

    def test_event_builder_formats_sysmon_event(self):
        ev = ruletest.event("enc", ruletest.EXE, "-enc JAB...")
        self.assertEqual(ev["EventID"], 1)
        self.assertEqual(ev["Image"], ruletest.EXE)
        self.assertEqual(ev["CommandLine"], f'"{ruletest.EXE}" -enc JAB...')


@unittest.skipUnless(
    (ZIRCOLITE_DIR / "zircolite.py").exists() and SIGMA_PROC_DIR.exists(),
    "Run setup.sh first to clone Zircolite and sigma",
)
class TestZircoliteRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.attacks = vmod.variants()
        cls.attack_events = [
            ruletest.event(name, ruletest.RENAMED if renamed else ruletest.EXE, args)
            for name, (args, renamed) in cls.attacks.items()
        ]
        cls.normal_events = []
        for i, args in enumerate(vmod.NORMAL):
            ev = ruletest.event("", ruletest.EXE, args)
            ev["case"] = f"normal-{i}"
            cls.normal_events.append(ev)
        cls.all_events = cls.attack_events + cls.normal_events

    def _eval_rule(self, rule_path: Path):
        hits = ruletest.matched(rule_path.resolve(), self.all_events, str(ZIRCOLITE_DIR))
        missed = [n for n in self.attacks if n not in hits]
        false_alarms = [e["case"] for e in self.normal_events if e["case"] in hits]
        return missed, false_alarms

    def test_fixed_rules_catch_all_variants_without_false_alarms(self):
        for name in ("base64_encoded_cmd", "base64_encoded_cmd_patterns", "encode"):
            with self.subTest(rule=name):
                missed, false_alarms = self._eval_rule(FIXED_DIR / f"{name}.yml")
                self.assertEqual(missed, [])
                self.assertEqual(false_alarms, [])

    def test_upstream_rules_reproduce_expected_misses(self):
        expected_miss_counts = {
            "base64_encoded_cmd": 7,
            "base64_encoded_cmd_patterns": 7,
            "encode": 6,
        }
        for name, expected_count in expected_miss_counts.items():
            with self.subTest(rule=name):
                rule_path = SIGMA_PROC_DIR / f"proc_creation_win_powershell_{name}.yml"
                missed, false_alarms = self._eval_rule(rule_path)
                self.assertEqual(len(missed), expected_count)
                self.assertEqual(false_alarms, [])


if __name__ == "__main__":
    unittest.main()
