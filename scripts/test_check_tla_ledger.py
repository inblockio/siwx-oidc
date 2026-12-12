import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "check-tla-ledger.py"
spec = importlib.util.spec_from_file_location("check_tla_ledger", SCRIPT_PATH)
mod = importlib.util.module_from_spec(spec)
assert spec.loader is not None
sys.modules["check_tla_ledger"] = mod
spec.loader.exec_module(mod)


class TestCheckTlaLedger(unittest.TestCase):
    def test_parse_types_tla_extracts_exact_tiers_and_boundary(self) -> None:
        ew, syn, tiers = mod.parse_types_tla(mod.TYPES_TLA)
        self.assertEqual(ew, "v1.12.35")
        self.assertEqual(syn, "v1.165.0")
        self.assertEqual(len(tiers["OWNED"]), 39)
        self.assertEqual(len(tiers["OBSERVED"]), 11)
        self.assertEqual(len(tiers["OUT"]), 3)
        self.assertIn("OWNED_AUTH_LINK_REFUSED_DEAD_ACCOUNT", tiers["OWNED"])
        self.assertIn("OWNED_ACCT_PASSKEY_UNIFIED_START", tiers["OWNED"])
        self.assertIn("OWNED_ACCT_DEVICE_VIEW", tiers["OWNED"])
        self.assertIn("OBS_CRYPTO_HALF_RESET_QR_BLOCKED", tiers["OBSERVED"])
        self.assertIn("OUT_PASSKEY_LOST_UNRECOVERABLE", tiers["OUT"])

    def test_parse_markers_extracts_valid_json_lines(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "test.log"
            log.write_text(
                'noise line\n'
                '##STATE## {"state":"OWNED_AUTH_IDLE","suite":"rust:oidc","mode":"asserted"}\n'
                '# \\#\\#STATE\\#\\# {"state":"OWNED_AUTH_WALLET_SIGNED","suite":"js:loginReducer","mode":"asserted"}\n'
                '##STATE## {bad json\n'
                'prefix ##STATE## {"state":"OBS_WIN_BUSY_TIMEOUT_EXIT","suite":"ew:p2","mode":"observed"}\n',
                encoding="utf-8",
            )
            found = mod.parse_markers([str(log)])
            self.assertEqual(
                set(found.keys()),
                {"OWNED_AUTH_IDLE", "OWNED_AUTH_WALLET_SIGNED", "OBS_WIN_BUSY_TIMEOUT_EXIT"},
            )
            self.assertEqual(found["OWNED_AUTH_IDLE"][0]["mode"], "asserted")
            self.assertEqual(found["OWNED_AUTH_WALLET_SIGNED"][0]["suite"], "js:loginReducer")
            self.assertEqual(found["OBS_WIN_BUSY_TIMEOUT_EXIT"][0]["mode"], "observed")

    def test_all_out_states_have_approved_accepted_gaps(self) -> None:
        _, _, tiers = mod.parse_types_tla(mod.TYPES_TLA)
        gaps = json.loads(mod.ACCEPTED_GAPS_JSON.read_text(encoding="utf-8"))["accepted_gaps"]
        for sid in tiers["OUT"]:
            self.assertIn(sid, gaps)
            self.assertTrue(gaps[sid]["owner"])
            self.assertTrue(gaps[sid]["runbook"])

    def test_observed_evidence_invalidated_when_boundary_tag_changes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ev_path = Path(td) / "observed_evidence.json"
            mod.write_observed_evidence(
                ev_path,
                "v1.12.35",
                "v1.165.0",
                ["OBS_CRYPTO_CONSISTENT", "OBS_WIN_BUSY_TIMEOUT_EXIT"],
                {
                    "OBS_CRYPTO_CONSISTENT": [{"state": "OBS_CRYPTO_CONSISTENT", "suite": "ew:pr133", "mode": "asserted"}],
                    "OBS_WIN_BUSY_TIMEOUT_EXIT": [{"state": "OBS_WIN_BUSY_TIMEOUT_EXIT", "suite": "ew:p2", "mode": "observed"}],
                },
            )
            matching = mod.load_observed_evidence(ev_path, "v1.12.35", "v1.165.0")
            self.assertEqual(set(matching.keys()), {"OBS_CRYPTO_CONSISTENT"})
            self.assertEqual(matching["OBS_CRYPTO_CONSISTENT"][0]["suite"], "ew:pr133")
            # Changing Element Web or Synapse tag must invalidate cached OBSERVED evidence.
            self.assertEqual(mod.load_observed_evidence(ev_path, "v1.12.36", "v1.165.0"), {})
            self.assertEqual(mod.load_observed_evidence(ev_path, "v1.12.35", "v1.166.0"), {})

    def test_parse_tlc_specte_flags_handles_v174_and_v180(self) -> None:
        self.assertEqual(
            mod.parse_tlc_specte_flags("TLC [-cleanup] [-generateSpecTE] [-metadir path]"),
            (False, False),
        )
        self.assertEqual(
            mod.parse_tlc_specte_flags(
                "TLC [-cleanup] [-noGenerateSpecTE] [-teSpecOutDir path] [-metadir path]"
            ),
            (True, True),
        )


if __name__ == "__main__":
    unittest.main()
