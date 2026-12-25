#!/usr/bin/env python3
"""
Verify the siwx-oidc TLA+ state machine models with TLC and generate/check the
canonical state coverage ledger (`docs/state-machine/STATE-LEDGER.md`).

Usage:
  python3 scripts/check-tla-ledger.py [--tla-jar PATH] [--markers GLOB ...]
                                      [--write-ledger] [--check-clean]
                                      [--enforce-owned] [--enforce-observed]

Exit codes:
  0  All positive TLC models passed, all legacy bug-repro models failed on their
     expected invariants, and requested ledger/coverage gates passed.
  1  Any model check, negative control, SHA-256 pin, or coverage gate failed.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

PINNED_TLA_VERSION = "v1.7.4"
PINNED_TLA_SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"

REPO_ROOT = Path(__file__).resolve().parent.parent
TLA_DIR = REPO_ROOT / "spec" / "tla"
TYPES_TLA = TLA_DIR / "Types.tla"
ACCEPTED_GAPS_JSON = TLA_DIR / "accepted_gaps.json"
OBSERVED_EVIDENCE_JSON = TLA_DIR / "observed_evidence.json"
LEDGER_PATH = REPO_ROOT / "docs" / "state-machine" / "STATE-LEDGER.md"

POSITIVE_MODELS: List[Tuple[str, str, str]] = [
    ("AuthIdentity.tla", "MC_AuthIdentity.cfg", "SM1+SM2 Auth, passkeys, linking & /account"),
    ("GrantDevice.tla", "MC_GrantDevice.cfg", "SM4 OAuth code, Lua grant rotation & SS4 device lifecycle"),
    ("CryptoResetQR.tla", "MC_CryptoResetQR.cfg", "SM3+SM5 Cross-signing, 4S tombstone, reset & QR linking"),
    ("ClientWindow.tla", "MC_ClientWindow.cfg", "SM6 Client modal stack, popup, OS overlays & busy timeout"),
    ("SessionDetails.tla", "MC_SessionDetails.cfg", "SM7 /account session details, dual-RP passkey re-auth & navigation"),
    ("SystemFlow.tla", "SystemFlow.cfg", "End-to-end synchronized composition & AlwaysRecoverable"),
]

# Negative controls: each MUST FAIL in TLC with the named invariant violation.
NEGATIVE_CONTROLS: List[Tuple[str, str, List[str], str]] = [
    (
        "AuthIdentity.tla",
        "Legacy_DeadAccountLink.cfg",
        ["NoLinkToDeadAccount"],
        "Reproduces 2026-08-02 passkey link to deactivated/erased account",
    ),
    (
        "GrantDevice.tla",
        "Legacy_LiveNoDev.cfg",
        ["NoGrantWithoutDevice"],
        "Reproduces OS.live-nodev warn-only upsert_device failure",
    ),
    (
        "CryptoResetQR.tla",
        "Legacy_HalfReset.cfg",
        ["CryptoInvariants", "NoHalfResetSilentSuccess", "NoQrOfferedWhenHalfReset", "TombstoneNeverCountsAs4S", "NoDestructiveOnIndeterminate"],
        "Reproduces 2026-12-01 half-reset silent success / QR orphan / U3' / tombstone bugs",
    ),
    (
        "ClientWindow.tla",
        "Legacy_WindowWedge.cfg",
        ["WindowInvariants", "SingleModalMutex", "TopControlUnoccluded", "NoWedgedBusy"],
        "Reproduces stacked-modal occlusion and Phase.Busy timeout wedge",
    ),
    (
        "SessionDetails.tla",
        "Legacy_AccountWrongRpId.cfg",
        ["UnifiedKeyReachableInTwoRp"],
        "Reproduces 5bb8957 /account host-RP passkey locking out UnifiedOnly keys",
    ),
    (
        "SessionDetails.tla",
        "Legacy_AccountPrunesUnifiedRp.cfg",
        ["NoSignalUnknownOnUnifiedRp"],
        "Reproduces unguarded signalUnknownCredential pruning Unified RP keys",
    ),
    (
        "SystemFlow.tla",
        "SystemFlow_LegacyBugRepro.cfg",
        ["CrossLayerShellConsistent", "CrossLayerNoOrphanQr"],
        "Reproduces cross-layer half-reset escape into shell & orphan QR device",
    ),
]


# Reachability proofs (LegacyMode = FALSE): each MUST FAIL in TLC on the negated
# reachability invariant, witnessing a concrete trace to the target state.
REACHABILITY_PROOFS: List[Tuple[str, str, List[str], str]] = [
    (
        "SessionDetails.tla",
        "Reach_TwoRpUnified1Tap.cfg",
        ["NotTwoRpUnified1TapAuthed"],
        "1-tap TwoRp + UnifiedOnly reaches Authed & DeviceView",
    ),
    (
        "SessionDetails.tla",
        "Reach_TwoRpUnified2Tap.cfg",
        ["NotTwoRpUnified2TapAuthed"],
        "2-tap TwoRp + UnifiedOnly (NeedSecondAssertion -> UserClick -> Authed) reaches DeviceView",
    ),
]


# Deleting a meeting (MeetingDelete.tla). Not part of the login state ledger, so
# these run after it, one at a time, with a time budget of their own.
# (module, config, violated invariant; None = must pass, description)
DELETE_MODELS: List[Tuple[str, str, Optional[str], str]] = [
    ("MeetingDelete.tla", "MC_MeetingDelete.cfg", None, "safety"),
    ("MeetingDelete.tla", "MC_MeetingDeleteLive.cfg", None, "liveness"),
    ("MeetingDelete.tla", "Legacy_DeletePurgeOccupied.cfg", "NoPurgeWhileIn", "no rule 3"),
    ("MeetingDelete.tla", "Legacy_DeletePurgeEarly.cfg", "NoPurgeWhileIn", "no rule 4"),
    ("MeetingDelete.tla", "Legacy_DeleteJobOverwritten.cfg", "OneLiveJob", "job written over another"),
    ("MeetingDelete.tla", "Legacy_DeleteRefusedAfterAsked.cfg", "RefusedNeverCalled", "refused after leave_asked"),
    ("MeetingDelete.tla", "Legacy_DeleteJobExpires.cfg", "PromiseKept", "unfinished job expires"),
]
DELETE_BUDGET_S = 90.0


@dataclass
class TlcResult:
    module: str
    cfg: str
    description: str
    returncode: int
    elapsed_s: float
    states_generated: Optional[int]
    distinct_states: Optional[int]
    violated_invariant: Optional[str]
    output: str


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve_tla_jar(explicit: Optional[str]) -> Path:
    candidates: List[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    env_jar = os.environ.get("TLA2TOOLS_JAR")
    if env_jar:
        candidates.append(Path(env_jar))
    candidates.extend(
        [
            Path.home() / ".cache" / "siwx-login-states" / "tools" / "tla2tools.jar",
            REPO_ROOT / ".cache" / "tla2tools.jar",
        ]
    )
    for c in candidates:
        if c.is_file():
            actual = sha256_file(c)
            if actual != PINNED_TLA_SHA256:
                raise RuntimeError(
                    f"tla2tools.jar SHA-256 mismatch at {c}: got {actual}, expected {PINNED_TLA_SHA256} ({PINNED_TLA_VERSION})"
                )
            return c
    raise RuntimeError(
        f"tla2tools.jar ({PINNED_TLA_VERSION}) not found. Set TLA2TOOLS_JAR or download "
        f"https://github.com/tlaplus/tlaplus/releases/download/{PINNED_TLA_VERSION}/tla2tools.jar "
        f"(sha256 {PINNED_TLA_SHA256})."
    )


def parse_types_tla(path: Path) -> Tuple[str, str, Dict[str, List[str]]]:
    text = path.read_text(encoding="utf-8")
    ew_m = re.search(r'ELEMENT_WEB_TAG\s*==\s*"([^"]+)"', text)
    syn_m = re.search(r'SYNAPSE_TAG\s*==\s*"([^"]+)"', text)
    if not ew_m or not syn_m:
        raise RuntimeError(f"Missing ELEMENT_WEB_TAG or SYNAPSE_TAG in {path}")

    def extract_set(name: str) -> List[str]:
        m = re.search(rf"{name}\s*==\s*\{{(.*?)\}}", text, re.DOTALL)
        if not m:
            raise RuntimeError(f"Missing set {name} in {path}")
        return re.findall(r'"([A-Z0-9_]+)"', m.group(1))

    tiers = {
        "OWNED": extract_set("OwnedStateIds"),
        "OBSERVED": extract_set("ObservedStateIds"),
        "OUT": extract_set("OutStateIds"),
    }
    all_ids = tiers["OWNED"] + tiers["OBSERVED"] + tiers["OUT"]
    if len(all_ids) != len(set(all_ids)):
        raise RuntimeError(f"Duplicate canonical state ID in {path}")
    return ew_m.group(1), syn_m.group(1), tiers


def make_work_root() -> Path:
    base = os.environ.get("RUNNER_TEMP") or str(Path.home() / ".cache" / "siwx-login-states" / "tlc-work")
    p = Path(base)
    p.mkdir(parents=True, exist_ok=True)
    return p


def parse_tlc_specte_flags(help_text: str) -> Tuple[bool, bool]:
    return ("-noGenerateSpecTE" in help_text, "-teSpecOutDir" in help_text)


def detect_tlc_specte_flags(jar: Path) -> Tuple[bool, bool]:
    proc = subprocess.run(
        ["java", "-cp", str(jar), "tlc2.TLC", "-h"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=30,
    )
    return parse_tlc_specte_flags(proc.stdout)


def run_tlc(
    jar: Path,
    module: str,
    cfg: str,
    description: str,
    work_root: Path,
    workers: int = 1,
    specte_flags: Tuple[bool, bool] = (False, False),
) -> TlcResult:
    metadir = Path(tempfile.mkdtemp(prefix="tlc_", dir=work_root))
    t0 = time.monotonic()
    try:
        cmd = [
            "java",
            "-XX:+UseParallelGC",
            f"-Djava.io.tmpdir={metadir}",
            "-Dtlc2.tool.impl.Tool.generateSpecTE=false",
            "-cp",
            str(jar),
            "tlc2.TLC",
            "-workers",
            str(workers),
            "-cleanup",
        ]
        if specte_flags[0]:
            cmd.append("-noGenerateSpecTE")
        if specte_flags[1]:
            cmd.extend(["-teSpecOutDir", str(metadir)])
        cmd.extend([
            "-metadir",
            str(metadir),
            "-config",
            str(TLA_DIR / cfg),
            str(TLA_DIR / module),
        ])
        proc = subprocess.run(
            cmd,
            cwd=str(TLA_DIR),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=60,
        )
        elapsed = time.monotonic() - t0
        out = proc.stdout
        gen_m = re.search(r"(\d+)\s+states generated,\s+(\d+)\s+distinct states found", out)
        inv_m = re.search(r"Error:\s+Invariant\s+([A-Za-z0-9_]+)\s+is violated", out)
        return TlcResult(
            module=module,
            cfg=cfg,
            description=description,
            returncode=proc.returncode,
            elapsed_s=elapsed,
            states_generated=int(gen_m.group(1)) if gen_m else None,
            distinct_states=int(gen_m.group(2)) if gen_m else None,
            violated_invariant=inv_m.group(1) if inv_m else None,
            output=out,
        )
    finally:
        shutil.rmtree(metadir, ignore_errors=True)


def parse_markers(patterns: List[str]) -> Dict[str, List[dict]]:
    found: Dict[str, List[dict]] = {}
    files: List[str] = []
    for pat in patterns:
        matched = sorted(glob.glob(pat, recursive=True))
        if matched:
            files.extend(matched)
        elif os.path.isfile(pat):
            files.append(pat)

    marker_re = re.compile(r"(?:##|\\#\\#)STATE(?:##|\\#\\#)\s*(\{.*\})")
    for fpath in files:
        with open(fpath, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                m = marker_re.search(line)
                if not m:
                    continue
                try:
                    ev = json.loads(m.group(1))
                except json.JSONDecodeError:
                    continue
                sid = ev.get("state")
                if not isinstance(sid, str):
                    continue
                found.setdefault(sid, []).append(ev)
    return found


def load_observed_evidence(path: Path, ew_tag: str, syn_tag: str) -> Dict[str, List[dict]]:
    if not path.is_file():
        return {}
    doc = json.loads(path.read_text(encoding="utf-8"))
    ev_ew = doc.get("element_web_tag")
    ev_syn = doc.get("synapse_tag")
    if ev_ew != ew_tag or ev_syn != syn_tag:
        print(
            f"WARNING: {path} is stale for pinned boundary ({ev_ew}/{ev_syn} != {ew_tag}/{syn_tag}); "
            "ignoring stored OBSERVED markers until re-certified.",
            file=sys.stderr,
        )
        return {}
    out: Dict[str, List[dict]] = {}
    for sid, suites in sorted((doc.get("observed") or {}).items()):
        for suite in suites:
            out.setdefault(sid, []).append({"state": sid, "suite": suite, "mode": "asserted"})
    return out


def merge_markers(base: Dict[str, List[dict]], extra: Dict[str, List[dict]]) -> Dict[str, List[dict]]:
    merged: Dict[str, List[dict]] = {k: list(v) for k, v in base.items()}
    for sid, evs in extra.items():
        merged.setdefault(sid, []).extend(evs)
    return merged


def write_observed_evidence(
    path: Path, ew_tag: str, syn_tag: str, observed_ids: List[str], markers: Dict[str, List[dict]]
) -> None:
    observed_map: Dict[str, List[str]] = {}
    for sid in observed_ids:
        suites = sorted(
            {str(e.get("suite", "unknown")) for e in markers.get(sid, []) if e.get("mode") == "asserted"}
        )
        if suites:
            observed_map[sid] = suites
    payload = {
        "schema_version": 1,
        "element_web_tag": ew_tag,
        "synapse_tag": syn_tag,
        "observed": observed_map,
    }
    path.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def render_ledger(
    ew_tag: str,
    syn_tag: str,
    tiers: Dict[str, List[str]],
    pos_results: List[TlcResult],
    neg_results: List[Tuple[TlcResult, List[str]]],
    reach_results: List[Tuple[TlcResult, List[str]]],
    markers: Dict[str, List[dict]],
    accepted_gaps: Dict[str, dict],
) -> str:
    lines: List[str] = [
        "<!-- DO NOT EDIT: generated by scripts/check-tla-ledger.py from spec/tla/Types.tla -->",
        "# Login, Device-Linking, Reset, and Window-Overlay State Ledger",
        "",
        "Machine-generated proof and test-coverage ledger tying the TLA+ formal specification",
        "(`spec/tla/`) to production verification markers (`##STATE##`).",
        "",
        "## Pinned Verification Boundary",
        "",
        f"- **TLC toolchain:** `tla2tools.jar` `{PINNED_TLA_VERSION}` (`sha256:{PINNED_TLA_SHA256[:16]}...`)",
        f"- **Element Web tag:** `{ew_tag}`",
        f"- **Synapse tag:** `{syn_tag}`",
        f"- **Canonical states:** {sum(len(v) for v in tiers.values())} total "
        f"({len(tiers['OWNED'])} `OWNED`, {len(tiers['OBSERVED'])} `OBSERVED`, {len(tiers['OUT'])} `OUT`)",
        "",
        "## Formal Model Check Results (Positive Models — All Must Pass)",
        "",
        "| Module | Config | Scope | Distinct States | Result |",
        "|---|---|---|---|---|",
    ]
    for r in pos_results:
        ds = str(r.distinct_states) if r.distinct_states is not None else "n/a"
        lines.append(f"| `{r.module}` | `{r.cfg}` | {r.description} | {ds} | PASS |")

    lines.extend(
        [
            "",
            "## Negative-Control Bug Reproductions (Fault-Injected — All Must Fail)",
            "",
            "| Module | Config | Expected Failure | Violated Invariant | Result |",
            "|---|---|---|---|---|",
        ]
    )
    for r, _expected in neg_results:
        inv = r.violated_invariant or "unknown"
        lines.append(
            f"| `{r.module}` | `{r.cfg}` | {r.description} | `{inv}` | PASS (reproduced) |"
        )

    lines.extend(
        [
            "",
            "## Reachability Proofs (LegacyMode = FALSE — Counterexample Proves Reachability)",
            "",
            "| Module | Config | Target State Proven Reachable | Witnessed Negation | Result |",
            "|---|---|---|---|---|",
        ]
    )
    for r, _expected in reach_results:
        inv = r.violated_invariant or "unknown"
        lines.append(
            f"| `{r.module}` | `{r.cfg}` | {r.description} | `{inv}` | PASS (reachable) |"
        )

    def summarize_tier(tier_name: str, ids: List[str]) -> Tuple[int, int]:
        asserted = 0
        for sid in ids:
            evs = markers.get(sid, [])
            if any(e.get("mode") == "asserted" for e in evs):
                asserted += 1
        return asserted, len(ids)

    o_cov, o_tot = summarize_tier("OWNED", tiers["OWNED"])
    b_cov, b_tot = summarize_tier("OBSERVED", tiers["OBSERVED"])
    out_tot = len(tiers["OUT"])

    lines.extend(
        [
            "",
            "## Coverage Summary",
            "",
            f"- **OWNED (`siwx-oidc`):** {o_cov}/{o_tot} states with `mode=\"asserted\"` test markers",
            f"- **OBSERVED (`Element Web` / `Synapse` boundary):** {b_cov}/{b_tot} states with `mode=\"asserted\"` E2E markers",
            f"- **OUT (explicitly accepted gaps):** {out_tot}/{out_tot} documented in `spec/tla/accepted_gaps.json`",
            "",
            "## Canonical State Table",
            "",
            "| State ID | Ownership | Marker Status | Suites / Evidence |",
            "|---|---|---|---|",
        ]
    )

    for tier_name in ("OWNED", "OBSERVED", "OUT"):
        for sid in tiers[tier_name]:
            evs = markers.get(sid, [])
            if tier_name == "OUT":
                gap = accepted_gaps.get(sid, {})
                owner = gap.get("owner", "UNAPPROVED")
                runbook = gap.get("runbook", "-")
                status = "accepted_gap" if gap else "UNAPPROVED_GAP"
                evidence = f"owner: {owner}; runbook: `{runbook}`"
            elif any(e.get("mode") == "asserted" for e in evs):
                suites = sorted({str(e.get("suite", "unknown")) for e in evs if e.get("mode") == "asserted"})
                status = "asserted"
                evidence = ", ".join(f"`{s}`" for s in suites)
            elif evs:
                suites = sorted({str(e.get("suite", "unknown")) for e in evs})
                status = "observed_only"
                evidence = ", ".join(f"`{s}`" for s in suites)
            else:
                status = "unwatched"
                evidence = "pending test instrumentation"
            lines.append(f"| `{sid}` | `{tier_name}` | `{status}` | {evidence} |")

    lines.append("")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Run TLC state-machine checks and verify state ledger.")
    ap.add_argument("--tla-jar", help="Path to pinned tla2tools.jar")
    ap.add_argument("--markers", nargs="*", default=[], help="Log file paths or globs containing ##STATE## markers")
    ap.add_argument("--markers-only", action="store_true", help="Validate ##STATE## markers against Types.tla without running TLC")
    ap.add_argument("--write-observed-evidence", action="store_true", help="Write spec/tla/observed_evidence.json from asserted OBSERVED markers")
    ap.add_argument("--write-ledger", action="store_true", help="Write docs/state-machine/STATE-LEDGER.md")
    ap.add_argument("--check-clean", action="store_true", help="Fail if committed STATE-LEDGER.md differs")
    ap.add_argument("--enforce-owned", action="store_true", help="Fail if any OWNED state lacks an asserted marker")
    ap.add_argument("--enforce-observed", action="store_true", help="Fail if any OBSERVED state lacks an asserted marker")
    args = ap.parse_args()

    try:
        jar = None if args.markers_only else resolve_tla_jar(args.tla_jar)
        ew_tag, syn_tag, tiers = parse_types_tla(TYPES_TLA)
        gaps_doc = json.loads(ACCEPTED_GAPS_JSON.read_text(encoding="utf-8"))
        accepted_gaps: Dict[str, dict] = gaps_doc.get("accepted_gaps", {})
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1

    # Verify every OUT state has an accepted_gaps entry
    missing_out = [sid for sid in tiers["OUT"] if sid not in accepted_gaps]
    if missing_out:
        print(f"ERROR: OUT states missing from accepted_gaps.json: {missing_out}", file=sys.stderr)
        return 1

    pos_results: List[TlcResult] = []
    neg_results: List[Tuple[TlcResult, List[str]]] = []
    reach_results: List[Tuple[TlcResult, List[str]]] = []

    if not args.markers_only:
        assert jar is not None
        work_root = make_work_root()
        specte_flags = detect_tlc_specte_flags(jar)
        total_t0 = time.monotonic()
        failed = False

        max_pool = min(4, max(2, os.cpu_count() or 2))

        def tlc_workers_for(cfg: str) -> int:
            if cfg in ("MC_SessionDetails.cfg", "MC_ClientWindow.cfg"):
                return min(4, max(2, (os.cpu_count() or 2) // 2))
            return 1

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_pool) as pool:
            # Submit heaviest models first so they don't wait behind fast startup-bound jobs,
            # while still collecting and printing results in canonical declaration order.
            indexed_jobs = (
                [("pos", i, m, c, d) for i, (m, c, d) in enumerate(POSITIVE_MODELS)]
                + [("neg", i, m, c, d) for i, (m, c, _e, d) in enumerate(NEGATIVE_CONTROLS)]
                + [("reach", i, m, c, d) for i, (m, c, _e, d) in enumerate(REACHABILITY_PROOFS)]
            )
            indexed_jobs.sort(key=lambda j: 0 if j[3] in ("MC_SessionDetails.cfg", "MC_ClientWindow.cfg") else 1)

            fut_map: Dict[Tuple[str, int], concurrent.futures.Future] = {}
            for kind, idx, module, cfg, desc in indexed_jobs:
                fut_map[(kind, idx)] = pool.submit(
                    run_tlc, jar, module, cfg, desc, work_root, tlc_workers_for(cfg), specte_flags
                )

            pos_futs = [fut_map[("pos", i)] for i in range(len(POSITIVE_MODELS))]
            neg_futs = [
                (fut_map[("neg", i)], expected_invs)
                for i, (_m, _c, expected_invs, _d) in enumerate(NEGATIVE_CONTROLS)
            ]
            reach_futs = [
                (fut_map[("reach", i)], expected_invs)
                for i, (_m, _c, expected_invs, _d) in enumerate(REACHABILITY_PROOFS)
            ]

            print(f"=== TLC Positive Models ({PINNED_TLA_VERSION}) ===")
            for fut in pos_futs:
                res = fut.result()
                pos_results.append(res)
                status = "PASS" if res.returncode == 0 else "FAIL"
                print(
                    f"  [{status}] {res.module} ({res.cfg}): {res.distinct_states} distinct states "
                    f"in {res.elapsed_s:.2f}s"
                )
                if res.returncode != 0:
                    failed = True
                    print(res.output, file=sys.stderr)

            print("=== TLC Negative Controls (fault-injected — must fail) ===")
            for fut, expected_invs in neg_futs:
                res = fut.result()
                neg_results.append((res, expected_invs))
                ok = res.returncode != 0 and (res.violated_invariant in expected_invs)
                status = "PASS (reproduced)" if ok else "FAIL (did not fail as expected)"
                print(
                    f"  [{status}] {res.module} ({res.cfg}): violated={res.violated_invariant} "
                    f"in {res.elapsed_s:.2f}s"
                )
                if not ok:
                    failed = True
                    print(res.output, file=sys.stderr)

            print("=== TLC Reachability Proofs (LegacyMode = FALSE — must witness target) ===")
            for fut, expected_invs in reach_futs:
                res = fut.result()
                reach_results.append((res, expected_invs))
                ok = res.returncode != 0 and (res.violated_invariant in expected_invs)
                status = "PASS (reachable)" if ok else "FAIL (target unreachable)"
                print(
                    f"  [{status}] {res.module} ({res.cfg}): witnessed={res.violated_invariant} "
                    f"in {res.elapsed_s:.2f}s"
                )
                if not ok:
                    failed = True
                    print(res.output, file=sys.stderr)

        total_elapsed = time.monotonic() - total_t0
        print(f"Total TLC wall time: {total_elapsed:.2f}s (budget: 60.0s)")
        if total_elapsed > 60.0:
            print("ERROR: TLC total wall time exceeded 60s CI budget", file=sys.stderr)
            failed = True

        print("=== TLC meeting delete ===")
        delete_t0 = time.monotonic()
        for module, cfg, must_violate, desc in DELETE_MODELS:
            res = run_tlc(jar, module, cfg, desc, work_root, min(4, os.cpu_count() or 2), specte_flags)
            if must_violate is None:
                ok = res.returncode == 0
                detail = f"{res.distinct_states} distinct states"
            else:
                ok = res.returncode != 0 and res.violated_invariant == must_violate
                detail = f"violated={res.violated_invariant}, must be {must_violate}"
            print(f"  [{'PASS' if ok else 'FAIL'}] {cfg}: {detail} in {res.elapsed_s:.2f}s")
            if not ok:
                failed = True
                print(res.output, file=sys.stderr)
        delete_elapsed = time.monotonic() - delete_t0
        print(f"Meeting delete wall time: {delete_elapsed:.2f}s (budget: {DELETE_BUDGET_S:.0f}s)")
        if delete_elapsed > DELETE_BUDGET_S:
            print("ERROR: meeting delete models exceeded their CI budget", file=sys.stderr)
            failed = True

        if failed:
            return 1

    live_markers = parse_markers(args.markers)
    stored_observed = load_observed_evidence(OBSERVED_EVIDENCE_JSON, ew_tag, syn_tag)
    markers = merge_markers(stored_observed, live_markers)
    known = set(tiers["OWNED"] + tiers["OBSERVED"] + tiers["OUT"])
    unknown_markers = sorted(set(markers.keys()) - known)
    if unknown_markers:
        print(f"ERROR: Unknown ##STATE## IDs not in spec/tla/Types.tla: {unknown_markers}", file=sys.stderr)
        return 1

    if args.write_observed_evidence:
        write_observed_evidence(OBSERVED_EVIDENCE_JSON, ew_tag, syn_tag, tiers["OBSERVED"], live_markers)
        print(f"Wrote {OBSERVED_EVIDENCE_JSON}")

    if args.enforce_owned:
        missing_owned = [
            sid
            for sid in tiers["OWNED"]
            if not any(e.get("mode") == "asserted" for e in markers.get(sid, []))
        ]
        if missing_owned:
            print(
                f"ERROR: {len(missing_owned)} OWNED states lack asserted ##STATE## markers: {missing_owned}",
                file=sys.stderr,
            )
            return 1

    if args.enforce_observed:
        missing_obs = [
            sid
            for sid in tiers["OBSERVED"]
            if not any(e.get("mode") == "asserted" for e in markers.get(sid, []))
        ]
        if missing_obs:
            print(
                f"ERROR: {len(missing_obs)} OBSERVED states lack asserted ##STATE## markers: {missing_obs}",
                file=sys.stderr,
            )
            return 1

    if not args.markers_only:
        ledger_md = render_ledger(
            ew_tag, syn_tag, tiers, pos_results, neg_results, reach_results, markers, accepted_gaps
        )
        if args.write_ledger:
            LEDGER_PATH.parent.mkdir(parents=True, exist_ok=True)
            LEDGER_PATH.write_text(ledger_md, encoding="utf-8")
            print(f"Wrote {LEDGER_PATH}")

        if args.check_clean:
            if not LEDGER_PATH.is_file() or LEDGER_PATH.read_text(encoding="utf-8") != ledger_md:
                print(
                    f"ERROR: {LEDGER_PATH} is out of date. Re-run with --write-ledger.",
                    file=sys.stderr,
                )
                return 1
    else:
        o_cov = sum(
            1
            for sid in tiers["OWNED"]
            if any(e.get("mode") == "asserted" for e in markers.get(sid, []))
        )
        b_cov = sum(
            1
            for sid in tiers["OBSERVED"]
            if any(e.get("mode") == "asserted" for e in markers.get(sid, []))
        )
        print(
            f"Markers OK: OWNED={o_cov}/{len(tiers['OWNED'])} asserted, "
            f"OBSERVED={b_cov}/{len(tiers['OBSERVED'])} asserted, "
            f"OUT={len(tiers['OUT'])} accepted"
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
