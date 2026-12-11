#!/usr/bin/env python3
# LAB-ONLY / AUTHORIZED-USE TOOLING -- no signaling traffic is generated
#
# telco-security-notes-poc.py
# Offline interconnect policy audit harness. Implements the three-way diff
# from the telco-security-notes: counterparty inventory vs signaling-firewall
# policy vs observed capture (CSV), then grades the merged picture against a
# compact FS.11-style category model:
#   - peers observed live but absent from the policy            (undocumented trust)
#   - subscriber-affecting opcodes (UpdateLocation, SAI, IDR, ATI) accepted
#     from foreign GTs                                          (home-routing gap)
#   - honey IMSI touch events                                   (zero-FP signal)
# Inputs are CSV fixtures produced by your own authorized capture pipeline.
# Run with --selftest to generate fixtures and validate every rule offline.

import argparse
import csv
import io
import os
import sys

# MAP opCodes and Diameter cmd codes that touch subscriber state
SUSCRIBER_AFFECTING = {
    ("MAP", "2"): "UPDATE_LOCATION",
    ("MAP", "56"): "SEND_AUTHENTICATION_INFO",
    ("MAP", "70"): "PROVIDE_SUBSCRIBER_INFO",
    ("MAP", "61"): "INSERT_SUBSCRIBER_DATA",
    ("DIA", "316"): "IDR_SUBSCRIBER_DATA",
    ("DIA", "318"): "PURGE_UE",
}
TRACING = {("MAP", "74"): "ATI", ("MAP", "75"): "ATI_SUB"}


def load_rows(text):
    return list(csv.DictReader(io.StringIO(text)))


def audit(inventory, policy, capture):
    """Three-way diff. Returns list of dicts: severity, tag, detail."""
    findings = []
    pol_gts = {r["gt"].strip() for r in policy if r.get("gt")}
    inv_gts = {r["gt"].strip() for r in inventory if r.get("gt")}
    live = {r["calling_gt"].strip() for r in capture if r.get("calling_gt")}
    for gt in sorted(live - pol_gts):
        tag = "undocumented-trust"
        if gt in inv_gts:
            tag = "policy-drift"
        findings.append(("HIGH", tag, "GT %s observed live but absent from firewall policy" % gt))
    for r in capture:
        fam = r.get("family", "").upper()
        op = r.get("opcode", "").strip()
        gt = r.get("calling_gt", "").strip()
        opname = SUSCRIBER_AFFECTING.get((fam, op))
        if r.get("imsi_is_honey", "").strip().lower() in ("1", "true", "yes"):
            findings.append(("CRIT", "honey-imsi",
                             "touch on synthetic IMSI %s from GT %s -- zero-FP reconnaissance signal" % (r.get("imsi", "?"), gt)))
        elif opname:
            findings.append(("CRIT", "subscriber-affecting",
                             "%s opCode %s (%s) accepted from foreign GT %s -- home-routing gap" % (fam, op, opname, gt)))
        elif (fam, op) in TRACING:
            findings.append(("CRIT", "tracing-activation",
                             "%s opCode %s (%s) from GT %s -- any ATI cross-border is an incident" % (fam, op, TRACING[(fam, op)], gt)))
    # inventory entries with no observed traffic: stale trust, lower severity
    for gt in sorted(inv_gts - live - pol_gts):
        findings.append(("INFO", "stale-agreement", "counterparty GT %s in inventory, never observed -- confirm agreement status" % gt))
    return findings


FIXTURE_INVENTORY = """gt,operator,agreement_date
88101234,Partner-A,2023-01-15
88105678,Hub-B,2022-06-01
88104444,Partner-C,2021-03-20
"""

FIXTURE_POLICY = """gt,action,category
88101234,allow,clean
"""

FIXTURE_CAPTURE = """calling_gt,family,opcode,imsi,imsi_is_honey
88101234,MAP,70,,
88109999,MAP,2,432110000000001,
88105678,DIA,316,432110000000002,
88101234,MAP,74,,
88105678,MAP,56,999990000000009,1
"""


def selftest(tmpdir):
    for name, data in (("inventory.csv", FIXTURE_INVENTORY), ("policy.csv", FIXTURE_POLICY), ("capture.csv", FIXTURE_CAPTURE)):
        with open(os.path.join(tmpdir, name), "w", newline="") as f:
            f.write(data)
    inv = load_rows(FIXTURE_INVENTORY)
    pol = load_rows(FIXTURE_POLICY)
    cap = load_rows(FIXTURE_CAPTURE)
    f = audit(inv, pol, cap)
    tags = {t for _, t, _ in f}
    assert "subscriber-affecting" in tags, "MAP opCode 2 gap not flagged"
    assert any("IDR" in x for _, t, x in f if t == "subscriber-affecting"), "Diameter IDR gap not flagged"
    assert "tracing-activation" in tags, "ATI not flagged"
    assert "honey-imsi" in tags, "honey IMSI touch not flagged"
    assert "policy-drift" in tags, "Hub-B drift not flagged"
    assert any("88109999" in x and t == "undocumented-trust" for _, t, x in f), "unknown GT not flagged"
    assert "stale-agreement" in tags, "stale agreement not noted"
    print("[selftest] findings:")
    for sev, tag, txt in sorted(f, key=lambda x: ["CRIT", "HIGH", "INFO"].index(x[0])):
        print("  [%s][%s] %s" % (sev, tag, txt))
    print("[selftest] OK -- all interconnect audit rules validated offline")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Offline interconnect three-way diff (lab-only)")
    ap.add_argument("--inventory", help="counterparty inventory CSV (gt,operator,agreement_date)")
    ap.add_argument("--policy", help="firewall policy CSV (gt,action,category)")
    ap.add_argument("--capture", help="observed capture CSV (calling_gt,family,opcode,imsi,imsi_is_honey)")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest(os.path.dirname(os.path.abspath(__file__)) or ".")
        sys.exit(0)
    if not (args.inventory and args.policy and args.capture):
        ap.error("--inventory, --policy and --capture are required (or use --selftest)")
    with open(args.inventory, errors="replace") as f:
        inv = load_rows(f.read())
    with open(args.policy, errors="replace") as f:
        pol = load_rows(f.read())
    with open(args.capture, errors="replace") as f:
        cap = load_rows(f.read())
    findings = audit(inv, pol, cap)
    if not findings:
        print("no findings")
    for sev, tag, txt in sorted(findings, key=lambda x: ["CRIT", "HIGH", "INFO"].index(x[0])):
        print("[%s][%s] %s" % (sev, tag, txt))
