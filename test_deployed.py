#!/usr/bin/env python3
"""On-chain test suite for ErasureProof (studionet).

Every public method is exercised against the deployed contract, including the
error paths. The suite uses throw-away role accounts (controller / subject /
outsider) so it can be re-run against the same deployment without collisions.

Usage:
    python test_deployed.py
Exit code 0 = every check passed.
"""
import json
import os
import sys
import time
from pathlib import Path

from genlayer_py import create_account, create_client
from genlayer_py.chains import studionet

ROOT = Path(__file__).resolve().parent
DEPLOY_RECORD = ROOT / ".deploy_key"
ENDPOINT = os.environ.get("GENLAYER_ENDPOINT", "https://studio.genlayer.com/api")

WINDOW_LONG = 3600
WINDOW_SHORT = 1
PENALTY = 500
PENALTY_SMALL = 300
BOND = 5000
TOP_UP = 1000

PASSED = []
FAILED = []


def find_private_key():
    raw = os.environ.get("GENLAYER_PRIVATE_KEY", "").strip()
    if raw:
        return raw, "GENLAYER_PRIVATE_KEY"
    candidates = [ROOT / ".deploy_key"]
    for parent in (ROOT.parent, ROOT.parent.parent):
        if parent.is_dir():
            candidates.extend(sorted(parent.glob("*/.deploy_key")))
    candidates.append(Path(r"E:\Contract Gen Layer\work-reward-consensus\.deploy_key"))
    for path in candidates:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        key = str(data.get("key") or data.get("private_key") or "").strip()
        if key:
            return key, str(path)
    raise SystemExit("no wallet key found")


def execution_error(receipt):
    consensus = receipt.get("consensus_data") or {}
    leader = consensus.get("leader_receipt") or []
    if isinstance(leader, list):
        leader = leader[0] if leader else {}
    if not isinstance(leader, dict):
        return ""
    for key in ("error", "stderr"):
        if leader.get(key):
            return str(leader[key])[:500]
    payload = (leader.get("result") or {}).get("payload")
    if isinstance(payload, dict):
        payload = payload.get("readable", payload)
    if payload is not None:
        return str(payload)[:500]
    return ""


class Harness:
    def __init__(self, address, client):
        self.address = address
        self.client = client
        self._fees = None

    def fees(self):
        if self._fees is not None:
            return self._fees
        estimate = self.client.estimate_transaction_fees()
        self._fees = {"distribution": estimate["distribution"], "feeValue": estimate["feeValue"]}
        return self._fees

    def read(self, function, args=None, account=None):
        return self.client.read_contract(
            address=self.address, function_name=function, args=args or [],
            account=account,
        )

    def write(self, function, args=None, value=0, account=None, expect_error=None):
        # Studio's nonce view can lag a confirmed receipt; pace the writes so a
        # stale nonce does not reject the next one.
        time.sleep(1.5)
        last = None
        for attempt in range(4):
            try:
                tx = self.client.write_contract(
                    address=self.address, function_name=function, args=args or [],
                    value=value, account=account, fees=self.fees(),
                )
                break
            except Exception as exc:
                last = exc
                text = str(exc).lower()
                if ("noncetoolow" in text or "nonce too low" in text) and attempt < 3:
                    time.sleep(6 + attempt * 3)
                    continue
                raise
        else:
            raise last
        receipt = self.client.wait_for_transaction_receipt(
            transaction_hash=tx, interval=2500, retries=120,
        )
        outcome = receipt.get("txExecutionResultName")
        text = execution_error(receipt)
        if expect_error is not None:
            if outcome == "FINISHED_WITH_RETURN":
                raise AssertionError("expected error containing %r but call succeeded" % expect_error)
            if expect_error.lower() not in text.lower():
                raise AssertionError("expected error containing %r, got %r" % (expect_error, text))
            return {"tx": tx, "error": text}
        if outcome != "FINISHED_WITH_RETURN":
            raise AssertionError("tx failed (%s): %s" % (outcome, text))
        return {"tx": tx, "receipt": receipt}


def check(name, fn):
    try:
        detail = fn()
        PASSED.append(name)
        print("PASS  %-46s %s" % (name, detail if detail is not None else ""), flush=True)
    except Exception as exc:
        FAILED.append((name, repr(exc)))
        print("FAIL  %-46s %s" % (name, str(exc)[:300]), flush=True)


def eq(actual, expected, label=""):
    if actual != expected:
        raise AssertionError("%s expected %r, got %r" % (label, expected, actual))


def main():
    record = json.loads(DEPLOY_RECORD.read_text(encoding="utf-8"))
    address = record["contract_address"]
    key, source = find_private_key()
    signer = create_account(bytes.fromhex(key.removeprefix("0x")))
    client = create_client(chain=studionet, account=signer, endpoint=ENDPOINT)
    h = Harness(address, client)

    controller = create_account()
    subject = create_account()
    outsider = create_account()

    print("contract :", address)
    print("deployer :", signer.address)
    print("roles    : controller=%s subject=%s outsider=%s" % (
        controller.address, subject.address, outsider.address), flush=True)

    state = {}

    check("view: get_constants", lambda: eq(h.read("get_constants")["min_bond"], 1000))
    check("view: stale grace constant", lambda: eq(
        h.read("get_constants")["stale_grace_seconds"], 10))
    check("view: retry delay constant", lambda: eq(
        h.read("get_constants")["retry_delay_seconds"], 30))
    check("view: get_case_count", lambda: isinstance(h.read("get_case_count"), int))
    check("view: get_controller_count", lambda: isinstance(h.read("get_controller_count"), int))

    def register():
        h.write("register_controller", ["Acme Analytics"], value=BOND, account=controller)
        rec = h.read("get_controller", [controller.address])
        eq(rec["bond"], BOND, "bond")
        eq(rec["name"], "Acme Analytics", "name")
        return "bond=%s" % rec["bond"]
    check("write: register_controller", register)
    check("error: register twice", lambda: h.write(
        "register_controller", ["Acme Again"], value=BOND, account=controller,
        expect_error="already registered")["error"])

    check("write: top_up_bond", lambda: eq(
        h.write("top_up_bond", value=TOP_UP, account=controller) and
        h.read("get_controller", [controller.address])["bond"], BOND + TOP_UP))
    check("error: top_up without value", lambda: h.write(
        "top_up_bond", value=0, account=controller, expect_error="positive"))

    def open_case():
        res = h.write(
            "open_case",
            [controller.address, "Alice Subject", "Example Domain",
             "https://example.com", WINDOW_LONG, PENALTY],
            account=subject,
        )
        case = h.read("get_case", [str(h.read("get_case_count") - 1)])
        eq(case["state"], "open", "state")
        eq(case["penalty"], PENALTY, "penalty")
        eq(case["marker_found"], False, "initial marker_found")
        state["case_a"] = case["case_id"]
        return "case=%s" % case["case_id"]
    check("write: open_case", open_case)

    check("view: get_case_state", lambda: eq(h.read("get_case_state", [state["case_a"]]), "open"))
    check("view: is_overdue (open)", lambda: eq(h.read("is_overdue", [state["case_a"]]), False))
    check("view: get_claimable (open)", lambda: eq(h.read("get_claimable", [state["case_a"]]), 0))
    check("view: get_available_bond", lambda: eq(h.read("get_available_bond", [controller.address]), BOND + TOP_UP - PENALTY))

    check("error: open with unknown controller", lambda: h.write(
        "open_case", [outsider.address, "Bob", "SECRET-1", "https://example.com", 60, 10],
        account=subject, expect_error="not registered"))
    check("error: open with bad url", lambda: h.write(
        "open_case", [controller.address, "Bob", "SECRET-1", "ftp://example.com", 60, 10],
        account=subject, expect_error="http(s)"))
    check("error: open with short marker", lambda: h.write(
        "open_case", [controller.address, "Bob", "ab", "https://example.com", 60, 10],
        account=subject, expect_error="marker length"))
    check("error: open with zero window", lambda: h.write(
        "open_case", [controller.address, "Bob", "SECRET-1", "https://example.com", 0, 10],
        account=subject, expect_error="window_seconds"))
    check("error: penalty above bond cap", lambda: h.write(
        "open_case", [controller.address, "Bob", "SECRET-1", "https://example.com", 60, 4000],
        account=subject, expect_error="penalty cap"))
    check("error: controller as subject", lambda: h.write(
        "open_case", [controller.address, "Bob", "SECRET-1", "https://example.com", 60, 10],
        account=controller, expect_error="cannot be the data subject"))

    check("write: record_remediation", lambda: eq(
        h.write("record_remediation", [state["case_a"], "Purged the CRM export and the marketing list."],
                account=controller) and
        h.read("get_case", [state["case_a"]])["remediation_note"],
        "Purged the CRM export and the marketing list."))
    check("error: remediation by non-controller", lambda: h.write(
        "record_remediation", [state["case_a"], "not mine"], account=subject,
        expect_error="only the controller"))

    def verify_in_window():
        res = h.write("verify_erasure", [state["case_a"]])
        case = h.read("get_case", [state["case_a"]])
        eq(case["state"], "open", "state")
        eq(case["marker_found"], True, "marker_found")
        if not case["evidence_excerpt"]:
            raise AssertionError("no evidence excerpt recorded")
        return "marker still exposed, checks=%s" % case["checks"]
    check("write: verify_erasure (in window)", verify_in_window)

    def cancel():
        h.write("cancel_case", [state["case_a"]], account=subject)
        eq(h.read("get_case_state", [state["case_a"]]), "cancelled")
        eq(h.read("get_available_bond", [controller.address]), BOND + TOP_UP)
        return "locked collateral released"
    check("write: cancel_case", cancel)
    check("error: verify a non-open case", lambda: h.write(
        "verify_erasure", [state["case_a"]], expect_error="not open"))
    check("error: cancel again", lambda: h.write(
        "cancel_case", [state["case_a"]], account=subject, expect_error="not open"))
    check("error: cancel by outsider", lambda: h.write(
        "cancel_case", [state["case_a"]], account=outsider, expect_error="only the data subject"))

    # --- violation flow: short window, marker still present --------------
    def open_violation():
        h.write(
            "open_case",
            [controller.address, "Alice Subject", "Example Domain", "https://example.com",
             WINDOW_SHORT, PENALTY],
            account=subject,
        )
        state["case_b"] = str(h.read("get_case_count") - 1)
        return "case=%s" % state["case_b"]
    check("write: open_case (short window)", open_violation)

    print("      waiting 6s for the remediation window to close ...", flush=True)
    time.sleep(6)
    check("view: is_overdue (after window)", lambda: eq(h.read("is_overdue", [state["case_b"]]), True))

    def verify_violation():
        h.write("verify_erasure", [state["case_b"]])
        case = h.read("get_case", [state["case_b"]])
        eq(case["state"], "violation", "state")
        eq(case["marker_found"], True, "marker_found")
        eq(h.read("get_claimable", [state["case_b"]]), PENALTY)
        return "penalty=%s confidence=%s" % (case["penalty"], case["confidence"])
    check("write: verify_erasure (violation)", verify_violation)

    check("view: controller violations", lambda: eq(
        h.read("get_controller", [controller.address])["violations"], 1))
    check("view: bond debited", lambda: eq(
        h.read("get_controller", [controller.address])["bond"], BOND + TOP_UP - PENALTY))

    def claim():
        h.write("claim_penalty", [state["case_b"]], account=subject)
        case = h.read("get_case", [state["case_b"]])
        eq(case["state"], "paying", "state")
        eq(case["penalty_paid"], False, "penalty_paid")
        eq(h.read("get_claimable", [state["case_b"]]), 0)
        state["payout_b"] = case["payout_id"]
        payout = h.read("get_payout", [state["payout_b"]])
        eq(payout["status"], "pending", "payout status")
        eq(payout["amount"], PENALTY, "payout amount")
        eq(payout["recipient"], subject.address, "payout recipient")
        return "pending payout %s for %s wei" % (state["payout_b"], PENALTY)
    check("write: claim_penalty (pending)", claim)
    check("error: retry before cooldown", lambda: h.write(
        "retry_payout", [state["payout_b"]], account=subject,
        expect_error="cooldown"))
    check("error: double claim", lambda: h.write(
        "claim_penalty", [state["case_b"]], account=subject, expect_error="no penalty"))
    check("error: claim by outsider", lambda: h.write(
        "claim_penalty", [state["case_b"]], account=outsider, expect_error="no penalty"))
    check("error: confirm by non-recipient", lambda: h.write(
        "confirm_payout", [state["payout_b"]], account=outsider,
        expect_error="only the payout recipient"))

    def confirm_penalty():
        h.write("confirm_payout", [state["payout_b"]], account=subject)
        eq(h.read("get_payout", [state["payout_b"]])["status"], "delivered")
        case = h.read("get_case", [state["case_b"]])
        eq(case["state"], "paid")
        eq(case["penalty_paid"], True)
        return "delivery confirmed, case settled"
    check("write: confirm_payout", confirm_penalty)
    check("error: double confirm", lambda: h.write(
        "confirm_payout", [state["payout_b"]], account=subject,
        expect_error="already delivered"))
    check("error: retry after delivery", lambda: h.write(
        "retry_payout", [state["payout_b"]], account=subject,
        expect_error="already delivered"))

    # --- erased flow: marker absent --------------------------------------
    def open_erased():
        h.write(
            "open_case",
            [controller.address, "Alice Subject", "ACME-LEAKED-KEY-9911ZZ",
             "https://example.com", WINDOW_SHORT, PENALTY_SMALL],
            account=subject,
        )
        state["case_c"] = str(h.read("get_case_count") - 1)
        return "case=%s" % state["case_c"]
    check("write: open_case (absent marker)", open_erased)

    print("      waiting 6s for the remediation window to close ...", flush=True)
    time.sleep(6)

    def verify_erased():
        h.write("verify_erasure", [state["case_c"]])
        case = h.read("get_case", [state["case_c"]])
        eq(case["state"], "erased", "state")
        eq(case["marker_found"], False, "marker_found")
        eq(h.read("get_claimable", [state["case_c"]]), 0)
        return "no exposure found"
    check("write: verify_erasure (erased)", verify_erased)

    # --- bond withdrawal / views -----------------------------------------
    def withdraw():
        before = h.read("get_controller", [controller.address])["bond"]
        h.write("withdraw_bond", [1000], account=controller)
        eq(h.read("get_controller", [controller.address])["bond"], before - 1000)
        payouts = h.read("get_payout_count")
        payout = h.read("get_payout", [str(payouts - 1)])
        eq(payout["status"], "pending", "payout status")
        eq(payout["amount"], 1000, "payout amount")
        eq(payout["reason"], "bond", "payout reason")
        state["payout_w"] = str(payouts - 1)
        return "1000 wei pending as payout %s" % state["payout_w"]
    check("write: withdraw_bond (pending)", withdraw)
    def confirm_withdraw():
        h.write("confirm_payout", [state["payout_w"]], account=controller)
        eq(h.read("get_payout", [state["payout_w"]])["status"], "delivered")
        return "bond payout delivered"
    check("write: confirm withdraw payout", confirm_withdraw)
    check("error: withdraw above free bond", lambda: h.write(
        "withdraw_bond", [10 ** 9], account=controller, expect_error="free bond"))
    check("error: withdraw by stranger", lambda: h.write(
        "withdraw_bond", [1], account=outsider, expect_error="not registered"))

    # --- stale-case escape hatch -----------------------------------------
    def open_stale():
        h.write(
            "open_case",
            [controller.address, "Stale Subject", "Example Domain", "https://example.com",
             1, PENALTY_SMALL],
            account=subject,
        )
        state["case_d"] = str(h.read("get_case_count") - 1)
        return "case=%s window=1s grace=10s" % state["case_d"]
    check("write: open_case (stale candidate)", open_stale)

    def open_fresh():
        h.write(
            "open_case",
            [controller.address, "Fresh Subject", "Example Domain", "https://example.com",
             120, PENALTY_SMALL],
            account=subject,
        )
        state["case_e"] = str(h.read("get_case_count") - 1)
        return "case=%s window=120s" % state["case_e"]
    check("write: open_case (fresh control)", open_fresh)
    check("error: release before stale grace", lambda: h.write(
        "release_expired_case", [state["case_e"]], account=controller,
        expect_error="stale grace"))
    check("error: release by non-controller", lambda: h.write(
        "release_expired_case", [state["case_d"]], account=subject,
        expect_error="only the controller"))

    print("      waiting 13s for deadline + stale grace ...", flush=True)
    time.sleep(13)

    def release_stale():
        before = h.read("get_available_bond", [controller.address])
        h.write("release_expired_case", [state["case_d"]], account=controller)
        eq(h.read("get_case_state", [state["case_d"]]), "expired")
        eq(h.read("get_available_bond", [controller.address]), before + PENALTY_SMALL)
        return "locked %s wei released" % PENALTY_SMALL
    check("write: release_expired_case", release_stale)
    check("error: verify a released case", lambda: h.write(
        "verify_erasure", [state["case_d"]], expect_error="case is not open"))
    check("error: release a released case", lambda: h.write(
        "release_expired_case", [state["case_d"]], account=controller,
        expect_error="case is not open"))

    check("view: unknown case", lambda: eq(h.read("get_case", ["999999"]), {}))
    check("view: unknown case state", lambda: eq(h.read("get_case_state", ["999999"]), ""))
    check("view: unknown controller", lambda: eq(h.read("get_controller", [outsider.address]), {}))
    check("error: verify unknown case", lambda: h.write(
        "verify_erasure", ["999999"], expect_error="unknown case_id"))

    final = h.read("get_controller", [controller.address])
    print("\ncontroller record:", json.dumps(final, indent=2))

    total = len(PASSED) + len(FAILED)
    print("\n%d/%d checks passed" % (len(PASSED), total))
    if FAILED:
        for name, err in FAILED:
            print("  failed:", name, "->", err[:300])
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
