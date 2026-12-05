#!/usr/bin/env python3
"""On-chain test suite for ErasureProof (studionet).

Covers the steward-review fixes: every obligation is controller-authenticated
and bound (subject, URL, marker, deadline, penalty) with replay protection; a
successful penalty transfer can never be paid twice (confirm or disown, never
re-emit); quotes must occur in the fetched text and inline markup cannot split
a marker; unsupported matches stay indeterminate. Also checks the deadline
exclusivity (verify after the deadline, stale release after deadline+grace).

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

MIN_BOND = 500
MAX_PENALTY_BPS = 5000
STALE_GRACE = 30
SPLIT = os.environ.get(
    "SPLIT_URL",
    "https://raw.githubusercontent.com/rizqhika29/erasure-proof/main/fixtures/split.html",
)
CLEAN = os.environ.get(
    "CLEAN_URL",
    "https://raw.githubusercontent.com/rizqhika29/erasure-proof/main/fixtures/clean.html",
)
LABEL = "John Smith"
MARKER = "john smith"

START = time.time()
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


def is_nonce_error(exc):
    text = str(exc).lower()
    return "noncetoolow" in text or "nonce too low" in text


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
                msg = str(exc)
                transient = ("DOCTYPE" in msg or "invalid JSON" in msg or "rate limit" in msg.lower()
                             or "eth_estimateGas" in msg or "timed out" in msg.lower())
                if attempt < 3 and (is_nonce_error(exc) or transient):
                    time.sleep(60 if "rate limit" in msg.lower() else 6 + attempt * 3)
                    continue
                raise
        else:
            raise last
        last = None
        for attempt in range(4):
            try:
                receipt = self.client.wait_for_transaction_receipt(
                    transaction_hash=tx, interval=20000, retries=45,
                )
                break
            except Exception as exc:
                last = exc
                msg = str(exc)
                transient = ("DOCTYPE" in msg or "invalid JSON" in msg or "rate limit" in msg.lower()
                             or "timed out" in msg.lower())
                if attempt < 3 and transient:
                    time.sleep(60 if "rate limit" in msg.lower() else 8)
                    continue
                raise
        else:
            raise last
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
        print("PASS  %-46s +%4ds %s" % (name, time.time() - START, detail if detail is not None else ""), flush=True)
    except Exception as exc:
        FAILED.append((name, repr(exc)))
        print("FAIL  %-46s +%4ds %s" % (name, time.time() - START, str(exc)[:300]), flush=True)


def eq(actual, expected, label=""):
    if actual != expected:
        raise AssertionError("%s expected %r, got %r" % (label, expected, actual))


def wait_until(stamp, label, extra=4):
    gap = int(stamp) + int(extra) - int(time.time())
    if gap > 0:
        print("      waiting %ds for %s ..." % (gap, label), flush=True)
        time.sleep(gap + 0.5)


def main():
    record = json.loads(DEPLOY_RECORD.read_text(encoding="utf-8"))
    address = os.environ.get("CONTRACT_ADDRESS") or record["contract_address"]
    key, source = find_private_key()
    signer = create_account(bytes.fromhex(key.removeprefix("0x")))
    client = create_client(chain=studionet, account=signer, endpoint=ENDPOINT)
    h = Harness(address, client)

    c1 = create_account()
    c2 = create_account()
    s1 = create_account()
    s2 = create_account()
    s3 = create_account()
    s4 = create_account()
    s5 = create_account()
    x1 = create_account()
    x2 = create_account()

    print("contract :", address)
    print("deployer :", signer.address)
    print("fixtures :", SPLIT)
    print("           ", CLEAN)
    print("c1=%s c2=%s" % (c1.address, c2.address))
    print("s1=%s s2=%s s3=%s" % (s1.address, s2.address, s3.address))
    print("s4=%s s5=%s" % (s4.address, s5.address))
    print("key from :", source, flush=True)

    state = {}

    def case_of(cid):
        return h.read("get_case", [str(cid)])

    def controller_of(account):
        return h.read("get_controller", [str(account.address)])

    def bind(cid):
        return h.read("get_case_binding", [str(cid)])

    # -- meta views ---------------------------------------------------------

    check("view: get_constants", lambda: eq(
        (h.read("get_constants")["min_bond"],
         h.read("get_constants")["max_penalty_bps"],
         h.read("get_constants")["stale_grace_seconds"],
         h.read("get_constants")["MIN_QUOTE_CHARS"]),
        (MIN_BOND, MAX_PENALTY_BPS, STALE_GRACE, 8)))
    check("view: empty counters", lambda: eq(
        (int(h.read("get_controller_count")), int(h.read("get_case_count")),
         int(h.read("get_payout_count"))),
        (0, 0, 0)))
    check("view: zero accounting is balanced", lambda: eq(
        (h.read("get_accounting")["received"], h.read("get_accounting")["balanced"]),
        (0, True)))
    check("view: unknown case is empty", lambda: eq(h.read("get_case", ["zzz"]), {}))
    check("view: unknown controller is empty", lambda: eq(h.read("get_controller", [str(x1.address)]), {}))

    # -- registration and bond authentication ------------------------------

    check("error: top up before registration", lambda: h.write(
        "top_up_bond", [], value=100, account=x1, expect_error="controller is not registered"))
    check("error: bond below minimum", lambda: h.write(
        "register_controller", ["Example Foundation"], value=MIN_BOND - 1, account=c1,
        expect_error="bond below minimum"))
    check("error: controller name too short", lambda: h.write(
        "register_controller", ["x"], value=MIN_BOND, account=c1,
        expect_error="name length out of range"))
    check("write: c1 registers with a 3000-unit bond", lambda: h.write(
        "register_controller", ["Example Foundation"], value=3000, account=c1))
    check("write: c2 registers with a 500-unit bond", lambda: h.write(
        "register_controller", ["Second Controller"], value=500, account=c2))
    check("error: duplicate registration", lambda: h.write(
        "register_controller", ["Example Foundation"], value=MIN_BOND, account=c1,
        expect_error="controller already registered"))
    check("write: c1 tops up the bond", lambda: h.write(
        "top_up_bond", [], value=1000, account=c1))
    check("error: zero top up", lambda: h.write(
        "top_up_bond", [], value=0, account=c1, expect_error="send a positive bond amount"))
    check("state: controller bond book", lambda: eq(
        (controller_of(c1)["bond"], controller_of(c1)["locked"], controller_of(c1)["available"]),
        (4000, 0, 4000)))
    check("accounting: initial receipts balanced", lambda: eq(
        (h.read("get_accounting")["received"], h.read("get_accounting")["free_bonds"],
         h.read("get_accounting")["balanced"]),
        (4500, 4500, True)))

    # -- open_case: validation, binding, replay ---------------------------

    def open_case(subject, label, marker, url, window, penalty, account, expect_error=None):
        return h.write("open_case", [str(subject.address), label, marker, url, window, penalty],
                       account=account, expect_error=expect_error)

    check("error: unregistered controller opens a case", lambda: open_case(
        s1, LABEL, MARKER, SPLIT, 60, 100, x1,
        expect_error="controller is not registered"))
    check("error: controller cannot be the subject", lambda: open_case(
        c1, LABEL, MARKER, SPLIT, 60, 100, c1,
        expect_error="controller cannot be the data subject"))
    check("error: zero address subject", lambda: h.write(
        "open_case", ["0x0000000000000000000000000000000000000000", LABEL, MARKER,
                      SPLIT, 60, 100], account=c1,
        expect_error="subject must not be the zero address"))
    check("error: empty subject label", lambda: open_case(
        s1, "  ", MARKER, SPLIT, 60, 100, c1,
        expect_error="subject_label length out of range"))
    check("error: marker too short", lambda: open_case(
        s1, LABEL, "ab", SPLIT, 60, 100, c1,
        expect_error="marker length out of range"))
    check("error: marker too long", lambda: open_case(
        s1, LABEL, "a" * 81, SPLIT, 60, 100, c1,
        expect_error="marker length out of range"))
    check("error: non http source url", lambda: open_case(
        s1, LABEL, MARKER, "ftp://example.com/page", 60, 100, c1,
        expect_error="http(s) URL"))
    check("error: window below floor", lambda: open_case(
        s1, LABEL, MARKER, SPLIT, 19, 100, c1,
        expect_error="window_seconds out of range"))
    check("error: zero penalty", lambda: open_case(
        s1, LABEL, MARKER, SPLIT, 60, 0, c1,
        expect_error="penalty must be positive"))
    check("error: penalty above the bond cap", lambda: open_case(
        s1, LABEL, MARKER, SPLIT, 60, 2500, c1,
        expect_error="penalty exceeds the bond penalty cap"))
    check("error: penalty above the free bond", lambda: open_case(
        s1, LABEL, MARKER, SPLIT, 60, 4100, c1,
        expect_error="penalty exceeds the controller's free bond"))

    def create_case1():
        open_case(s1, LABEL, MARKER, SPLIT, 240, 1000, c1)
        row = case_of(0)
        eq(row["state"], "open", "state")
        eq(row["controller"], str(c1.address), "bound controller")
        eq(row["subject"], str(s1.address), "bound subject")
        eq(row["subject_label"], LABEL)
        eq(row["marker"], MARKER)
        eq(row["source_url"], SPLIT)
        eq(row["window_seconds"], 240)
        eq(row["penalty"], 1000)
        eq(row["deadline"], row["opened_at"] + 240)
        eq(len(row["replay_key"]), 64, "sha256 replay key")
        eq(h.read("has_obligation", [row["replay_key"]]), True)
        eq(controller_of(c1)["locked"], 1000, "penalty locked")
        eq(controller_of(c1)["available"], 3000, "available bond")
        state["c1b"] = row["replay_key"]
        return "case=0 deadline=%d" % row["deadline"]
    check("write: c1 declares a bound obligation", create_case1)

    check("error: non-controller records remediation", lambda: h.write(
        "record_remediation", ["0", "Removed the register entry"], account=x1,
        expect_error="only the controller can record remediation"))
    check("write: controller records remediation", lambda: h.write(
        "record_remediation", ["0", "Removed the register entry on 2026-05-04"], account=c1))
    check("state: remediation note bound to the case", lambda: eq(
        h.read("get_case", ["0"])["remediation_note"],
        "Removed the register entry on 2026-05-04"))

    check("error: identical obligation is replayed", lambda: open_case(
        s1, LABEL, MARKER, SPLIT, 240, 1000, c1,
        expect_error="obligation already declared (replay rejected)"))
    check("state: replay left exactly one case and lock", lambda: eq(
        (int(h.read("get_case_count")), controller_of(c1)["locked"]), (1, 1000)))

    # -- authorization and deadline ---------------------------------------

    check("error: verify before the deadline", lambda: h.write(
        "verify_erasure", ["0"], account=x1, expect_error="obligation window has not elapsed yet"))
    check("error: controller cannot cancel the subject obligation", lambda: h.write(
        "cancel_case", ["0"], account=c1, expect_error="only the bound subject can cancel"))
    check("error: penalty not claimable on an open case", lambda: h.write(
        "claim_penalty", ["0"], account=s1, expect_error="no penalty is claimable"))
    # -- deterministic evidence probes (inline tags and fabricated quotes) --

    def probe(url, marker, quote):
        before = int(h.read("get_probe_count"))
        h.write("probe_marker", [url, marker, quote], account=x1)
        eq(int(h.read("get_probe_count")), before + 1, "probe recorded")
        return h.read("get_probe", [str(before)])

    def probe_split():
        row = probe(SPLIT, MARKER, "Record for John Smith is listed below.")
        eq((row["found"], row["quote_occurs"]), (True, True), "inline tags cannot split the marker")
        eq(row["quote"], "Record for John Smith is listed below.")
        eq(row["chars"] > 0, True)
        return "split marker found, quote occurs"
    check("probe: Jo<b>hn</b> Sm<i>i</i>th normalizes to the marker", probe_split)

    def probe_fabricated():
        row = probe(SPLIT, MARKER, "John Smith was erased by court order in 2019.")
        eq(row["found"], True, "marker still found")
        eq(row["quote_occurs"], False, "fabricated quote does not occur")
        return "unsupported quote rejected"
    check("probe: fabricated quote is not in the fetched text", probe_fabricated)

    def probe_clean_quote():
        row = probe(CLEAN, MARKER, "This release notes page contains no personal data and no individual names.")
        eq(row["found"], False, "marker absent on the clean page")
        eq(row["quote_occurs"], True, "verbatim quote occurs")
        return "clean page, quote occurs"
    check("probe: clean page has no marker but a real quote", probe_clean_quote)

    def probe_clean_fabricated():
        row = probe(CLEAN, MARKER, "John Smith appears on this page.")
        eq((row["found"], row["quote_occurs"]), (False, False), "neither marker nor quote")
        return "clean page, fabricated quote rejected"
    check("probe: fabricated quote on a clean page is rejected", probe_clean_fabricated)

    # -- case 0: authenticated violation, one penalty payout ---------------

    def verify_case0():
        wait_until(case_of(0)["deadline"], "case 0 deadline")
        eq(h.read("is_overdue", ["0"]), True)
        h.write("verify_erasure", ["0"], account=x1)
        row = case_of(0)
        eq(row["state"], "violation", "state")
        eq(row["marker_found"], True, "marker found")
        eq(row["confidence"], 100, "deterministic confidence")
        eq("john smith" in row["evidence_excerpt"], True, "excerpt quotes the fetched page")
        eq(controller_of(c1)["locked"], 1000, "penalty stays locked")
        eq(int(h.read("get_claimable", ["0"])), 1000)
        eq(bind(0)["replay_key"], state["c1b"], "binding replay key stable")
        eq((bind(0)["subject"], bind(0)["marker"], bind(0)["penalty"]),
           (str(s1.address), MARKER, 1000), "bound fields immutable")
        state["case0_checks"] = row["checks"]
        return "violation on the authenticated case"
    check("write: permissionless verify confirms the violation", verify_case0)

    check("error: verify is one shot per case", lambda: h.write(
        "verify_erasure", ["0"], account=x1, expect_error="case is not open"))
    check("error: stranger cannot claim the penalty", lambda: h.write(
        "claim_penalty", ["0"], account=x1, expect_error="only the bound data subject can claim the penalty"))

    def claim_penalty0():
        count_before = int(h.read("get_payout_count"))
        h.write("claim_penalty", ["0"], account=s1)
        eq(int(h.read("get_payout_count")), count_before + 1, "exactly one payout")
        payout = h.read("get_payout", [str(count_before)])
        eq((payout["recipient"], payout["amount"], payout["status"], payout["reason"]),
           (str(s1.address), 1000, "pending", "penalty:0"))
        row = case_of(0)
        eq((row["claim_requested"], row["penalty_paid"]), (True, False))
        eq(controller_of(c1)["bond"], 3000, "bond debited once")
        eq(controller_of(c1)["locked"], 0, "lock released on claim")
        eq(int(h.read("get_claimable", ["0"])), 0)
        state["payout0"] = str(count_before)
        return "penalty payout pending"
    check("write: subject claims the 1000 penalty once", claim_penalty0)

    check("error: duplicate penalty claim", lambda: h.write(
        "claim_penalty", ["0"], account=s1, expect_error="penalty already requested"))
    check("guard: pending penalty transfer is never re-emitted", lambda: h.write(
        "retry_payout", [state["payout0"]], account=s1, expect_error="never re-emitted"))
    check("error: stranger confirms the penalty payout", lambda: h.write(
        "confirm_payout", [state["payout0"]], account=x1,
        expect_error="only the payout recipient can confirm it"))
    check("write: subject confirms delivery", lambda: h.write(
        "confirm_payout", [state["payout0"]], account=s1))
    check("state: confirmed penalty is settled and closed", lambda: eq(
        (case_of(0)["state"], case_of(0)["penalty_paid"],
         h.read("get_payout", [state["payout0"]])["status"]),
        ("paid", True, "delivered")))
    check("guard: confirmed penalty cannot be retried", lambda: h.write(
        "retry_payout", [state["payout0"]], account=s1, expect_error="never re-emitted"))
    check("error: paid case cannot be claimed again", lambda: h.write(
        "claim_penalty", ["0"], account=s1, expect_error="no penalty is claimable"))
    check("error: paid case cannot be cancelled", lambda: h.write(
        "cancel_case", ["0"], account=s1, expect_error="case is not open"))

    # -- case 1: clean page -> erased, bond released -----------------------

    def open_clean():
        open_case(s2, "Release Notes", MARKER, CLEAN, 25, 250, c2)
        cid = str(int(h.read("get_case_count")) - 1)
        row = case_of(cid)
        eq((row["state"], row["penalty"], row["source_url"]), ("open", 250, CLEAN))
        eq(controller_of(c2)["locked"], 250, "penalty locked")
        state["clean"] = cid
        return "case=%s" % cid
    check("write: c2 opens a 250-unit obligation on a clean page", open_clean)

    def verify_clean():
        cid = state["clean"]
        wait_until(case_of(cid)["deadline"], "clean case deadline")
        h.write("verify_erasure", [cid], account=x2)
        row = case_of(cid)
        eq(row["state"], "erased", "clean page is erased")
        eq(row["marker_found"], False)
        eq(controller_of(c2)["locked"], 0, "bond released")
        eq(controller_of(c2)["available"], 500)
        eq(int(h.read("get_claimable", [cid])), 0)
        return "erased, 0 claimable"
    check("write: AI-backed verify finds the page clean and erases the case", verify_clean)

    check("error: erased case pays nothing", lambda: h.write(
        "claim_penalty", [state["clean"]], account=s2, expect_error="no penalty is claimable"))
    check("error: erased case cannot be re-verified", lambda: h.write(
        "verify_erasure", [state["clean"]], account=x2, expect_error="case is not open"))

    # -- case 2: stale obligation released by anyone after deadline+grace --

    def open_stale():
        open_case(s3, LABEL, MARKER, SPLIT, 20, 500, c1)
        cid = str(int(h.read("get_case_count")) - 1)
        eq(case_of(cid)["deadline"] > 0, True)
        eq(controller_of(c1)["locked"], 500)
        state["stale"] = cid
        return "case=%s deadline=%s" % (cid, case_of(cid)["deadline"])
    check("write: c1 opens a 20-second stale probe case", open_stale)

    # -- case 3: subject cancels its own obligation ------------------------

    def cancel_own():
        open_case(s4, LABEL, MARKER, SPLIT, 60, 300, c1)
        cid = str(int(h.read("get_case_count")) - 1)
        h.write("cancel_case", [cid], account=x1, expect_error="only the bound subject can cancel")
        h.write("cancel_case", [cid], account=s4)
        row = case_of(cid)
        eq((row["state"], row["finding"]), ("cancelled", "subject cancelled the obligation"))
        eq(controller_of(c1)["locked"], 500, "only the stale lock remains")
        eq(int(h.read("get_claimable", [cid])), 0)
        state["cancelled"] = cid
        return "cancelled, lock released"
    check("write: bound subject cancels only its own obligation", cancel_own)

    # -- case 4: violation, disown recovers the funds, no double pay -------

    def disown_case():
        open_case(s5, LABEL, MARKER, SPLIT, 20, 400, c1)
        cid = str(int(h.read("get_case_count")) - 1)
        wait_until(case_of(cid)["deadline"], "disown case deadline")
        h.write("verify_erasure", [cid], account=x1)
        eq(case_of(cid)["state"], "violation", "state")
        before = int(h.read("get_payout_count"))
        h.write("claim_penalty", [cid], account=s5)
        pid = str(before)
        eq(int(h.read("get_payout_count")), before + 1)
        eq(h.read("get_payout", [pid])["status"], "pending")
        h.write("disown_payout", [pid], account=x1,
                expect_error="only the payout recipient can disown it")
        h.write("disown_payout", [pid], account=s5)
        payout = h.read("get_payout", [pid])
        eq((payout["status"], payout["amount"]), ("failed", 400))
        row = case_of(cid)
        eq((row["renounced"], row["penalty_paid"]), (True, False))
        eq(controller_of(c1)["bond"], 3000, "funds returned to the same bond")
        eq(controller_of(c1)["locked"], 500, "only the stale lock remains")
        h.write("confirm_payout", [pid], account=s5, expect_error="payout was disowned")
        h.write("claim_penalty", [cid], account=s5, expect_error="penalty was renounced")
        h.write("retry_payout", [pid], account=s5, expect_error="never re-emitted")
        return "recovered at fund level, never re-emitted"
    check("write: disown returns a failed penalty and blocks a second claim", disown_case)

    # -- stale release after the grace window ------------------------------

    def release_stale():
        cid = state["stale"]
        row = case_of(cid)
        wait_until(int(row["deadline"]) + STALE_GRACE, "stale grace window", extra=3)
        h.write("release_expired_case", [cid], account=x1)
        row = case_of(cid)
        eq((row["state"], row["stale_released"]), ("expired", True))
        eq(controller_of(c1)["locked"], 0, "stale lock released")
        eq(h.read("get_accounting")["locked"], 0)
        h.write("release_expired_case", [cid], account=x1, expect_error="case is not open")
        h.write("verify_erasure", [cid], account=x1, expect_error="case is not open")
        return "expired and released"
    check("write: permissionless stale release refunds the lock", release_stale)

    # -- withdrawal and final conservation --------------------------------

    def withdraw():
        available = controller_of(c1)["available"]
        h.write("withdraw_bond", [0], account=c1, expect_error="amount must be positive")
        h.write("withdraw_bond", [available + 1], account=c1,
                expect_error="amount exceeds the free bond")
        before = int(h.read("get_payout_count"))
        h.write("withdraw_bond", [100], account=c1)
        pid = str(before)
        payout = h.read("get_payout", [pid])
        eq((payout["amount"], payout["recipient"], payout["status"]), (100, str(c1.address), "pending"))
        eq(payout["reason"], "bond:%s" % c1.address)
        eq(controller_of(c1)["bond"], available - 100, "bond debited")
        h.write("confirm_payout", [pid], account=c1)
        eq(h.read("get_payout", [pid])["status"], "delivered")
        state["withdraw"] = pid
        return "withdrew 100 from the free bond"
    check("write: controller withdraws free bond exactly once", withdraw)

    def final_state():
        acc = h.read("get_accounting")
        eq(acc["balanced"], True, "balanced")
        eq(acc["received"], 4500, "received")
        eq(acc["received"], acc["free_bonds"] + acc["allocated"], "received == free + allocated")
        eq(acc["allocated"], acc["pending"] + acc["paid"], "allocated == pending + paid")
        eq((acc["pending"], acc["paid"]), (0, 1100), "no pending, 1100 paid")
        eq(str(h.read("get_case_state", ["0"])), "paid")
        eq(h.read("has_obligation", [state["c1b"]]), True)
        eq(int(h.read("get_probe_count")), 4, "four evidence probes recorded")
        eq(int(h.read("get_payout_count")), 3, "two deliveries plus one disowned claim")
        eq(controller_of(c2)["bond"], 500, "c2 bond untouched")
        return "received=%d free=%d paid=%d balanced=%s" % (
            acc["received"], acc["free_bonds"], acc["paid"], acc["balanced"])
    check("accounting: every unit conserved, no double payout", final_state)

    elapsed = int(time.time() - START)
    print(flush=True)
    print("checks passed: %d" % len(PASSED))
    print("checks failed: %d" % len(FAILED))
    print("elapsed      : %ds" % elapsed)
    print("explorer     : https://explorer-studio.genlayer.com/address/" + address)
    if FAILED:
        for name, error in FAILED:
            print("FAIL  %s: %s" % (name, error))
        return 1
    print("ERASURE_PROOF_SUITE: all %d checks passed" % len(PASSED))
    return 0


if __name__ == "__main__":
    sys.exit(main())