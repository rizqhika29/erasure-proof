# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }
"""
ErasureProof - an escrow-backed erasure-compliance court for the open web.

PROBLEM
-------
"Right to be forgotten" requests are unverifiable in practice: a controller says
"we removed it", the data subject has no cheap way to check, and there is no
neutral record of who is telling the truth. ErasureProof turns that promise
into a bonded, machine-checkable obligation.

HOW IT WORKS
------------
1. A data controller registers and locks a compliance bond (GEN).
2. A data subject opens a case against that controller: a public URL, a unique
   marker that identifies their data on that URL, a remediation window and the
   penalty to be taken from the bond if the marker is still published when the
   window closes.
3. After the window, anyone can run verify_erasure(). GenLayer validators each
   fetch the page independently, normalise the HTML, check the marker literally,
   and ask an LLM to catch obfuscated variants (marker split by markup, spaced
   characters, HTML entities). The LLM may only report the marker as present if
   it can quote a snippet that deterministically contains the marker.
4. If the marker is gone the case closes "erased" and the bond is released.
   If the marker is still exposed the case becomes a "violation": the penalty is
   subtracted from the bond and credited to the data subject, who claims it.
5. If the marker is still exposed but the remediation window has not closed
   yet, the case stays "open" so the controller can still fix it.

SECURITY MODEL
--------------
- Bonds are per-controller and penalties are locked per case, so one case can
  never spend another case's collateral (locked <= bond invariant).
- Penalties are capped at a constructor-set percentage of the bond.
- Only the controller can record remediation notes; only the subject can cancel
  a case or claim its penalty; only the controller can withdraw free bond.
- The AI never decides alone: every verdict also requires the deterministic
  marker check, and validators re-run the whole pipeline on the same URL.
- Evidence is bound at case-open time; the URL and marker cannot be mutated
  later, so a controller cannot "verify" against a different page.
- Payouts are two-phase. A verdict or a withdrawal never marks money as paid;
  it creates a pending obligation and emits the transfer. The recipient then
  confirms delivery, or retries a transfer that bounced, after a cooldown and
  within a bounded attempt count. Pending obligations stay visible forever.

API
---
write : register_controller, top_up_bond, open_case, record_remediation,
        cancel_case, verify_erasure, claim_penalty, withdraw_bond
view  : get_case_count, get_controller_count, get_case, get_controller,
        get_case_state, get_claimable, get_available_bond, is_overdue,
        get_constants
"""

from genlayer import *

import json


# --- Tunables -------------------------------------------------------------

MIN_MARKER_CHARS = 3
MAX_MARKER_CHARS = 80
MAX_URL_CHARS = 300
MAX_LABEL_CHARS = 80
MAX_NOTE_CHARS = 300
MAX_FINDING_CHARS = 600
MAX_SOURCE_BODY_CHARS = 6000

MIN_WINDOW_SECONDS = 1
MAX_WINDOW_SECONDS = 90 * 24 * 3600
MAX_PENALTY_BPS = 5000          # hard ceiling for the constructor value
CONFIDENCE_TOLERANCE = 25

RETRY_DELAY_SECONDS = 30        # cooldown before a bounced payout may be retried
MAX_PAYOUT_ATTEMPTS = 3         # bounded retries per obligation
MIN_STALE_GRACE_SECONDS = 10    # constructor floor for the stale-case release
MAX_STALE_GRACE_SECONDS = 365 * 24 * 3600

STATE_OPEN = "open"
STATE_ERASED = "erased"
STATE_VIOLATION = "violation"
STATE_PAYING = "paying"
STATE_PAID = "paid"
STATE_CANCELLED = "cancelled"
STATE_EXPIRED = "expired"

PAYOUT_PENDING = "pending"
PAYOUT_DELIVERED = "delivered"


# --- Storage types --------------------------------------------------------

@allow_storage
class ControllerRecord:
    address: Address
    name: str
    bond: u256
    locked: u256
    cases: u256
    violations: u256
    registered_at: u256

    def __init__(self, address: Address, name: str, bond: u256, now: u256):
        self.address = address
        self.name = name
        self.bond = bond
        self.locked = u256(0)
        self.cases = u256(0)
        self.violations = u256(0)
        self.registered_at = now


@allow_storage
class ErasureCase:
    case_id: str
    controller: Address
    subject: Address
    subject_label: str
    marker: str
    source_url: str
    window_seconds: u256
    penalty: u256
    state: str
    opened_at: u256
    deadline: u256
    last_checked_at: u256
    checks: u256
    marker_found: bool
    confidence: u256
    finding: str
    evidence_excerpt: str
    remediation_note: str
    penalty_paid: bool
    payout_id: str

    def __init__(
        self,
        case_id: str,
        controller: Address,
        subject: Address,
        subject_label: str,
        marker: str,
        source_url: str,
        window_seconds: u256,
        penalty: u256,
        opened_at: u256,
    ):
        self.case_id = case_id
        self.controller = controller
        self.subject = subject
        self.subject_label = subject_label
        self.marker = marker
        self.source_url = source_url
        self.window_seconds = window_seconds
        self.penalty = penalty
        self.state = STATE_OPEN
        self.opened_at = opened_at
        self.deadline = opened_at + window_seconds
        self.last_checked_at = u256(0)
        self.checks = u256(0)
        self.marker_found = False
        self.confidence = u256(0)
        self.finding = ""
        self.evidence_excerpt = ""
        self.remediation_note = ""
        self.penalty_paid = False
        self.payout_id = ""


@allow_storage
class Payout:
    """A recoverable outbound obligation.

    The transfer is emitted when the record is created, but the record is only
    marked delivered when the recipient confirms it. If the child transfer
    bounces, the recipient can retry it after a cooldown, up to a hard cap, so
    the obligation can never silently disappear.
    """
    payout_id: str
    recipient: Address
    amount: u256
    reason: str
    status: str
    attempts: u256
    created_at: u256
    last_attempt_at: u256

    def __init__(self, payout_id: str, recipient: Address, amount: u256, reason: str, now: u256):
        self.payout_id = payout_id
        self.recipient = recipient
        self.amount = amount
        self.reason = reason
        self.status = PAYOUT_PENDING
        self.attempts = u256(1)
        self.created_at = now
        self.last_attempt_at = now


# --- Deterministic helpers ------------------------------------------------

def _now() -> u256:
    """Deterministic per-transaction timestamp (GenVM pins the clock)."""
    import datetime as _dt
    return u256(int(_dt.datetime.now(_dt.timezone.utc).timestamp()))


def _coerce_address(value) -> Address:
    if isinstance(value, Address):
        return value
    if isinstance(value, str):
        return Address(value)
    if isinstance(value, int):
        return Address(value.to_bytes(20, "big"))
    return Address(bytes(value))


def _validate_url(url: str) -> str:
    url = str(url).strip()
    if len(url) > MAX_URL_CHARS:
        raise gl.vm.UserError("source_url too long")
    if not (url.startswith("https://") or url.startswith("http://")):
        raise gl.vm.UserError("source_url must be an http(s) URL")
    return url


def _normalize_marker(value: str) -> str:
    return " ".join(str(value).lower().split())


def _strip_html(raw: str) -> str:
    """Small, dependency-free HTML-to-text pass.

    Keeps the visible text and turns every tag boundary into a space, so a
    marker split by markup (e.g. "Jo<span>hn</span>") is still detected.
    """
    out = []
    in_tag = False
    for ch in raw:
        if ch == "<":
            in_tag = True
            out.append(" ")
        elif ch == ">":
            in_tag = False
            out.append(" ")
        elif not in_tag:
            out.append(ch)
    text = "".join(out)
    text = text.replace("&nbsp;", " ").replace("&amp;", "&")
    text = text.replace("&lt;", "<").replace("&gt;", ">")
    text = text.replace("&quot;", '"').replace("&#39;", "'")
    return " ".join(text.split())


def _normalize_page(raw: str) -> str:
    return _strip_html(raw).lower()


def _parse_json_object(raw):
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        s = raw.strip()
        fence = chr(96) * 3
        if s.startswith(fence):
            first = s.find(chr(10))
            s = s[first + 1:] if first != -1 else s[3:]
            if s.endswith(fence):
                s = s[:-3]
            s = s.strip()
        try:
            data = json.loads(s)
        except (ValueError, TypeError):
            return None
        return data if isinstance(data, dict) else None
    return None


def _as_bool(value):
    """Strict boolean extraction: JSON booleans only, no truthiness."""
    if isinstance(value, bool):
        return value
    return None


def _as_confidence(value) -> int:
    try:
        n = int(value)
    except (ValueError, TypeError):
        return 0
    if n < 0:
        return 0
    if n > 100:
        return 100
    return n


# --- Nondeterministic pipeline -------------------------------------------

def _inspect_erasure(source_url: str, marker: str, subject_label: str) -> dict:
    """Fetch the page and decide, with AI help, whether the marker is still
    published. This is the ONLY function that runs inside a nondet block."""
    try:
        response = gl.nondet.web.get(source_url)
        body = response.body.decode("utf-8")
    except Exception as exc:
        return {"ok": False, "reason": "fetch_failed: " + str(exc)[:160]}

    if len(body.strip()) == 0:
        return {"ok": False, "reason": "empty_document"}

    text = _normalize_page(body)
    target = _normalize_marker(marker)
    literal_found = target in text
    excerpt = ""
    found_at = text.find(target)
    if found_at != -1:
        start = max(0, found_at - 120)
        excerpt = text[start:found_at + len(target) + 120]

    prompt = (
        "You are a privacy compliance auditor checking whether a data controller "
        "still publishes a specific piece of personal data on a public web page.\n"
        "Data subject label: " + subject_label + "\n"
        "Marker that identifies the data subject: " + marker + "\n"
        "Source URL: " + source_url + "\n\n"
        "Visible text of the page:\n" + text[:MAX_SOURCE_BODY_CHARS] + "\n\n"
        "Task: decide whether the marker is published on this page. The marker may "
        "be split by HTML formatting, written with spaced or dotted characters, or "
        "escaped as HTML entities. Do NOT treat a mere substring of an unrelated "
        "word as a match, and do not invent evidence.\n\n"
        "If you report marker_found = true you MUST provide a short verbatim quote "
        "from the page that contains the marker; if you cannot quote it, report "
        "marker_found = false.\n\n"
        "Respond with ONLY a JSON object:\n"
        '{"marker_found": true or false, "confidence": <0-100>, '
        '"excerpt": "<verbatim snippet>", "reasoning": "<one or two sentences>"}'
    )

    try:
        parsed = gl.nondet.exec_prompt(prompt, response_format="json")
    except Exception as exc:
        return {"ok": False, "reason": "llm_failed: " + str(exc)[:160]}

    payload = _parse_json_object(parsed)
    if payload is None:
        return {"ok": False, "reason": "invalid_llm_response"}

    llm_found = _as_bool(payload.get("marker_found"))
    if llm_found is None:
        return {"ok": False, "reason": "marker_found_not_boolean"}

    confidence = _as_confidence(payload.get("confidence", 0))
    quote = str(payload.get("excerpt", ""))[:300]
    reasoning = str(payload.get("reasoning", ""))[:400]

    # AI may only *add* an obfuscated match when it can quote corroborating text.
    if llm_found and not literal_found:
        if target not in _normalize_page(quote):
            llm_found = False
            reasoning = (reasoning + " [uncorroborated AI match rejected]")[:400]

    found = literal_found or llm_found
    if found and excerpt == "":
        excerpt = quote

    return {
        "ok": True,
        "values": {
            "marker_found": found,
            "confidence": confidence,
            "excerpt": excerpt[:MAX_FINDING_CHARS],
            "reasoning": reasoning,
        },
    }


def _verdict_ok(data) -> bool:
    payload = _parse_json_object(data)
    if payload is None:
        return False
    if payload.get("ok") is not True:
        return False
    values = payload.get("values")
    if not isinstance(values, dict):
        return False
    if not isinstance(values.get("marker_found"), bool):
        return False
    confidence = values.get("confidence")
    if confidence is None:
        return False
    try:
        conf = int(confidence)
    except (ValueError, TypeError):
        return False
    return 0 <= conf <= 100


def _consensus_validator(leaders_res, source_url: str, marker: str, subject_label: str) -> bool:
    if not isinstance(leaders_res, gl.vm.Return):
        return False
    leader_data = leaders_res.calldata
    if not isinstance(leader_data, dict):
        return False
    if not _verdict_ok(leader_data):
        return False

    mine = _inspect_erasure(source_url, marker, subject_label)
    if not mine.get("ok"):
        return False

    leader_values = leader_data.get("values", {})
    my_values = mine.get("values", {})

    if leader_values.get("marker_found") != my_values.get("marker_found"):
        return False
    try:
        if abs(int(leader_values.get("confidence", 0)) - int(my_values.get("confidence", 0))) > CONFIDENCE_TOLERANCE:
            return False
    except (ValueError, TypeError):
        return False
    return True


# --- Contract -------------------------------------------------------------

class ErasureProof(gl.Contract):
    controllers: TreeMap[str, ControllerRecord]
    cases: TreeMap[str, ErasureCase]
    payouts: TreeMap[str, Payout]
    controller_count: u256
    case_count: u256
    payout_count: u256
    stale_payouts: u256
    min_bond: u256
    max_penalty_bps: u256
    stale_grace_seconds: u256

    def __init__(self, min_bond: int, max_penalty_bps: int, stale_grace_seconds: int):
        if int(min_bond) <= 0:
            raise gl.vm.UserError("min_bond must be positive")
        if int(max_penalty_bps) <= 0 or int(max_penalty_bps) > MAX_PENALTY_BPS:
            raise gl.vm.UserError("max_penalty_bps out of range")
        grace = int(stale_grace_seconds)
        if grace < MIN_STALE_GRACE_SECONDS or grace > MAX_STALE_GRACE_SECONDS:
            raise gl.vm.UserError("stale_grace_seconds out of range")
        self.controller_count = u256(0)
        self.case_count = u256(0)
        self.payout_count = u256(0)
        self.stale_payouts = u256(0)
        self.min_bond = u256(int(min_bond))
        self.max_penalty_bps = u256(int(max_penalty_bps))
        self.stale_grace_seconds = u256(grace)

    # -- internal ----------------------------------------------------------

    def _controller_or_raise(self, address: Address) -> ControllerRecord:
        record = self.controllers.get(str(address))
        if record is None:
            raise gl.vm.UserError("controller is not registered")
        return record

    def _case_or_raise(self, case_id: str) -> ErasureCase:
        case = self.cases.get(str(case_id))
        if case is None:
            raise gl.vm.UserError("unknown case_id")
        return case

    def _available_bond(self, record: ControllerRecord) -> int:
        return int(record.bond) - int(record.locked)

    def _payout_or_raise(self, payout_id: str) -> Payout:
        payout = self.payouts.get(str(payout_id))
        if payout is None:
            raise gl.vm.UserError("unknown payout_id")
        return payout

    def _open_payout(self, recipient: Address, amount: int, reason: str) -> str:
        """Create a pending obligation, emit the first transfer and keep the
        record open until the recipient confirms delivery."""
        payout_id = str(int(self.payout_count))
        payout = Payout(payout_id, recipient, u256(int(amount)), reason, _now())
        self.payouts[payout_id] = payout
        self.payout_count = self.payout_count + u256(1)
        _EOA(recipient).emit_transfer(value=u256(int(amount)))
        return payout_id

    # -- registration ------------------------------------------------------

    @gl.public.write.payable
    def register_controller(self, name: str) -> dict:
        """Register the caller as a data controller and lock the attached GEN
        as its compliance bond."""
        sender = gl.message.sender_address
        if self.controllers.get(str(sender)) is not None:
            raise gl.vm.UserError("controller already registered")
        name = " ".join(str(name).split())
        if len(name) < 2 or len(name) > MAX_LABEL_CHARS:
            raise gl.vm.UserError("name length out of range")
        value = int(gl.message.value)
        if value < int(self.min_bond):
            raise gl.vm.UserError("bond below minimum")

        record = ControllerRecord(sender, name, u256(value), _now())
        self.controllers[str(sender)] = record
        self.controller_count = self.controller_count + u256(1)
        return {
            "controller": str(sender),
            "name": name,
            "bond": value,
            "available": value,
        }

    @gl.public.write.payable
    def top_up_bond(self) -> dict:
        """Add GEN to the caller's compliance bond."""
        sender = gl.message.sender_address
        record = self._controller_or_raise(sender)
        value = int(gl.message.value)
        if value <= 0:
            raise gl.vm.UserError("send a positive bond amount")
        record.bond = u256(int(record.bond) + value)
        self.controllers[str(sender)] = record
        return {"bond": int(record.bond), "available": self._available_bond(record)}

    # -- cases -------------------------------------------------------------

    @gl.public.write
    def open_case(
        self,
        controller: Address,
        subject_label: str,
        marker: str,
        source_url: str,
        window_seconds: int,
        penalty: int,
    ) -> dict:
        """Open an erasure case. The caller becomes the data subject and locks
        part of the controller's bond as the penalty for non-compliance."""
        subject = gl.message.sender_address
        controller = _coerce_address(controller)
        record = self._controller_or_raise(controller)

        if str(controller) == str(subject):
            raise gl.vm.UserError("controller cannot be the data subject")

        label = " ".join(str(subject_label).split())
        if len(label) < 1 or len(label) > MAX_LABEL_CHARS:
            raise gl.vm.UserError("subject_label length out of range")

        marker = str(marker).strip()
        if len(marker) < MIN_MARKER_CHARS or len(marker) > MAX_MARKER_CHARS:
            raise gl.vm.UserError("marker length out of range")

        url = _validate_url(source_url)

        window = int(window_seconds)
        if window < MIN_WINDOW_SECONDS or window > MAX_WINDOW_SECONDS:
            raise gl.vm.UserError("window_seconds out of range")

        penalty = int(penalty)
        if penalty <= 0:
            raise gl.vm.UserError("penalty must be positive")
        if penalty > self._available_bond(record):
            raise gl.vm.UserError("penalty exceeds the controller's free bond")
        cap = int(record.bond) * int(self.max_penalty_bps) // 10000
        if penalty > cap:
            raise gl.vm.UserError("penalty exceeds the bond penalty cap")

        case_id = str(int(self.case_count))
        now = _now()
        case = ErasureCase(
            case_id, controller, subject, label, marker, url,
            u256(window), u256(penalty), now,
        )
        self.cases[case_id] = case

        record.locked = u256(int(record.locked) + penalty)
        record.cases = record.cases + u256(1)
        self.controllers[str(controller)] = record
        self.case_count = self.case_count + u256(1)

        return {
            "case_id": case_id,
            "controller": str(controller),
            "deadline": int(case.deadline),
            "penalty": penalty,
            "state": case.state,
        }

    @gl.public.write
    def record_remediation(self, case_id: str, note: str) -> dict:
        """Controller records what it did to remediate an open case."""
        case = self._case_or_raise(str(case_id))
        if str(gl.message.sender_address) != str(case.controller):
            raise gl.vm.UserError("only the controller can record remediation")
        if case.state != STATE_OPEN:
            raise gl.vm.UserError("case is not open")
        note = " ".join(str(note).split())
        if len(note) > MAX_NOTE_CHARS:
            raise gl.vm.UserError("note too long")
        case.remediation_note = note
        self.cases[str(case_id)] = case
        return {"case_id": str(case_id), "remediation_note": note}

    @gl.public.write
    def cancel_case(self, case_id: str) -> dict:
        """Data subject withdraws an open case; the locked penalty is released."""
        case = self._case_or_raise(str(case_id))
        if str(gl.message.sender_address) != str(case.subject):
            raise gl.vm.UserError("only the data subject can cancel")
        if case.state != STATE_OPEN:
            raise gl.vm.UserError("case is not open")

        record = self.controllers.get(str(case.controller))
        if record is not None:
            record.locked = u256(int(record.locked) - int(case.penalty))
            self.controllers[str(case.controller)] = record

        case.state = STATE_CANCELLED
        case.finding = "case withdrawn by the data subject"
        self.cases[str(case_id)] = case
        return {"case_id": str(case_id), "state": case.state}

    # -- verification ------------------------------------------------------

    @gl.public.write
    def verify_erasure(self, case_id: str) -> dict:
        """Fetch the source URL with GenLayer consensus and record a verdict.

        - marker absent             -> state "erased" (penalty unlocked)
        - marker present, overdue   -> state "violation" (penalty credited to subject)
        - marker present, in window -> state stays "open" (controller may still fix it)
        """
        case = self._case_or_raise(str(case_id))
        if case.state != STATE_OPEN:
            raise gl.vm.UserError("case is not open")

        source_url = case.source_url
        marker = case.marker
        subject_label = case.subject_label

        def leader_fn():
            return _inspect_erasure(source_url, marker, subject_label)

        def validator_fn(leaders_res):
            return _consensus_validator(leaders_res, source_url, marker, subject_label)

        result = gl.vm.run_nondet_unsafe(leader_fn, validator_fn)

        if not _verdict_ok(result):
            raise gl.vm.UserError("verification indeterminate: validators disagreed")

        values = result["values"]
        found = values["marker_found"]
        if not isinstance(found, bool):
            raise gl.vm.UserError("invalid marker_found flag")

        confidence = _as_confidence(values.get("confidence", 0))
        excerpt = str(values.get("excerpt", ""))[:MAX_FINDING_CHARS]
        reasoning = str(values.get("reasoning", ""))[:400]

        case.checks = case.checks + u256(1)
        case.last_checked_at = _now()
        case.marker_found = found
        case.confidence = u256(confidence)
        case.evidence_excerpt = excerpt

        if not found:
            case.state = STATE_ERASED
            case.finding = "marker no longer published: " + reasoning
            record = self.controllers.get(str(case.controller))
            if record is not None:
                record.locked = u256(int(record.locked) - int(case.penalty))
                self.controllers[str(case.controller)] = record
            self.cases[str(case_id)] = case
            return {
                "case_id": str(case_id),
                "state": case.state,
                "marker_found": False,
                "confidence": confidence,
                "checks": int(case.checks),
            }

        overdue = int(case.last_checked_at) >= int(case.deadline)
        if not overdue:
            case.finding = "marker still published inside the remediation window: " + reasoning
            self.cases[str(case_id)] = case
            return {
                "case_id": str(case_id),
                "state": case.state,
                "marker_found": True,
                "confidence": confidence,
                "deadline": int(case.deadline),
                "checks": int(case.checks),
            }

        record = self.controllers.get(str(case.controller))
        if record is None:
            raise gl.vm.UserError("controller record is missing")
        if int(record.bond) < int(case.penalty):
            raise gl.vm.UserError("bond is insufficient to cover the penalty")

        record.bond = u256(int(record.bond) - int(case.penalty))
        record.locked = u256(int(record.locked) - int(case.penalty))
        record.violations = record.violations + u256(1)
        self.controllers[str(case.controller)] = record

        case.state = STATE_VIOLATION
        case.finding = "erasure not performed before the deadline: " + reasoning
        self.cases[str(case_id)] = case
        return {
            "case_id": str(case_id),
            "state": case.state,
            "marker_found": True,
            "confidence": confidence,
            "penalty": int(case.penalty),
            "checks": int(case.checks),
        }

    @gl.public.write
    def claim_penalty(self, case_id: str) -> dict:
        """Data subject claims the penalty credited by a violation verdict."""
        case = self._case_or_raise(str(case_id))
        if case.state != STATE_VIOLATION:
            raise gl.vm.UserError("no penalty is claimable for this case")
        if case.penalty_paid:
            raise gl.vm.UserError("penalty already paid")
        if str(gl.message.sender_address) != str(case.subject):
            raise gl.vm.UserError("only the data subject can claim the penalty")

        amount = int(case.penalty)
        payout_id = self._open_payout(case.subject, amount, "penalty:" + str(case_id))

        case.state = STATE_PAYING
        case.payout_id = payout_id
        case.finding = (case.finding + " | penalty payout " + payout_id + " pending")[:MAX_FINDING_CHARS]
        self.cases[str(case_id)] = case
        return {
            "case_id": str(case_id),
            "state": case.state,
            "payout_id": payout_id,
            "amount": amount,
            "subject": str(case.subject),
        }

    @gl.public.write
    def withdraw_bond(self, amount: int) -> dict:
        """Controller withdraws free (unlocked) bond."""
        sender = gl.message.sender_address
        record = self._controller_or_raise(sender)
        amount = int(amount)
        if amount <= 0:
            raise gl.vm.UserError("amount must be positive")
        if amount > self._available_bond(record):
            raise gl.vm.UserError("amount exceeds the free bond")

        record.bond = u256(int(record.bond) - amount)
        self.controllers[str(sender)] = record
        payout_id = self._open_payout(sender, amount, "bond")
        return {
            "withdrawn": amount,
            "bond": int(record.bond),
            "payout_id": payout_id,
            "state": "pending",
        }

    # -- payout reconciliation ---------------------------------------------

    @gl.public.write
    def confirm_payout(self, payout_id: str) -> dict:
        """Recipient acknowledges that the transfer arrived.

        This is the only way an obligation becomes "delivered"; a verdict alone
        never marks funds as paid.
        """
        payout = self._payout_or_raise(str(payout_id))
        if str(gl.message.sender_address) != str(payout.recipient):
            raise gl.vm.UserError("only the payout recipient can confirm it")
        if payout.status != PAYOUT_PENDING:
            raise gl.vm.UserError("payout already delivered")

        payout.status = PAYOUT_DELIVERED
        self.payouts[str(payout_id)] = payout

        reason = payout.reason
        if reason.startswith("penalty:"):
            case_id = reason.split(":", 1)[1]
            case = self.cases.get(case_id)
            if case is not None and case.state == STATE_PAYING:
                case.penalty_paid = True
                case.state = STATE_PAID
                self.cases[case_id] = case

        return {
            "payout_id": str(payout_id),
            "status": payout.status,
            "amount": int(payout.amount),
            "recipient": str(payout.recipient),
        }

    @gl.public.write
    def retry_payout(self, payout_id: str) -> dict:
        """Re-emit a pending transfer that never arrived.

        Bounded: recipient only, one attempt per cooldown, at most
        MAX_PAYOUT_ATTEMPTS emits in total.
        """
        payout = self._payout_or_raise(str(payout_id))
        if str(gl.message.sender_address) != str(payout.recipient):
            raise gl.vm.UserError("only the payout recipient can retry it")
        if payout.status != PAYOUT_PENDING:
            raise gl.vm.UserError("payout already delivered")
        if int(payout.attempts) >= MAX_PAYOUT_ATTEMPTS:
            raise gl.vm.UserError("payout retry limit reached")
        now = _now()
        if int(now) < int(payout.last_attempt_at) + RETRY_DELAY_SECONDS:
            raise gl.vm.UserError("payout retry cooldown has not elapsed")

        payout.attempts = payout.attempts + u256(1)
        payout.last_attempt_at = now
        self.payouts[str(payout_id)] = payout
        _EOA(payout.recipient).emit_transfer(value=payout.amount)
        return {
            "payout_id": str(payout_id),
            "attempts": int(payout.attempts),
            "amount": int(payout.amount),
            "status": payout.status,
        }

    @gl.public.write
    def release_expired_case(self, case_id: str) -> dict:
        """Controller recovery for a case the subject abandoned.

        Only after the deadline plus the constructor-set stale grace, and only
        by the controller. The subject has the whole remediation window plus
        the grace to verify and claim; after that the locked penalty must not
        pin the bond forever.
        """
        case = self._case_or_raise(str(case_id))
        if str(gl.message.sender_address) != str(case.controller):
            raise gl.vm.UserError("only the controller can release an expired case")
        if case.state != STATE_OPEN:
            raise gl.vm.UserError("case is not open")
        if int(_now()) < int(case.deadline) + int(self.stale_grace_seconds):
            raise gl.vm.UserError("stale grace period has not elapsed")

        record = self.controllers.get(str(case.controller))
        if record is not None:
            record.locked = u256(int(record.locked) - int(case.penalty))
            self.controllers[str(case.controller)] = record

        case.state = STATE_EXPIRED
        case.finding = "case expired without a settled claim; locked penalty released"
        self.cases[str(case_id)] = case
        return {"case_id": str(case_id), "state": case.state}

    # -- views -------------------------------------------------------------

    @gl.public.view
    def get_payout_count(self) -> u256:
        return self.payout_count

    @gl.public.view
    def get_payout(self, payout_id: str) -> dict:
        payout = self.payouts.get(str(payout_id))
        if payout is None:
            return {}
        return {
            "payout_id": payout.payout_id,
            "recipient": str(payout.recipient),
            "amount": int(payout.amount),
            "reason": payout.reason,
            "status": payout.status,
            "attempts": int(payout.attempts),
            "created_at": int(payout.created_at),
            "last_attempt_at": int(payout.last_attempt_at),
        }

    @gl.public.view
    def get_case_count(self) -> u256:
        return self.case_count

    @gl.public.view
    def get_controller_count(self) -> u256:
        return self.controller_count

    @gl.public.view
    def get_constants(self) -> dict:
        return {
            "min_bond": int(self.min_bond),
            "max_penalty_bps": int(self.max_penalty_bps),
            "min_window_seconds": MIN_WINDOW_SECONDS,
            "max_window_seconds": MAX_WINDOW_SECONDS,
            "min_marker_chars": MIN_MARKER_CHARS,
            "max_marker_chars": MAX_MARKER_CHARS,
            "confidence_tolerance": CONFIDENCE_TOLERANCE,
            "retry_delay_seconds": RETRY_DELAY_SECONDS,
            "max_payout_attempts": MAX_PAYOUT_ATTEMPTS,
            "stale_grace_seconds": int(self.stale_grace_seconds),
        }

    @gl.public.view
    def get_controller(self, address: str) -> dict:
        record = self.controllers.get(str(address))
        if record is None:
            return {}
        return {
            "controller": str(record.address),
            "name": record.name,
            "bond": int(record.bond),
            "locked": int(record.locked),
            "available": int(record.bond) - int(record.locked),
            "cases": int(record.cases),
            "violations": int(record.violations),
            "registered_at": int(record.registered_at),
        }

    @gl.public.view
    def get_available_bond(self, address: str) -> u256:
        record = self.controllers.get(str(address))
        if record is None:
            return u256(0)
        return u256(self._available_bond(record))

    @gl.public.view
    def get_case(self, case_id: str) -> dict:
        case = self.cases.get(str(case_id))
        if case is None:
            return {}
        return {
            "case_id": case.case_id,
            "controller": str(case.controller),
            "subject": str(case.subject),
            "subject_label": case.subject_label,
            "marker": case.marker,
            "source_url": case.source_url,
            "window_seconds": int(case.window_seconds),
            "penalty": int(case.penalty),
            "state": case.state,
            "opened_at": int(case.opened_at),
            "deadline": int(case.deadline),
            "last_checked_at": int(case.last_checked_at),
            "checks": int(case.checks),
            "marker_found": case.marker_found,
            "confidence": int(case.confidence),
            "finding": case.finding,
            "evidence_excerpt": case.evidence_excerpt,
            "remediation_note": case.remediation_note,
            "penalty_paid": case.penalty_paid,
            "payout_id": case.payout_id,
        }

    @gl.public.view
    def get_case_state(self, case_id: str) -> str:
        case = self.cases.get(str(case_id))
        if case is None:
            return ""
        return case.state

    @gl.public.view
    def get_claimable(self, case_id: str) -> u256:
        case = self.cases.get(str(case_id))
        if case is None:
            return u256(0)
        if case.state == STATE_VIOLATION and not case.penalty_paid:
            return case.penalty
        return u256(0)

    @gl.public.view
    def is_overdue(self, case_id: str) -> bool:
        case = self.cases.get(str(case_id))
        if case is None:
            return False
        return int(_now()) >= int(case.deadline)


@gl.evm.contract_interface
class _EOA:
    class View:
        pass

    class Write:
        pass
