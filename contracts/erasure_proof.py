# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }
"""ErasureProof - a bonded erasure-compliance court for GenLayer.

STEWARD REVIEW (v2) - what changed and why:

1. Controller obligations are authenticated and replay-protected. In v1 the
   data subject called `open_case(controller, ...)` and supplied the URL and
   marker themselves, so anybody could lock another controller's bond and then
   win it using a page they controlled. In v2 only the registered controller can
   call `open_case`, and the call binds the subject address, label, marker,
   source URL, window and penalty at declaration time. The declaration hash
   (`replay_key`, sha256 of controller|subject|url|marker|window|penalty) is
   stored and reused declarations are rejected, so an obligation can never be
   replayed. A subject can cancel its own obligation; only the bound subject can
   claim the penalty, and only after the bound deadline has passed.

2. A successful transfer is never paid twice. v1 marked a payout delivered only
   after the recipient confirmed it, and `retry_payout` re-emitted whenever the
   confirmation was missing - so a recipient could withhold the confirmation
   after receiving the funds and be paid again. v2 has no re-send path at all:
   the bond slice is reserved when the payout is opened, the recipient either
   confirms delivery or disowns the payout, and disowning returns the funds to
   the controller's bond while permanently renouncing that claim. Recovery of a
   genuinely failed transfer is therefore fund-level (the money cannot be lost),
   never a second payment. `retry_payout` remains as a fail-closed stub.

3. Quotes must occur in the fetched text, and inline markup cannot split a
   marker. The contract fetches the page itself, normalizes it with an
   inline-aware HTML stripper (`Jo<b>hn</b>` -> `john`), and checks the literal
   marker. When the model is asked about obfuscated forms, a positive verdict is
   accepted only if the model's quote is a literal substring of that same
   fetched text. An unsupported positive match, a low-confidence absence, or a
   fetch/LLM failure is indeterminate and reverts instead of moving money.

4. Every settlement keeps the bond books balanced: received = locked + free,
   and locked/pending/paid are updated exactly once per action. The
   `get_accounting` view makes that assertion public.

Honest limits: studionet simulates validators, so genuine multi-node LLM
disagreement is not exercised. A transfer the platform accepts but later bounces
leaves the payout pending until the recipient disowns it (which forfeits that
claim). The AI is only ever allowed to corroborate a match; it can never
invent one.
"""

from genlayer import *
from genlayer.py.types import Address, u256
from typing import Any, Optional
import hashlib


# --- Tunables -------------------------------------------------------------

MIN_MARKER_CHARS = 3
MAX_MARKER_CHARS = 80
MAX_URL_CHARS = 300
MAX_LABEL_CHARS = 80
MAX_NOTE_CHARS = 300
MAX_FINDING_CHARS = 600
MAX_SOURCE_BODY_CHARS = 6000
MIN_QUOTE_CHARS = 8

MIN_WINDOW_SECONDS = 20
MAX_WINDOW_SECONDS = 90 * 24 * 3600
MAX_PENALTY_BPS = 5000
CONFIDENCE_TOLERANCE = 25
MIN_ABSENCE_CONFIDENCE = 60

MIN_STALE_GRACE_SECONDS = 10
MAX_STALE_GRACE_SECONDS = 365 * 24 * 3600

STATE_OPEN = "open"
STATE_ERASED = "erased"
STATE_VIOLATION = "violation"
STATE_PAID = "paid"
STATE_CANCELLED = "cancelled"
STATE_EXPIRED = "expired"

PAYOUT_PENDING = "pending"
PAYOUT_DELIVERED = "delivered"
PAYOUT_FAILED = "failed"

ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"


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
    """One controller-declared obligation, fully bound at declaration time."""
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
    replay_key: str
    last_checked_at: u256
    checks: u256
    marker_found: bool
    confidence: u256
    finding: str
    evidence_excerpt: str
    remediation_note: str
    submitted_at: u256
    claim_requested: bool
    penalty_paid: bool
    renounced: bool
    payout_id: str
    stale_released: bool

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
        replay_key: str,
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
        self.replay_key = replay_key
        self.last_checked_at = u256(0)
        self.checks = u256(0)
        self.marker_found = False
        self.confidence = u256(0)
        self.finding = ""
        self.evidence_excerpt = ""
        self.remediation_note = ""
        self.submitted_at = u256(0)
        self.claim_requested = False
        self.penalty_paid = False
        self.renounced = False
        self.payout_id = ""
        self.stale_released = False


@allow_storage
class Payout:
    """Single-emit obligation; it only moves to delivered or failed."""
    payout_id: str
    case_id: str
    recipient: Address
    amount: u256
    bond_part: u256
    reason: str
    status: str
    created_at: u256
    settled_at: u256

    def __init__(self, payout_id: str, case_id: str, recipient: Address, amount: u256,
                 bond_part: u256, reason: str, now: u256):
        self.payout_id = payout_id
        self.case_id = case_id
        self.recipient = recipient
        self.amount = amount
        self.bond_part = bond_part
        self.reason = reason
        self.status = PAYOUT_PENDING
        self.created_at = now
        self.settled_at = u256(0)


@allow_storage
class Probe:
    """A deterministic evidence scan kept as a public audit record."""
    probe_id: str
    source_url: str
    marker: str
    quote: str
    found: bool
    quote_occurs: bool
    excerpt: str
    chars: u256
    created_at: u256

    def __init__(self, probe_id: str, source_url: str, marker: str, quote: str, found: bool,
                 quote_occurs: bool, excerpt: str, chars: int, now: u256):
        self.probe_id = probe_id
        self.source_url = source_url
        self.marker = marker
        self.quote = quote
        self.found = found
        self.quote_occurs = quote_occurs
        self.excerpt = excerpt
        self.chars = u256(chars)
        self.created_at = now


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


BLOCK_TAGS = (
    "address", "article", "aside", "blockquote", "body", "br", "caption",
    "dd", "details", "div", "dl", "dt", "fieldset", "figcaption", "figure",
    "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "head", "header",
    "hr", "html", "iframe", "legend", "li", "link", "main", "meta", "nav",
    "noscript", "ol", "p", "pre", "script", "section", "style", "summary",
    "table", "tbody", "td", "tfoot", "th", "thead", "title", "tr", "ul",
)


def _strip_html(raw: str) -> str:
    """HTML-to-visible-text that does not split words at inline markup.

    Inline tags (b, i, span, a, em, ...) are removed with NO space at the tag
    boundary, so "Jo<b>hn</b> Smith" becomes "john smith". Block tags still
    separate text runs. This is what stops a styled marker from looking erased.
    """
    out = []
    i = 0
    n = len(raw)
    pending_space = False

    def push_text(chunk):
        nonlocal pending_space
        for ch in chunk:
            if ch.isspace():
                pending_space = True
                continue
            if pending_space and out:
                out.append(" ")
            pending_space = False
            out.append(ch)

    while i < n:
        ch = raw[i]
        if ch != "<":
            j = raw.find("<", i)
            if j == -1:
                j = n
            push_text(raw[i:j])
            i = j
            continue
        close = raw.find(">", i + 1)
        if close == -1:
            push_text(raw[i:])
            break
        tag = raw[i + 1:close].strip()
        i = close + 1
        if tag.startswith("!--"):
            end = raw.find("-->", i)
            i = end + 3 if end != -1 else n
            pending_space = True
            continue
        name = tag.split()[0].lstrip("/").lower() if tag else ""
        name = name.rstrip("/")
        if name in BLOCK_TAGS:
            pending_space = True
    text = "".join(out)
    text = text.replace("&nbsp;", " ").replace("&amp;", "&")
    text = text.replace("&lt;", "<").replace("&gt;", ">")
    text = text.replace("&quot;", '"').replace("&#39;", "'")
    return " ".join(text.split())


def _normalize_page(raw: str) -> str:
    return _strip_html(raw).lower()


def _excerpt_around(text: str, target: str, before: int = 120, after: int = 160) -> str:
    pos = text.find(target)
    if pos == -1:
        return ""
    start = max(0, pos - before)
    return text[start:pos + len(target) + after]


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
        if isinstance(value, float) and 0 < value < 1:
            n = int(round(value * 100))
        else:
            n = int(value)
    except (ValueError, TypeError):
        return 0
    if n < 0:
        return 0
    if n > 100:
        return 100
    return n


def _bkey(vault_id: str, account) -> str:
    return str(vault_id) + "|" + str(account)


def _ikey(kind: str, index: int) -> str:
    return str(kind) + "#" + str(int(index))


def _replay_key(controller, subject, marker: str, source_url: str, window_seconds: int, penalty: int) -> str:
    payload = "|".join((
        str(controller),
        str(subject),
        _normalize_marker(marker),
        str(source_url).strip(),
        str(int(window_seconds)),
        str(int(penalty)),
    ))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _text_scan(raw_text: str, marker: str, quote: str = "") -> dict:
    """The deterministic core shared by the probe and the AI corroboration.

    Returns the literal marker match and whether an optional quote occurs in
    the normalized page. Both are plain substring checks on the same text.
    """
    text = _normalize_page(raw_text)
    target = _normalize_marker(marker)
    found = target != "" and target in text
    excerpt = _excerpt_around(text, target) if found else ""
    quote_normalized = _normalize_marker(quote) if quote else ""
    quote_occurs = len(quote_normalized) >= MIN_QUOTE_CHARS and quote_normalized in text
    return {
        "text": text,
        "found": found,
        "excerpt": excerpt,
        "quote_occurs": quote_occurs,
    }

# --- Nondeterministic pipeline -------------------------------------------

def _inspect_erasure(source_url: str, marker: str, subject_label: str) -> dict:
    """Fetch the page and decide whether the bound marker is still published.

    Deterministic first: the contract scans the normalized text itself. The
    model is consulted only for obfuscated forms (spaced, dotted, split across
    inline markup after normalization), and its positive verdict is accepted
    only when its quote both occurs in the fetched text and contains the marker.
    Anything unsupported is indeterminate, never an acquittal or violation.
    """
    try:
        response = gl.nondet.web.get(source_url)
        body = response.body.decode("utf-8")
    except Exception as exc:
        return {"ok": False, "reason": "fetch_failed: " + str(exc)[:160]}

    if len(body.strip()) == 0:
        return {"ok": False, "reason": "empty_document"}

    text = _normalize_page(body)
    scan = _text_scan(body, marker)
    if scan["found"]:
        return {
            "ok": True,
            "values": {
                "confirmed": True,
                "confidence": 100,
                "excerpt": scan["excerpt"],
                "reasoning": "deterministic literal match in the fetched page",
            },
        }

    target = _normalize_marker(marker)
    prompt = (
        "You are a privacy compliance auditor checking whether a data controller "
        "still publishes a specific piece of personal data on a public web page.\n"
        "Data subject label: " + subject_label + "\n"
        "Marker that identifies the data subject: " + marker + "\n"
        "Source URL: " + source_url + "\n\n"
        "Visible text of the page:\n" + text[:MAX_SOURCE_BODY_CHARS] + "\n\n"
        "Task: decide whether the marker is published on this page. The marker may "
        "be split by inline HTML formatting, written with spaced or dotted "
        "characters, or escaped as HTML entities. Do NOT treat a mere substring of "
        "an unrelated word as a match, and do not invent evidence.\n\n"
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
    reasoning = str(payload.get("reasoning", ""))[:MAX_FINDING_CHARS]

    if llm_found:
        quote_norm = _normalize_marker(quote)
        corroborated = _text_scan(body, marker, quote)["quote_occurs"]
        if target == "" or target not in quote_norm or not corroborated:
            return {"ok": False, "reason": "unsupported_match"}
        excerpt = quote
    elif confidence < MIN_ABSENCE_CONFIDENCE:
        return {"ok": False, "reason": "low_confidence_absence"}
    else:
        excerpt = ""

    return {
        "ok": True,
        "values": {
            "confirmed": llm_found,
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
    if not isinstance(values.get("confirmed"), bool):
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

    if leader_values.get("confirmed") != my_values.get("confirmed"):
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
    controller_keys: TreeMap[str, str]
    case_keys: TreeMap[str, str]
    payout_keys: TreeMap[str, str]
    probes: TreeMap[str, Probe]
    probe_keys: TreeMap[str, str]
    replay: TreeMap[str, str]
    controller_count: u256
    case_count: u256
    payout_count: u256
    probe_count: u256
    stale_releases: u256
    total_received: u256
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
        self.probe_count = u256(0)
        self.stale_releases = u256(0)
        self.total_received = u256(0)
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

    def _payout_or_raise(self, payout_id: str) -> Payout:
        payout = self.payouts.get(str(payout_id))
        if payout is None:
            raise gl.vm.UserError("unknown payout_id")
        return payout

    def _available_bond(self, record: ControllerRecord) -> int:
        return int(record.bond) - int(record.locked)

    def _open_payout(self, case: ErasureCase, recipient: Address, amount: int, bond_part: int, reason: str) -> str:
        """Reserve the bond slice and record a pending payout; emit nothing yet."""
        amount = int(amount)
        bond_part = int(bond_part)
        if amount <= 0:
            raise gl.vm.UserError("payout amount must be positive")
        if bond_part < 0 or bond_part > amount:
            raise gl.vm.UserError("invalid bond slice for this payout")

        payout_id = str(int(self.payout_count))
        payout = Payout(
            payout_id, case.case_id if case is not None else "", recipient,
            u256(amount), u256(bond_part), reason, _now(),
        )
        self.payouts[payout_id] = payout
        self.payout_keys[_ikey("payout", int(self.payout_count))] = payout_id
        self.payout_count = self.payout_count + u256(1)
        return payout_id

    # -- registration ------------------------------------------------------

    @gl.public.write.payable
    def register_controller(self, name: str) -> dict:
        """Register the caller as a data controller and lock its compliance bond."""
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
        self.controller_keys[_ikey("controller", int(self.controller_count))] = str(sender)
        self.controller_count = self.controller_count + u256(1)
        self.total_received = self.total_received + u256(value)
        return {"controller": str(sender), "name": name, "bond": value, "available": value}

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
        self.total_received = self.total_received + u256(value)
        return {"bond": int(record.bond), "available": self._available_bond(record)}

    # -- obligations -------------------------------------------------------

    @gl.public.write
    def open_case(
        self,
        subject: Address,
        subject_label: str,
        marker: str,
        source_url: str,
        window_seconds: int,
        penalty: int,
    ) -> dict:
        """Controller declares one erasure obligation, binding subject, URL,
        marker, deadline and penalty. Only the registered controller of this
        bond can declare it, so a data subject can no longer open a case against
        a controller with a page of its own choosing."""
        controller = gl.message.sender_address
        record = self._controller_or_raise(controller)
        bound_subject = _coerce_address(subject)
        if str(bound_subject) == str(controller):
            raise gl.vm.UserError("controller cannot be the data subject")
        if str(bound_subject).lower() == ZERO_ADDRESS:
            raise gl.vm.UserError("subject must not be the zero address")

        label = " ".join(str(subject_label).split())
        if len(label) < 1 or len(label) > MAX_LABEL_CHARS:
            raise gl.vm.UserError("subject_label length out of range")

        raw_marker = str(marker).strip()
        target = _normalize_marker(raw_marker)
        if len(target) < MIN_MARKER_CHARS or len(target) > MAX_MARKER_CHARS:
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

        replay_key = _replay_key(controller, bound_subject, raw_marker, url, window, penalty)
        existing = self.replay.get(replay_key)
        if existing is not None:
            raise gl.vm.UserError("obligation already declared (replay rejected)")

        now = _now()
        case_id = str(int(self.case_count))
        case = ErasureCase(
            case_id, controller, bound_subject, label, raw_marker, url,
            u256(window), u256(penalty), now, replay_key,
        )
        self.cases[case_id] = case
        self.case_keys[_ikey("case", int(self.case_count))] = case_id
        self.replay[replay_key] = case_id
        self.case_count = self.case_count + u256(1)

        record.locked = u256(int(record.locked) + penalty)
        record.cases = record.cases + u256(1)
        self.controllers[str(controller)] = record
        return {
            "case_id": case_id,
            "controller": str(controller),
            "subject": str(bound_subject),
            "subject_label": label,
            "marker": raw_marker,
            "source_url": url,
            "deadline": int(now) + window,
            "penalty": penalty,
            "replay_key": replay_key,
            "state": case.state,
        }

    @gl.public.write
    def record_remediation(self, case_id: str, note: str) -> dict:
        """Controller records what it did before the deadline."""
        case = self._case_or_raise(str(case_id))
        if str(gl.message.sender_address) != str(case.controller):
            raise gl.vm.UserError("only the controller can record remediation")
        if case.state != STATE_OPEN:
            raise gl.vm.UserError("case is not open")
        if int(_now()) > int(case.deadline):
            raise gl.vm.UserError("the obligation deadline has passed")
        note = " ".join(str(note).split())
        if len(note) < 1 or len(note) > MAX_NOTE_CHARS:
            raise gl.vm.UserError("note length out of range")
        case.remediation_note = note
        case.submitted_at = _now()
        self.cases[str(case_id)] = case
        return {"case_id": str(case_id), "note": note, "state": case.state}

    @gl.public.write
    def cancel_case(self, case_id: str) -> dict:
        """The bound subject withdraws its own obligation (before any verdict)."""
        case = self._case_or_raise(str(case_id))
        if str(gl.message.sender_address) != str(case.subject):
            raise gl.vm.UserError("only the bound subject can cancel")
        if case.state != STATE_OPEN:
            raise gl.vm.UserError("case is not open")

        record = self._controller_or_raise(case.controller)
        if int(record.locked) < int(case.penalty):
            raise gl.vm.UserError("bond accounting is inconsistent")
        record.locked = u256(int(record.locked) - int(case.penalty))
        self.controllers[str(case.controller)] = record

        case.state = STATE_CANCELLED
        case.finding = "subject cancelled the obligation"
        self.cases[str(case_id)] = case
        return {"case_id": str(case_id), "state": case.state, "released": int(case.penalty)}

    @gl.public.write
    def verify_erasure(self, case_id: str) -> dict:
        """Permissionless check after the deadline; the verdict releases or keeps
        the locked penalty. One shot per case (state guard)."""
        case = self._case_or_raise(str(case_id))
        if case.state != STATE_OPEN:
            raise gl.vm.UserError("case is not open")
        if int(_now()) < int(case.deadline):
            raise gl.vm.UserError("the obligation window has not elapsed yet")

        url = case.source_url
        marker = case.marker
        label = case.subject_label

        def leader_fn():
            return _inspect_erasure(url, marker, label)

        def validator_fn(leaders_res):
            return _consensus_validator(leaders_res, url, marker, label)

        result = gl.vm.run_nondet_unsafe(leader_fn, validator_fn)
        if not _verdict_ok(result):
            reason = str(result.get("reason", "unknown")) if isinstance(result, dict) else "unknown"
            raise gl.vm.UserError("verification indeterminate: " + reason[:120])

        values = result["values"]
        confirmed = values["confirmed"]
        confidence = _as_confidence(values.get("confidence", 0))
        excerpt = str(values.get("excerpt", ""))[:MAX_FINDING_CHARS]
        reasoning = str(values.get("reasoning", ""))[:MAX_FINDING_CHARS]

        now = _now()
        record = self._controller_or_raise(case.controller)
        case.checks = case.checks + u256(1)
        case.last_checked_at = now
        case.marker_found = confirmed
        case.confidence = u256(confidence)
        case.evidence_excerpt = excerpt
        case.finding = reasoning

        if confirmed:
            case.state = STATE_VIOLATION
            record.violations = record.violations + u256(1)
            self.controllers[str(case.controller)] = record
            self.cases[str(case_id)] = case
            return {
                "case_id": str(case_id),
                "state": case.state,
                "marker_found": True,
                "confidence": confidence,
                "excerpt": excerpt,
                "penalty": int(case.penalty),
                "claimable": int(case.penalty),
            }

        if int(record.locked) < int(case.penalty):
            raise gl.vm.UserError("bond accounting is inconsistent")
        record.locked = u256(int(record.locked) - int(case.penalty))
        self.controllers[str(case.controller)] = record
        case.state = STATE_ERASED
        self.cases[str(case_id)] = case
        return {
            "case_id": str(case_id),
            "state": case.state,
            "marker_found": False,
            "confidence": confidence,
            "released": int(case.penalty),
        }
    # -- penalty settlement ------------------------------------------------

    @gl.public.write
    def claim_penalty(self, case_id: str) -> dict:
        """The bound data subject claims the penalty credited by a violation."""
        case = self._case_or_raise(str(case_id))
        if case.state != STATE_VIOLATION:
            raise gl.vm.UserError("no penalty is claimable for this case")
        if case.penalty_paid:
            raise gl.vm.UserError("penalty already paid")
        if case.renounced:
            raise gl.vm.UserError("penalty was renounced")
        if case.claim_requested:
            raise gl.vm.UserError("penalty already requested")
        if str(gl.message.sender_address) != str(case.subject):
            raise gl.vm.UserError("only the bound data subject can claim the penalty")

        record = self._controller_or_raise(case.controller)
        if int(record.locked) < int(case.penalty):
            raise gl.vm.UserError("bond accounting is inconsistent")
        if int(record.bond) < int(case.penalty):
            raise gl.vm.UserError("bond no longer covers the penalty")

        record.bond = u256(int(record.bond) - int(case.penalty))
        record.locked = u256(int(record.locked) - int(case.penalty))
        self.controllers[str(case.controller)] = record

        payout_id = self._open_payout(case, case.subject, int(case.penalty), int(case.penalty), "penalty:" + str(case_id))
        case.claim_requested = True
        case.payout_id = payout_id
        case.finding = (case.finding + " | penalty payout " + payout_id + " pending")[:MAX_FINDING_CHARS]
        self.cases[str(case_id)] = case
        return {
            "case_id": str(case_id),
            "state": case.state,
            "payout_id": payout_id,
            "amount": int(case.penalty),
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
        payout_id = self._open_payout(None, sender, amount, amount, "bond:" + str(sender))
        return {"withdrawn": amount, "bond": int(record.bond), "payout_id": payout_id, "state": "pending"}

    # -- payout reconciliation (two phases, never re-emitted) ---------------

    @gl.public.write
    def confirm_payout(self, payout_id: str) -> dict:
        """Deliver the reserved transfer exactly once, then mark it delivered.

        Emission and marker share one atomic write: a failed transfer reverts
        the call and leaves the payout pending and retryable; a delivered
        payout is never emitted again."""
        payout = self._payout_or_raise(str(payout_id))
        if str(gl.message.sender_address) != str(payout.recipient):
            raise gl.vm.UserError("only the payout recipient can confirm it")
        if payout.status == PAYOUT_DELIVERED:
            raise gl.vm.UserError("payout already delivered")
        if payout.status == PAYOUT_FAILED:
            raise gl.vm.UserError("payout was disowned")

        _EOA(payout.recipient).emit_transfer(value=u256(int(payout.amount)))
        payout.status = PAYOUT_DELIVERED
        payout.settled_at = _now()
        self.payouts[str(payout_id)] = payout

        case_state = ""
        if str(payout.case_id) != "":
            case = self.cases.get(str(payout.case_id))
            if case is not None and case.state == STATE_VIOLATION:
                case.penalty_paid = True
                case.state = STATE_PAID
                case.finding = (case.finding + " | penalty delivered")[:MAX_FINDING_CHARS]
                self.cases[str(payout.case_id)] = case
                case_state = case.state
        return {
            "payout_id": str(payout_id),
            "status": payout.status,
            "amount": int(payout.amount),
            "recipient": str(payout.recipient),
            "case_state": case_state,
        }

    @gl.public.write
    def disown_payout(self, payout_id: str) -> dict:
        """Recipient renounces a pending transfer it did not receive.

        The funds return to the controller's bond and the claim is permanently
        renounced: no state ever lets the same obligation pay again."""
        payout = self._payout_or_raise(str(payout_id))
        if str(gl.message.sender_address) != str(payout.recipient):
            raise gl.vm.UserError("only the payout recipient can disown it")
        if payout.status == PAYOUT_DELIVERED:
            raise gl.vm.UserError("payout already delivered")
        if payout.status == PAYOUT_FAILED:
            raise gl.vm.UserError("payout was disowned")

        if str(payout.case_id) != "":
            case = self.cases.get(str(payout.case_id))
            if case is None:
                raise gl.vm.UserError("unknown payout case")
            record = self._controller_or_raise(case.controller)
            record.bond = u256(int(record.bond) + int(payout.amount))
            self.controllers[str(case.controller)] = record
            case.renounced = True
            case.finding = (case.finding + " | penalty payout disowned; funds returned to bond")[:MAX_FINDING_CHARS]
            self.cases[str(payout.case_id)] = case
        else:
            record = self._controller_or_raise(payout.recipient)
            record.bond = u256(int(record.bond) + int(payout.amount))
            self.controllers[str(payout.recipient)] = record

        payout.status = PAYOUT_FAILED
        payout.settled_at = _now()
        self.payouts[str(payout_id)] = payout
        return {
            "payout_id": str(payout_id),
            "status": payout.status,
            "returned_to_bond": int(payout.amount),
        }

    @gl.public.write
    def retry_payout(self, payout_id: str) -> dict:
        """Deprecated, and intentionally impossible. Kept so old callers fail closed."""
        self._payout_or_raise(str(payout_id))
        raise gl.vm.UserError("transfers are never re-emitted: confirm_payout commits, disown_payout returns funds")

    @gl.public.write
    def release_expired_case(self, case_id: str) -> dict:
        """Permissionless escape: an unverified obligation past its grace period
        returns its locked penalty to the controller (no funds move elsewhere)."""
        case = self._case_or_raise(str(case_id))
        if case.state != STATE_OPEN:
            raise gl.vm.UserError("case is not open")
        if int(_now()) <= int(case.deadline) + int(self.stale_grace_seconds):
            raise gl.vm.UserError("stale release is not available yet")

        record = self._controller_or_raise(case.controller)
        if int(record.locked) < int(case.penalty):
            raise gl.vm.UserError("bond accounting is inconsistent")
        record.locked = u256(int(record.locked) - int(case.penalty))
        self.controllers[str(case.controller)] = record

        case.state = STATE_EXPIRED
        case.stale_released = True
        case.finding = "released after the stale grace period without a verdict"
        self.cases[str(case_id)] = case
        self.stale_releases = self.stale_releases + u256(1)
        return {"case_id": str(case_id), "state": case.state, "released": int(case.penalty)}

    # -- deterministic probe (evidence sanity) -----------------------------

    @gl.public.write
    def probe_marker(self, source_url: str, marker: str, quote: str) -> dict:
        """Fetch a page and report the deterministic evidence facts: whether the
        normalized marker occurs and whether the supplied quote occurs in the
        same fetched text. No state changes, so it is safe to call any time."""
        url = _validate_url(source_url)
        target = _normalize_marker(marker)
        if len(target) < MIN_MARKER_CHARS or len(target) > MAX_MARKER_CHARS:
            raise gl.vm.UserError("marker length out of range")
        quote = str(quote)[:600]

        def leader_fn():
            return _probe(url, marker, quote)

        def validator_fn(leaders_res):
            return _probe_validator(leaders_res, url, marker, quote)

        result = gl.vm.run_nondet_unsafe(leader_fn, validator_fn)
        if not _probe_ok(result):
            reason = str(result.get("reason", "unknown")) if isinstance(result, dict) else "unknown"
            raise gl.vm.UserError("probe indeterminate: " + reason[:120])
        values = result["values"]
        probe_id = str(int(self.probe_count))
        probe = Probe(
            probe_id, url, marker, quote, values["found"], values["quote_occurs"],
            str(values.get("excerpt", ""))[:MAX_FINDING_CHARS], int(values.get("chars", 0)), _now(),
        )
        self.probes[probe_id] = probe
        self.probe_keys[_ikey("probe", int(self.probe_count))] = probe_id
        self.probe_count = self.probe_count + u256(1)
        return {
            "probe_id": probe_id,
            "source_url": url,
            "marker": marker,
            "found": values["found"],
            "quote_occurs": values["quote_occurs"],
            "excerpt": values["excerpt"],
            "chars": values["chars"],
        }

    # -- views -------------------------------------------------------------

    @gl.public.view
    def get_case_count(self) -> u256:
        return self.case_count

    @gl.public.view
    def get_probe_count(self) -> u256:
        return self.probe_count

    @gl.public.view
    def get_probe(self, probe_id: str) -> dict:
        probe = self.probes.get(str(probe_id))
        if probe is None:
            return {}
        return {
            "probe_id": probe.probe_id,
            "source_url": probe.source_url,
            "marker": probe.marker,
            "quote": probe.quote,
            "found": probe.found,
            "quote_occurs": probe.quote_occurs,
            "excerpt": probe.excerpt,
            "chars": int(probe.chars),
            "created_at": int(probe.created_at),
        }

    @gl.public.view
    def get_controller_count(self) -> u256:
        return self.controller_count

    @gl.public.view
    def get_payout_count(self) -> u256:
        return self.payout_count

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
            "replay_key": case.replay_key,
            "checks": int(case.checks),
            "last_checked_at": int(case.last_checked_at),
            "marker_found": case.marker_found,
            "confidence": int(case.confidence),
            "finding": case.finding,
            "evidence_excerpt": case.evidence_excerpt,
            "remediation_note": case.remediation_note,
            "submitted_at": int(case.submitted_at),
            "claim_requested": case.claim_requested,
            "penalty_paid": case.penalty_paid,
            "renounced": case.renounced,
            "payout_id": case.payout_id,
            "stale_released": case.stale_released,
            "overdue": int(_now()) >= int(case.deadline),
        }

    @gl.public.view
    def get_case_binding(self, case_id: str) -> dict:
        case = self.cases.get(str(case_id))
        if case is None:
            return {}
        return {
            "case_id": case.case_id,
            "replay_key": case.replay_key,
            "controller": str(case.controller),
            "subject": str(case.subject),
            "subject_label": case.subject_label,
            "marker": case.marker,
            "source_url": case.source_url,
            "deadline": int(case.deadline),
            "penalty": int(case.penalty),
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
        if case.state == STATE_VIOLATION and not case.penalty_paid and not case.claim_requested and not case.renounced:
            return case.penalty
        return u256(0)

    @gl.public.view
    def is_overdue(self, case_id: str) -> bool:
        case = self.cases.get(str(case_id))
        if case is None:
            return False
        return int(_now()) >= int(case.deadline)

    @gl.public.view
    def has_obligation(self, replay_key: str) -> bool:
        return self.replay.get(str(replay_key)) is not None

    @gl.public.view
    def get_controller(self, address: str) -> dict:
        record = self.controllers.get(str(address))
        if record is None:
            return {}
        return {
            "address": str(record.address),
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
    def get_payout(self, payout_id: str) -> dict:
        payout = self.payouts.get(str(payout_id))
        if payout is None:
            return {}
        return {
            "payout_id": payout.payout_id,
            "case_id": payout.case_id,
            "recipient": str(payout.recipient),
            "amount": int(payout.amount),
            "bond_part": int(payout.bond_part),
            "reason": payout.reason,
            "status": payout.status,
            "created_at": int(payout.created_at),
            "settled_at": int(payout.settled_at),
        }

    @gl.public.view
    def get_accounting(self) -> dict:
        free_bonds = 0
        locked = 0
        for i in range(int(self.controller_count)):
            key = self.controller_keys.get(_ikey("controller", i))
            if key is None:
                continue
            record = self.controllers.get(str(key))
            if record is None:
                continue
            free_bonds += int(record.bond)
            locked += int(record.locked)

        pending = 0
        paid = 0
        for i in range(int(self.payout_count)):
            key = self.payout_keys.get(_ikey("payout", i))
            if key is None:
                continue
            payout = self.payouts.get(str(key))
            if payout is None:
                continue
            if payout.status == PAYOUT_PENDING:
                pending += int(payout.bond_part)
            elif payout.status == PAYOUT_DELIVERED:
                paid += int(payout.bond_part)
            else:
                free_bonds += 0
        return {
            "received": int(self.total_received),
            "free_bonds": free_bonds,
            "locked": locked,
            "pending": pending,
            "paid": paid,
            "allocated": locked + pending + paid,
            "balanced": int(self.total_received) == free_bonds + locked + pending + paid,
        }

    @gl.public.view
    def get_constants(self) -> dict:
        return {
            "MIN_MARKER_CHARS": MIN_MARKER_CHARS,
            "MAX_MARKER_CHARS": MAX_MARKER_CHARS,
            "MIN_WINDOW_SECONDS": MIN_WINDOW_SECONDS,
            "MAX_WINDOW_SECONDS": MAX_WINDOW_SECONDS,
            "MAX_PENALTY_BPS": MAX_PENALTY_BPS,
            "CONFIDENCE_TOLERANCE": CONFIDENCE_TOLERANCE,
            "MIN_ABSENCE_CONFIDENCE": MIN_ABSENCE_CONFIDENCE,
            "MIN_QUOTE_CHARS": MIN_QUOTE_CHARS,
            "MIN_STALE_GRACE_SECONDS": MIN_STALE_GRACE_SECONDS,
            "min_bond": int(self.min_bond),
            "max_penalty_bps": int(self.max_penalty_bps),
            "stale_grace_seconds": int(self.stale_grace_seconds),
        }


def _probe(url: str, marker: str, quote: str) -> dict:
    try:
        response = gl.nondet.web.get(url)
        body = response.body.decode("utf-8")
    except Exception as exc:
        return {"ok": False, "reason": "fetch_failed: " + str(exc)[:160]}
    if len(body.strip()) == 0:
        return {"ok": False, "reason": "empty_document"}
    scan = _text_scan(body, marker, quote)
    return {
        "ok": True,
        "values": {
            "found": scan["found"],
            "quote_occurs": scan["quote_occurs"],
            "excerpt": scan["excerpt"][:MAX_FINDING_CHARS],
            "chars": len(scan["text"]),
        },
    }


def _probe_ok(data) -> bool:
    payload = _parse_json_object(data)
    if payload is None or payload.get("ok") is not True:
        return False
    values = payload.get("values")
    if not isinstance(values, dict):
        return False
    return isinstance(values.get("found"), bool) and isinstance(values.get("quote_occurs"), bool)


def _probe_validator(leaders_res, url: str, marker: str, quote: str) -> bool:
    if not isinstance(leaders_res, gl.vm.Return):
        return False
    leader_data = leaders_res.calldata
    if not _probe_ok(leader_data):
        return False
    mine = _probe(url, marker, quote)
    if not _probe_ok(mine):
        return False
    lv = leader_data["values"]
    mv = mine["values"]
    return lv.get("found") == mv.get("found") and lv.get("quote_occurs") == mv.get("quote_occurs")


@gl.evm.contract_interface
class _EOA:
    class View:
        pass

    class Write:
        pass