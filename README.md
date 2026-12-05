# ErasureProof

**An escrow-backed erasure-compliance court for the open web.**

A controller registers a bonded identity, then declares a remediation
obligation that binds one data subject, one public URL, one marker, one
deadline and one penalty. GenLayer validators fetch the page and agree on
whether the marker is really gone. If it is still there when the deadline
passes, the bound subject claims part of the controller's bond.

| | |
|---|---|
| Network | GenLayer Studio (studionet) |
| Contract (v2) | `0x9c62B249741Dc97C1E9Aeeb26F315B749BC43988` |
| Explorer | https://explorer-studio.genlayer.com/address/0x9c62B249741Dc97C1E9Aeeb26F315B749BC43988 |
| Deploy tx | `0x938e54f0c77319fbd16d5b03a494f6b688da49bb114bfa273d5074abd1613a3b` |
| Deployer | `0xEb97bf78b17BC9bdE4cEc955f27F95B14E221B6d` |
| Constructor | `min_bond = 500`, `max_penalty_bps = 5000` (50% of the bond), `stale_grace_seconds = 30` |
| On-chain suite | 61/61 checks passed |
| Source | `contracts/erasure_proof.py` |

v1 (archived, superseded) lived at
`0x9ba341Ff2cC09Fe7c0B223e84DF16836261FFe36`.

---

## Steward review: what v2 fixes

1. **Obligations are authenticated and replay-protected.** v1 let the data
   subject call `open_case(controller, ...)` and choose the URL and marker, so
   anyone could lock a stranger's bond and then win it with a page they
   controlled. v2 inverts the flow: only the registered controller can declare
   an obligation, and the declaration binds the subject address, subject label,
   marker, source URL, window and penalty at that moment. The declaration hash
   (`replay_key = sha256(controller|subject|url|marker|window|penalty)`) is
   stored in `has_obligation`, so the same obligation can never be declared
   twice. The subject cannot move the marker, deadline or penalty afterwards,
   only the bound subject can claim, and only after that bound deadline.

2. **A successful transfer is never paid twice.** v1 emitted when the payout was
   opened and re-emitted through `retry_payout` whenever the confirmation was
   missing, so a recipient could receive once and be paid again by staying
   quiet. v2 has no re-send path and no early emission: opening a payout only
   reserves the bond slice, and `confirm_payout` emits the transfer and marks
   it delivered in one atomic write. If the emission fails the whole call
   reverts, the payout stays pending and the recipient can retry; a delivered
   payout is never emitted again. `disown_payout` is an honest "not received":
   it returns the slice to the controller's bond and permanently renounces that
   claim. `retry_payout` still exists but always reverts with the policy text.

3. **Quotes must occur in the fetched text, and markup cannot split a marker.**
   The contract fetches the page itself, strips HTML with an inline-aware
   normalizer (`Jo<b>hn</b> Sm<i>i</i>th` -> `john smith`), and checks the
   literal marker. A model verdict is accepted only if its quote is a literal
   substring of that same freshly fetched text; an uncorroborated positive, a
   low-confidence absence, or a fetch/LLM failure is indeterminate and reverts
   instead of moving money. `probe_marker` exposes the deterministic part
   (marker present? quote present?) as a stored, repeatable on-chain record.

4. **The bond books stay balanced.** `get_accounting()` reports
   `received`, `free_bonds`, `locked`, `pending`, `paid`, `allocated` and
   `balanced = (received == free_bonds + locked + pending + paid)`; every
   action updates exactly one side of that identity.

---

## Lifecycle

```
controller                          validators                subject
  |-- register_controller(name) ---->|                          |
  |-- open_case(subject, marker, --->|                          |
  |     url, window, penalty)        |  (binds + locks penalty)  |
  |-- record_remediation(note) ----->|                          |
  |                                  |                          |
  |        (deadline passes)         |                          |
  |-- verify_erasure(case) --------->|  fetch, normalize,       |
  |                                  |  marker? quote?          |
  |                                  |                          |
  |     marker gone -> erased (bond released, no payout)        |
  |     marker present -> violation (penalty locked)            |
  |                                  |           claim_penalty() |
  |                                  |<-- payout pending -------|
  |                                  |    confirm_payout() emits |
```

### States

| state | meaning |
|---|---|
| `open` | declared, penalty locked, deadline running |
| `erased` | verified clean: bond released, nothing payable |
| `violation` | marker still present after the deadline: penalty claimable by the bound subject |
| `paid` | penalty payout delivered |
| `cancelled` | the bound subject withdrew the obligation before any verdict |
| `expired` | released by the controller after deadline + grace, only while never verified |

---

## Economics

* The controller bonds at least `min_bond` at registration; the bond is the
  only collateral and can be topped up.
* Each case locks `penalty` from the available bond, and
  `penalty <= bond * max_penalty_bps / 10000`. Locked funds cannot be
  withdrawn; a violation debits the bond and pays the subject.
* An `erased` verdict releases the lock and pays nothing.
* A cancelled or expired case releases its lock.

---

## API

### Writes

| method | caller | value | description |
|---|---|---|---|
| `register_controller(name)` | anyone | bond | registers a bonded controller |
| `top_up_bond()` | controller | amount | adds to the free bond |
| `open_case(subject, label, marker, source_url, window, penalty)` | controller | - | binds and locks an erasure obligation |
| `record_remediation(case_id, note)` | controller | - | records what was done, before the deadline |
| `verify_erasure(case_id)` | anyone | - | permissionless adjudication after the deadline |
| `claim_penalty(case_id)` | bound subject | - | reserves the penalty as a pending payout |
| `confirm_payout(payout_id)` | payout recipient | - | emits the reserved transfer and marks it delivered, atomically |
| `disown_payout(payout_id)` | payout recipient | - | renounces an unreceived payout; funds return to the bond |
| `retry_payout(payout_id)` | payout recipient | - | always reverts: a payout is never re-emitted |
| `cancel_case(case_id)` | bound subject | - | withdraws its own obligation before a verdict |
| `withdraw_bond(amount)` | controller | - | withdraws free bond as a pending payout |
| `release_expired_case(case_id)` | controller | - | releases a lock after deadline + grace, only if never verified |
| `probe_marker(source_url, marker, quote)` | anyone | - | stores the deterministic evidence facts |

### Views

| method | returns |
|---|---|
| `get_constants()` | tunables |
| `get_accounting()` | received, free_bonds, locked, pending, paid, allocated, balanced |
| `get_case(case_id)` | full case record incl. finding and evidence excerpt |
| `get_case_binding(case_id)` | the bound subject, marker, URL, window, penalty, replay key |
| `get_case_state(case_id)` / `is_overdue(case_id)` / `get_claimable(case_id)` | state helpers |
| `has_obligation(replay_key)` | replay protection |
| `get_controller(address)` / `get_available_bond(address)` | bond book |
| `get_payout(payout_id)` / `get_payout_count()` | obligations |
| `get_probe(probe_id)` / `get_probe_count()` | stored evidence probes |

Errors are `gl.vm.UserError` with stable messages (`controller is not
registered`, `obligation already declared (replay rejected)`, `only the bound
data subject can claim the penalty`, ...), so integrators can match on them.

---

## Security model

* **Per-case locks.** `locked` is incremented on declaration and released by
  exactly one terminal action; the contract never lets `locked > bond`.
* **Penalty cap.** `penalty <= bond * max_penalty_bps / 10000`.
* **Binding is immutable.** Subject, marker, URL, window and penalty are
  written once and never mutated, so a controller cannot redirect verification
  to a clean page or a later deadline.
* **Replay protection.** The sha256 declaration hash is unique; a second
  declaration of the same obligation is rejected.
* **Role checks.** Only the registered controller declares, records and
  releases; only the bound subject claims or cancels; only the payout recipient
  confirms or disowns.
* **Atomic, single-emission payouts.** A payout is emitted exactly once, inside
  the recipient's confirmation; a failed emission reverts the whole call and
  leaves the payout pending and retryable.
* **Quote grounding.** A positive AI verdict needs a literal quote from the
  same fetched text; unsupported positives and failures revert as indeterminate.
* **Consensus failure is not a verdict.** Disagreement reverts and leaves the
  case open.
* **Bounded stale escape.** `release_expired_case` only works after deadline +
  `stale_grace_seconds`, only while the case is `open` and only if it was never
  verified.

### Known limits

* A page can change between the leader's fetch and a validator's fetch; the
  confidence tolerance and the literal check make this a rare, retryable
  failure, never a fabricated positive.
* The contract cannot know whether the marker really is personal data.
* On studionet the validator set is simulated, so genuine multi-node LLM
  disagreement is not exercised.
* If the platform accepts an emission that later bounces at the EVM level, the
  payout still shows `delivered` and re-emission is impossible by design; the
  suite covers the atomic-revert path (failed emission -> pending -> retry),
  not a post-acceptance bounce.
* Amounts are wei-scale; the deployed instance uses small units so the flow is
  testable on Studio.

---

## Deploy and test

```bash
pip install -r requirements.txt

# uses GENLAYER_PRIVATE_KEY, or reuses ../*/.deploy_key from this repo
python deploy.py

# full on-chain suite: registration, obligations, AI verdicts, payouts
python test_deployed.py
```

Environment overrides: `GENLAYER_ENDPOINT`, `GENLAYER_PRIVATE_KEY`, `MIN_BOND`,
`MAX_PENALTY_BPS`, `STALE_GRACE_SECONDS`. The live instance uses
`STALE_GRACE_SECONDS=30` so the stale release is exercised end to end.

### On-chain test evidence

`python test_deployed.py` against `0x9c62B249...3988`:

```
checks passed: 61
checks failed: 0
elapsed      : 1668s
```

The suite covers: constructor constants, registration and bond errors,
top-ups, case creation and its five invalid-input variants, replay rejection,
remediation binding and role checks, deadline guards, the deterministic probes
(split inline markup, fabricated quote, clean page with a real quote, clean page
with a fabricated quote), a permissionless violation verdict, penalty claiming
as a pending payout, atomic delivery confirmation, double-claim /
double-confirm / non-recipient rejection, disown returning the bond while
blocking a second claim, free-bond withdrawal, a stale case released too early /
by the wrong caller / after the grace, and final accounting
(`received == free_bonds + locked + pending + paid`).

Evidence pages used:

* `https://raw.githubusercontent.com/rizqhika29/erasure-proof/main/fixtures/split.html`
  - the subject name split by inline tags (`Jo<b>hn</b> Sm<i>i</i>th`).
* `https://raw.githubusercontent.com/rizqhika29/erasure-proof/main/fixtures/clean.html`
  - a page without the marker, used for the erased verdict and the clean probes.