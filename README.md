# ErasureProof

**An escrow-backed erasure-compliance court for the open web.**

A data subject points GenLayer at one public URL, names the marker that is their
data, and gives the controller a deadline. A controller who claims "we deleted
it" puts money behind that claim. GenLayer validators fetch the page and agree on
whether the marker is really gone. If it is still there when the deadline
passes, part of the controller's bond is paid to the data subject.

| | |
|---|---|
| Network | GenLayer Studio (studionet) |
| Contract | `0x9ba341Ff2cC09Fe7c0B223e84DF16836261FFe36` |
| Explorer | https://explorer-studio.genlayer.com/address/0x9ba341Ff2cC09Fe7c0B223e84DF16836261FFe36 |
| Deploy tx | `0xcfcaf2c7cf3040fbc58ba526817477ede69db64bf422425e3f36fb6a06c6b3f7` |
| Deployer | `0xEb97bf78b17BC9bdE4cEc955f27F95B14E221B6d` |
| Constructor | `min_bond = 1000`, `max_penalty_bps = 2000` (20% of the bond), `stale_grace_seconds = 10` (test value; production default is 7 days) |
| Source | `contracts/erasure_proof.py` |

---

## Why this contract exists

The "right to erasure" (GDPR Art. 17 and its many look-alikes) is structurally
unverifiable. A controller answers a request with an email that says "done".
Checking costs the subject more than the harm, so in practice nobody checks and
nobody can prove anything either way. Regulators get complaints they cannot
adjudicate, and honest controllers cannot distinguish themselves from dishonest
ones.

ErasureProof makes the promise **bonded and falsifiable**:

* money is locked before the promise is made;
* the evidence is a public URL, not a screenshot;
* the verdict is produced by a validator set that re-runs the same check;
* the penalty is automatic and goes to the person whose data was exposed.

It is not a privacy token, not an anonymity tool, and not a legal ruling. It is
an escrow + oracle for one narrow factual question: **is this marker still on
that page at the deadline?**

---

## Lifecycle

```
controller                      subject                        validators
    |                              |                                |
    |-- register_controller(bond)  |                                |
    |                              |-- open_case(url, marker,       |
    |                              |   window, penalty) ----------->|  locks penalty
    |                              |                                |
    |-- record_remediation(note)   |                                |
    |                              |-- verify_erasure() ----------->|  fetch + normalise
    |                              |                                |  literal check
    |                              |                                |  LLM quote check
    |                              |<-- open | erased | violation --|
    |                              |                                |
    |                              |-- claim_penalty() --> pending  |
    |                              |   payout + transfer attempt     |
    |                              |-- confirm_payout() ------------>|  obligation settled
```

### States

| state | meaning |
|---|---|
| `open` | case filed, penalty locked, remediation window running |
| `erased` | verifier found no exposure; the lock is released |
| `violation` | marker still exposed after the deadline; a penalty payout is ready to claim |
| `paying` | claim created a pending payout; the transfer has been emitted but not confirmed |
| `paid` | the subject confirmed delivery of the penalty |
| `cancelled` | the subject withdrew the case; the lock is released |
| `expired` | deadline + stale grace elapsed with no settled claim; the controller reclaimed the lock |

### Verdict rules

1. **Literal first.** The page is fetched, HTML tags are stripped, whitespace is
   collapsed and the text is lowercased. If the normalised marker appears, the
   exposure is proven without any model involvement.
2. **AI only for obfuscation.** The model is asked whether the marker is
   published in an obfuscated form (split across tags, spaced characters, HTML
   entities). A positive AI answer is accepted **only** if the model also returns
   a verbatim quote that deterministically contains the marker; otherwise the
   claim is discarded.
3. **Consensus.** Validators independently re-fetch the same URL and re-run steps
   1-2. They must agree on the boolean and stay within 25 confidence points.
4. **Deadline.** Exposure before the deadline leaves the case `open` - the
   controller can still fix it. Exposure at or after the deadline is a violation.

This split matters: the model cannot invent an exposure, and the deterministic
check cannot be tricked by `Jo<span>hn</span>` style markup.

---

## API

### Writes

| method | caller | value | description |
|---|---|---|---|
| `register_controller(name)` | anyone | bond >= `min_bond` | registers a controller and locks the bond |
| `top_up_bond()` | registered controller | > 0 | adds collateral |
| `open_case(controller, subject_label, marker, source_url, window_seconds, penalty)` | data subject | - | files a case, locks `penalty` from the bond |
| `record_remediation(case_id, note)` | controller | - | records what was removed (audit trail) |
| `cancel_case(case_id)` | subject | - | withdraws an open case, releases the lock |
| `verify_erasure(case_id)` | anyone | - | runs the AI + deterministic verdict |
| `claim_penalty(case_id)` | subject | - | creates a pending penalty payout and emits the transfer |
| `confirm_payout(payout_id)` | payout recipient | - | acknowledges delivery; only this settles the obligation |
| `retry_payout(payout_id)` | payout recipient | - | re-emits a bounced transfer after the 30s cooldown (max 3 attempts) |
| `withdraw_bond(amount)` | controller | - | withdraws free (unlocked) collateral as a pending payout |
| `release_expired_case(case_id)` | controller | - | after deadline + stale grace, releases a lock the subject never settled |

### Views

| method | returns |
|---|---|
| `get_constants()` | tunables |
| `get_case_count()` / `get_controller_count()` | counters |
| `get_controller(address)` | bond, locked, available, cases, violations |
| `get_case(case_id)` | full case record incl. finding + evidence excerpt |
| `get_case_state(case_id)` | state string |
| `get_claimable(case_id)` | penalty still claimable |
| `get_payout(payout_id)` | recipient, amount, reason, status, attempts, timestamps |
| `get_payout_count()` | number of obligations ever created |
| `get_available_bond(address)` | bond - locked |
| `is_overdue(case_id)` | deadline reached? |

Errors are raised as `gl.vm.UserError` with stable messages, so integrators can
match on them (`controller is not registered`, `penalty exceeds the bond penalty cap`,
`case is not open`, ...).

---

## Security model

* **Per-case locks.** `locked` is incremented when a case opens and decremented
  when it closes, and the contract never lets `locked > bond`. A subject cannot
  spend another subject's collateral.
* **Penalty cap.** `penalty <= bond * max_penalty_bps / 10000` (20% here). A
  single complaint cannot drain a controller.
* **Evidence binding.** `source_url`, `marker` and `deadline` are written once and
  never mutated, so a controller cannot redirect verification to a clean page.
* **Role checks.** Only the subject can cancel or claim a case. Only the
  controller can record remediation or withdraw free bond. Only a violation
  verdict moves money.
* **Post-consensus validation.** `_verdict_ok` re-checks the shape of the agreed
  payload (boolean flags, 0-100 confidence, `ok == true`) before any state
  change; a malformed consensus result reverts instead of paying out.
* **Consensus failure is not a verdict.** If validators disagree the transaction
  reverts; the case stays open and can be verified again.
* **Two-phase payouts.** A verdict or withdrawal never marks money as paid. It
  creates a `Payout` obligation (amount + recipient + reason) and emits the
  transfer; the case only becomes `paid` when the recipient calls
  `confirm_payout`. If the transfer never arrives, the recipient can
  `retry_payout` once per 30s cooldown, up to 3 emits. The obligation stays
  visible in `get_payout` forever, so a bounced transfer cannot be recorded as
  settled. The amount always comes from the stored case record, never from
  calldata.
* **Bounded stale-case escape.** A controller can call `release_expired_case`
  only after the remediation deadline plus `stale_grace_seconds`, and only for
  a case still `open`. The subject keeps the full window plus the grace to
  verify and claim; after that a locked penalty cannot pin the bond forever.

### Known limits

* A page can change between the leader's fetch and a validator's fetch. The
  confidence tolerance and the literal check make this a rare, retryable
  failure; it can never turn "absent" into "present" without a quote.
* The marker must be specific enough to identify the subject's data; the
  contract cannot know whether the marker *is* personal data.
* Amounts are in wei-scale units. The deployed instance uses `min_bond = 1000`
  so the whole flow is testable on Studio; a production deployment would set a
  meaningful bond (for example `10**18` for 1 GEN).
* This is a coordination tool, not a court. It produces evidence and a payout,
  not a legal determination.

---

## Deploy and test

```bash
pip install -r requirements.txt

# uses GENLAYER_PRIVATE_KEY, or reuses ../*/.deploy_key from this repo
python deploy.py

# full on-chain suite: happy paths, AI verdicts and every error path
python test_deployed.py
```

Environment overrides: `GENLAYER_ENDPOINT`, `GENLAYER_PRIVATE_KEY`,
`MIN_BOND`, `MAX_PENALTY_BPS`, `STALE_GRACE_SECONDS` (default 7 days).
The live test instance was deployed with `STALE_GRACE_SECONDS=10` so the stale
release is exercised end to end.

### On-chain test evidence

`python test_deployed.py` against `0x9ba341Ff...Fe36`:

```
57/57 checks passed
```

The suite covers: registration and double-registration, bond top-up, case
creation with five invalid-input variants, remediation notes and role checks,
verification inside the window (marker present -> stays open), overdue
verification (marker present -> violation + bond debit), the erased path (marker
absent), penalty claiming as a pending payout, delivery confirmation, double
claim / double confirm / non-recipient rejection, the retry cooldown, bond
withdrawal as a pending payout, the stale-case release (too early, by the wrong
caller, and after the grace), and unknown-id behaviour for every view.

Evidence pages used:

* `https://example.com` - marker `Example Domain` (present) and
  `ACME-LEAKED-KEY-9911ZZ` (absent).
