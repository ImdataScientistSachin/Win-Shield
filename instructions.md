# instructions.md — Win-Shield Engineering Instructions

> **Status:** binding. This file governs every human and every agent that touches this
> repository. If a request, a ticket, a habit, or an AI suggestion conflicts with this
> document, this document wins. If this document is wrong, change it in a pull request
> with a stated reason — do not quietly ignore it.
>
> **Read order for a new contributor:** this file → `docs/BLUEPRINT.md` →
> `docs/ARCHITECTURE.md` → `docs/THREAT_MODEL.md` → the ADR most relevant to your change.

---

## 0. What we are building, in one paragraph

Win-Shield is a **local-first Windows disk-hygiene, data-centric security, and instant search
platform for personal power users who are not system administrators**. It finds what is
redundant or stale on a machine, explains in plain language why each item is a candidate,
makes every cleanup action reversible via per-volume quarantine, protects sensitive personal
files in an **Argon2id + Windows DPAPI encrypted Shield Vault** with optional **VeriFace-Shield**
biometric presence/re-unlock, and provides fast local FTS5 search — all governed by a
hardware-adaptive tier engine so it runs smoothly on a cheap laptop without making that laptop
worse.

The product's value is not "it deletes or encrypts files". Any script can do that. The value is
**judgement, reversibility, and honest local security**: knowing what is safe, being able to
take it back, and protecting sensitive data without cloud lock-in or security theater.

---

## 1. The seven non-negotiables

These are invariants, not guidelines. A change that violates one is rejected regardless of
how much it improves anything else.

### N1 — Never destroy what the user did not explicitly approve

- No automatic, scheduled, background, "smart", or "recommended" deletion. Ever.
- Every destructive action is triggered by an explicit user gesture, per item or per
  clearly-enumerated batch that the user saw first.
- A capability probe runs **before** any delete attempt. If the platform cannot guarantee
  recoverability for that file on that volume, Win-Shield **refuses** and offers
  quarantine instead.
- "Refuse" is always correct. "Delete anyway and hope" is always a defect.

### N2 — Reversibility is a property of the system, not of a library's promise

- We never rely on a third-party library's word that a file is recoverable. We verify.
- `send2trash` is a *convenience*, not our safety net. The safety net is **our own
  per-volume quarantine**, which we can restore with a rename because we own it.
- Every file-moving operation is preceded by a committed write-ahead intent record and
  followed by a committed completion record (see ADR-0004).

### N3 — The index must never contain a plaintext secret

- Files classified HIGH or CRITICAL sensitivity are indexed **metadata-only**. Their bytes
  never reach the FTS table, a log line, an audit row, or a temp file.
- Redaction happens at extraction time, before text is written anywhere.
- On vault lock, the file's index row and any extracted text are purged.

### N4 — Security claims must be literally true

- We do not write "zero-trust", "military-grade", "securely erased", or "unhackable" in
  any UI string, README, or commit message.
- Every security claim in user-facing copy must be traceable to a line in
  `docs/THREAT_MODEL.md`. If it is not in the threat model, it is not in the UI.
- We state what a control protects against **and what it does not**. Honest limitation
  text is a feature; it builds the trust the product sells.

### N5 — Local-only and authenticated by construction

- The daemon binds `127.0.0.1` only. No telemetry, no crash uploads, no analytics, no
  remote config, no auto-update check that reveals usage.
- The only outbound network calls permitted are to `127.0.0.1` (the `VeriFace-Shield`
  sidecar), authenticated with a per-boot shared HMAC secret and challenge-bound verdict
  nonce so a rogue loopback listener cannot spoof `PASS`.
- Every local HTTP endpoint enforces strict `Host` allowlisting (`127.0.0.1:<port>`,
  `localhost:<port>`), `Origin` validation on state-changing routes, a per-boot bearer
  token, and rate-limiting + lockout on `/v1/biometric/*` (defending against DNS rebinding,
  CSRF, and PIN brute force).
- Diagnostic bundles are produced **locally, on demand**, and only ever leave the machine
  because a human chose to attach one to a bug report.

### N6 — Every blocking operation is a job, not a request

- No HTTP handler performs filesystem scanning, hashing, encryption of large blobs, or
  any work whose duration depends on the user's data.
- Work is submitted to a bounded worker pool and observed through a job resource
  (`POST /v1/jobs` → `GET /v1/jobs/{id}`). Handlers return in milliseconds or they are
  bugs.
- Search is the only user-facing path that may do real work synchronously, and it has a
  measured latency budget that CI enforces.

### N7 — Performance is a contract, measured on the worst supported machine

- The supported baseline is a **4-core / 8 GB / SATA-SSD or eMMC laptop from ~2020**
  (§ `docs/BLUEPRINT.md` § Supported hardware). Benchmarks on developer workstations are
  informative, never authoritative.
- Every published number has a test that fails the build when it regresses.

---

## 2. Architecture rules

These keep the codebase navigable at 50k lines. They are cheap to follow now and
expensive to retrofit.

### R1 — Dependency direction is one-way

```
        api/  cli/  ui/                      (driving adapters: HTTP, CLI, Web UI)
             ↓
        core/                                (use cases, policies — pure logic, no I/O)
             ↓
        ports/                               (interfaces owned by core)
             ↑
        platform/  store/  index/  security/ (driven adapters: Win32, SQLite, FTS5, Crypto/VeriFace)
```

- All runtime code lives under `src/winshield/` (matching `mypy --strict` and clean packaging).
- `core/` must not import `platform/`, `store/`, `index/`, `security/`, `fastapi`, `sqlite3`,
  `cryptography`, or `ctypes`. It depends only on Protocols it owns in `ports/` and domain
  types in `core/models.py`. This is enforced by an import-linter test.
- `core/` must be testable with plain classes and no filesystem. If a test in
  `tests/unit/core/` needs a temp directory, the design is wrong.
- Anything Windows-specific lives in `platform/`, behind a Protocol, with a fake in
  `tests/fakes/`. Anything cryptographic or sidecar-facing (`Argon2id`, `AES-256-GCM`,
  `VeriFace-Shield` client) lives in `security/`, behind a Protocol in `ports/`.

### R2 — One writer, many readers

SQLite allows exactly one writer. All writes go through a single owning component with a
bounded queue. Reads use separate `query_only` connections. No module opens its own
read-write connection. (See ADR-0003.)

### R3 — The vault's metadata and audit log do not share a file with the index

- Index corruption is a routine event over years of WAL churn; vault metadata loss is
  unrecoverable. `index.db` and `vault.db` live in separate SQLite files with separate
  durability pragmas (`synchronous=NORMAL` for index; `synchronous=FULL` for vault and
  cleanup intent commits).
- `audit_log` is append-only (protected by `UPDATE`/`DELETE` abort triggers and a per-row
  SHA-256 chain hash) and never records raw secrets or raw user search queries.

### R4 — Every platform capability is a named, faked-able boundary

Long paths, reparse points, cloud-placeholder attributes, file IDs, volume identity, hard
links, recycle-bin capability: each gets a Protocol in `ports/`, a real implementation in
`platform/`, and a fake in `tests/fakes/`. No `sys.platform` branches sprinkled through
logic.

### R5 — Configuration is validated at the boundary and immutable inside

`Settings` is parsed and validated once at startup (pydantic), then passed explicitly.
No module reads `os.environ` at call time. No global mutable state.

### R6 — Errors are typed, carry a remediation, and never cross a boundary as a string

Every failure a user can cause has a `WinShieldError` subclass with a stable `code`, a
human `message`, and a suggested `remediation`. Logs get the code; the UI gets the
message and remediation.

---

## 3. Code quality standards

### 3.1 Typing

- `mypy --strict` on `src/winshield`. No bare `Any` in a public signature.
- `ctypes` structures and `sqlite3.Row` are the sanctioned exception: isolate them in
  `platform/` and `store/`, annotate the boundary with a real domain type, and allow
  `# type: ignore[code]` **with the specific error code and a one-line reason**.
- `warn_unused_ignores = true` is on, so a stale ignore breaks the build. Good.
- Prefer `@dataclass(frozen=True, slots=True)` or pydantic models over loose dicts.
  A `dict[str, Any]` crossing a module boundary is a design smell.

### 3.2 Comments — the "human voice" rule

Comments explain **why**, never **what**. The code already says what.

Write comments the way a careful colleague would explain a decision in review: specific,
in the present tense, and willing to admit a trade-off. A comment that restates the line
below it is noise and will be deleted in review.

```python
# ✗ Rejected — restates the code.
# Loop over the roots.
for root in roots:

# ✗ Rejected — vague, unfalsifiable, decorative.
# Do the safe thing here.
_verify_outcome(...)

# ✓ Accepted — states the reason, the alternative considered, and the cost.
# We re-read the ciphertext from disk rather than trusting the buffer we just
# wrote. A successful write() only proves the kernel accepted the bytes; it says
# nothing about what landed on the platter. Costs one extra read per lock, which
# is irrelevant next to the cost of losing a passport scan.
_verify_roundtrip_from_disk(blob)
```

Additional rules:

- **No commented-out code.** Git remembers it. Delete it.
- **No `TODO` without an owner and a shape**: `# TODO(phase-3): ...` is fine; a bare
  `# TODO: fix this` is a review rejection.
- **Cite the platform when behaviour is surprising.** If Windows genuinely behaves in a
  way no reasonable person would guess, quote the documentation in one line and link it in
  the docstring. Future-you will be the one who is surprised.
- **Never write a comment that will be false after the next refactor** ("used by
  `cleanup.execute`", "the second call"). Describe the invariant, not the call site.
- **Docstrings on every public module, class, and function.** First line: imperative
  summary. Then: parameters/returns/raises via Google style, then anything a caller must
  know that the signature cannot express (idempotency, thread-safety, side effects,
  ordering guarantees).

### 3.3 Naming

- Files and modules: `snake_case`. Classes: `PascalCase`. Constants: `UPPER_SNAKE`.
- Use domain language from `docs/BLUEPRINT.md` § Glossary — `candidate`, `decision`,
  `action`, `quarantine`, `lease`. Do not invent synonyms (`item`, `thing`, `record`).
- Booleans read as assertions: `is_recyclable`, `has_recovery_key`, `can_restore`.
- Never abbreviate a word the domain cares about. `quarantine` is not `qtn`.
- Units live in the name: `size_bytes`, `ttl_seconds`, `timeout_ms`, `mtime_ns`.
  A bare `size` or `timeout` is a defect waiting to happen.

### 3.4 Size and shape

- Functions: aim ≤ 40 lines, hard ceiling 60. If it needs a scroll, extract.
- Modules: ≤ 400 lines. Beyond that it is probably two modules.
- Parameters: > 5 means a parameter object is hiding in the design.
- Nesting depth ≤ 3. Guard clauses over `else` pyramids.
- One public class or one cohesive function group per module.

### 3.5 Determinism, purity, and testability

- No `datetime.now()` / `time.time()` inside logic. Take a `Clock` port.
- No randomness inside logic. Take a `secrets`-like port or an injected seed.
- No `os.environ` inside logic. Take `Settings`.
- Pure functions where possible; side effects at the edges, named explicitly.

---

## 4. Safety-critical code rules (cleanup, vault, paths)

Changes in these areas require a second reviewer and an explicit safety argument in the PR
description. "It works on my machine" is not a safety argument.

1. **Order of operations is the specification.** For the vault lock sequence and the
   cleanup sequence, the *sequence* is the correctness property. Write it as a numbered
   list in the docstring and assert each step in a test that kills the process between
   steps.
2. **No bare `except:` and no swallowed `OSError`.** Every caught exception must either be
   handled meaningfully, converted to a typed `WinShieldError`, or re-raised. A blanket
   `except Exception: pass` in a delete path is a security incident.
3. **Never trust a returned status code alone.** After any destructive or encrypting
   operation, verify the outcome independently (path gone from the source; blob decrypts
   and hashes correctly) before recording success.
4. **Path handling goes through `platform/paths.py`.** No ad-hoc string concatenation of
   paths anywhere in the codebase. Long paths, case-folding, device names, UNC and
   extended-length prefixes are handled once, in one tested module.
5. **Fail closed.** If a capability probe is ambiguous, assume the risky case (not
   recyclable) and refuse.
6. **Idempotency.** Every reconciliation routine must be safe to run twice, concurrently
   as far as the scheduler allows, and after an arbitrary crash.

---

## 5. The mandatory loop for every change

No exceptions, including "one-line fixes" and documentation-only changes. If you cannot
run the loop, say so in the PR rather than skipping it silently.

### Step 1 — State the intent before writing code

In the PR description or commit body, one paragraph: what changes, why now, what breaks
if we do not, and which of the seven non-negotiables this touches.

### Step 2 — Write the test first, or the acceptance criterion first

For a bug: a failing test that reproduces it, committed before the fix where practical.
For a feature: the acceptance criteria as bullet points in the issue, each binary and
testable ("given X, when Y, then Z"), before implementation.

### Step 3 — Generate the code

Follow §3. Every generated file gets:
- module docstring (purpose + invariants),
- full type annotations,
- human-voice comments only where a decision needs explaining,
- no placeholder bodies, no `pass  # TODO`, no stubs that pretend to work.

**A function that returns a plausible-looking constant is worse than one that raises
`NotImplementedError`.** Zero-implementation masquerading as implementation is the single
most damaging thing an AI agent can produce in this repository. It passes review by
looking complete and fails in a user's hands.

### Step 4 — Automated verification (`scripts/verify.py`, runs all of it)

```bash
python scripts/verify.py          # the full gate: fast, deterministic, local
python scripts/verify.py --fix    # apply formatting and safe autofixes first
```

It performs, in order, and stops at the first failure:

1. **Parse every Python file** — no syntax errors, no stray non-UTF-8, no CRLF (enforced via `.gitattributes` `eol=lf` on Windows), no BOM.
2. **`ruff format --check`** — formatting and whitespace are not a matter of taste.
3. **`ruff check`** — lint, including `T20` (no `print`), `B` (bugbear), `SIM`, `RUF`.
4. **`mypy --strict`** — types.
5. **Import-direction check** — `core/` must not import implementations (R1).
6. **Dead-code and stub sweep** — flags `pass  # TODO`, `...` bodies in non-Protocol
   functions, unreferenced modules, and `raise NotImplementedError` in non-abstract code.
7. **`pytest`** — unit → contract → integration, with coverage floor from `pyproject.toml`.
8. **Windows-only tests are reported as SKIPPED-BY-PLATFORM**, never as passed. A green
   run on Linux that silently skipped 30% of the suite is a lie we refuse to tell.

### Step 5 — Self-review against the checklist

Run `docs/REVIEW_CHECKLIST.md` against your own diff, in writing, before asking anyone
else to look. Specifically hunt for, and record the answer to:

- Does any code path look implemented but is actually a placeholder?
- Is there logic that can never be false, a branch that can never be taken, a
  `try/except` that cannot fire, or a parameter that is ignored?
- Are there typos in identifiers, strings, or user-facing copy? (user-facing copy is
  spell-checked; the UI is the product)
- Are there unused imports, variables, parameters, or exported symbols?
- Does any comment state something the code does not do?
- Is there a second, subtly different implementation of something we already have?
- Would a crash at any line leave the user's data in a worse state than intended?

### Step 6 — Fix, then re-run the loop

Fixing is not done when the edit is saved; it is done when `scripts/verify.py` is green
and the self-review findings are closed. **Then re-read the diff once more, top to bottom,
as if someone else wrote it.** This second read catches what the first pass optimised
away.

### Step 7 — Prove improvement

For any change that is supposed to make something better, state the before/after:

- a new or updated test that would have failed before,
- a number (latency, RSS, index size, coverage) before and after,
- or a link to the failing scenario.

"We improved it" without evidence is not a claim we accept. Section 7 lists the only
metrics that count.

### Step 8 — Test beyond the happy path

Every PR adds or extends tests in at least one of these classes when relevant: fault
injection (kill between steps), disk-full, locked file, drive removed, corrupt database,
long path, Unicode path, adversarial input, and permission denied. A PR that only adds a
happy-path test has not finished Step 8.

---

## 6. Repository rules

- **Commits:** Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`,
  `perf:`, `chore:`). Body explains *why*. One logical change per commit.
- **Branches:** `feat/<slug>`, `fix/<slug>`, `chore/<slug>`.
- **Pull requests:** must state intent (Step 1), list acceptance criteria and their status,
  paste the `scripts/verify.py` output, and include the Step 5 self-review answers.
  Safety-critical PRs (§4) additionally require a written safety argument.
- **Dependencies:** adding one requires an entry in the Dependency ledger in
  `docs/ARCHITECTURE.md` — what it does, why we cannot reasonably write it, its licence,
  its size, whether it ships wheels for Windows, and its maintenance signal. No
  dependency for something we can write in 30 correct lines.
- **Generated files** are never hand-edited. If a generated file is wrong, fix the
  generator.
- **Secrets:** none in the repository, ever, including tests and fixtures. Test key
  material is generated at runtime.

---

## 7. Metrics that count

We only claim progress on things we measure. These are the five:

| Metric | Where enforced | Target (baseline laptop) |
| :--- | :--- | :--- |
| Search p95 latency | `tests/perf/`, `--slow` | ≤ 50 ms full-token, ≤ 120 ms prefix, 100k files |
| Peak RSS by tier | job harness | Tier 0 ≤ 120 MB, Tier 1 ≤ 200 MB, Tier 2 ≤ 350 MB |
| Index throughput | job harness | ≥ 2,000 files/min, metadata-only pass |
| Data-loss incidents | manual + fault-injection suite | **zero, permanently** |
| Test coverage of `core/` and `platform/paths.py` | coverage floor | ≥ 90% branch |

Anything else is interesting but not a claim.

---

## 8. How an AI agent must operate in this repository

This section exists because agents are useful and dangerous in exactly the same way: they
produce plausible text at scale.

1. **Read this file and the relevant ADR before generating anything.** Do not infer the
   architecture from filenames.
2. **Never invent a capability.** If the plan needs a Windows API you have not verified,
   write the Protocol and the fake, mark the real implementation
   `raise NotImplementedError("G3 spike pending")`, and let the gate flag it. That is
   honest and reviewable. A fabricated `ctypes` call is neither.
3. **Never claim a test passed.** Paste the command and its output. If you did not run it,
   say "not run".
4. **Prefer deleting to adding.** A smaller correct surface beats a larger speculative one.
5. **State uncertainty explicitly.** "I am not certain whether `IFileOperation` reports
   per-item outcomes without a progress sink" is a useful sentence. Confident silence is
   not.
6. **Do not refactor outside the scope of the task** unless the refactor is required to
   complete it. Note the drift instead.
7. **Stop and ask when a decision is irreversible** (schema, vault format, threat model,
   file format, public API shape). Those four are expensive to change and cheap to get
   right up front.

---

## 9. Definition of done

A change is done when **all** of the following are true:

- [ ] Intent and acceptance criteria are written down.
- [ ] `python scripts/verify.py` is green, with output pasted in the PR.
- [ ] Windows-only behaviour is either covered by a Windows CI run or explicitly listed as
      unverified, with the risk named.
- [ ] New safety-critical paths have a fault-injection test.
- [ ] The Step 5 self-review answers are in the PR, and every finding is closed or ticketed.
- [ ] Claims of improvement are backed by a test or a measured number (Step 7).
- [ ] Docs updated in the same commit: `ARCHITECTURE.md` for structure, an ADR for a
      decision, `THREAT_MODEL.md` for a security-relevant change, `BLUEPRINT.md` for scope.
- [ ] No secrets, no PII, no committed runtime state, no debug prints, no commented-out code.
- [ ] User-facing copy is honest and spell-checked (N4).

---

## 10. When we disagree with this document

Open a PR that edits this file. State the case, the evidence, and the trade-off. A rule
that is wrong is worse than no rule, because people build on it. But change it
deliberately, in the open, with a reason — not by drifting.
