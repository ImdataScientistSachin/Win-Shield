# Win-Shield — Independent Audit of the Implementation Plan

**Reviewed artefact:** `implementation_plan.md` (263 lines, 5 phases, 21 proposed modules)
**Review date:** 10 December 2026
**Reviewer stance:** adversarial, evidence-first. Every load-bearing performance claim was measured; every load-bearing platform claim was checked against vendor documentation.

---

## 0. Scope, method, and an important limitation

### What I reviewed

I reviewed **the plan only**. No source code, no `pyproject.toml`, no test suite, no repository was attached. Everything below is therefore a **design and architecture review**, not a code audit. Where the plan describes behaviour that only code can confirm, I say so explicitly.

If a codebase exists, the highest-value next step is a separate code audit against the findings here. Several of the items below (recycle-bin semantics, journal ordering, `fsync` before unlink, watcher overflow recovery) can only be *confirmed* in code.

### How I validated claims

| Claim type | Method |
| :--- | :--- |
| Search performance ("sub-50ms", FTS5 prefix/trigram) | Built real FTS5 indexes at 20k and 60k documents and measured p50/p95 latency and index size |
| Memory footprint ("~60–120 MB idle") | Measured RSS of a real FastAPI+uvicorn daemon |
| Semantic tier ("<15 MB RAM", "≤2 MB per doc") | Measured Python object sizes for hashed n-gram vectors; projected to 100k docs |
| Crypto/hashing throughput | Benchmarked SHA-256, BLAKE3, AES-256-GCM, PBKDF2, scrypt |
| Recycle Bin, DPAPI, USN, PAD standards, FTS5 build flags, OneDrive hydration | Checked against Microsoft Learn, SQLite docs, ISO/CEN, library issue trackers |
| Everything else | Reasoning from platform semantics; labelled as such |

Benchmark host: 2 vCPU container, Python 3.13, SQLite 3.46.1, ~2 GB RAM. **A genuinely low-end Windows laptop will be 3–5× slower than this container on CPU-bound work.** Where a number is close to a budget, I say so.

Raw benchmark script and results are saved alongside this report:
- `audit/bench_clean.py` — FTS5 tokenizer/prefix benchmark
- `audit/bench_results.json` — measured output

---

## 1. Verdict

**The plan is unusually technically literate.** Library choices are sound, the envelope-encryption design is textbook-correct, the multi-stage dedupe algorithm is the standard one, and the hardware-tiering idea is genuinely good and rare in this product category. This is not a vibe-coded plan.

**But it is a plan that assumes its two most safety-critical subsystems work the way it hopes.** Specifically:

1. It promises **"zero accidental permanent data loss"** using a mechanism (`send2trash`) that **permanently deletes files** in exactly the conditions this product targets — oversized files, near-full disks, USB drives, network shares, and any drive where recycling is disabled.
2. It promises a **"zero-trust" biometric gate** in front of a vault whose master key is unwrappable by **any process running as the same Windows user** — which is the same set of processes an attacker who compromised the machine already controls.
3. It assigns **"sub-50ms" search** to a tokenizer configuration that cannot deliver it for prefix or substring queries, and publishes a **60–120 MB idle memory** target that its own dependency set makes difficult.

None of these are fatal to the *idea*. All three are fatal to the *claims as written*, and two of them are the kind of defect that destroys user trust irreversibly (data loss, and a security guarantee that isn't one).

### Scorecard

| Dimension | Grade | One-line reason |
| :--- | :---: | :--- |
| Cryptographic design (vault) | **B+** | Correct envelope architecture; wrong trust anchor for the threat model |
| Security threat model | **D** | No threat model exists; gate bypassable in-session; index leaks what vault protects |
| Cleanup safety / undo | **C−** | Recycle Bin is not a guarantee; journal is not transactional; undo unimplementable as specified |
| Index correctness & durability | **D+** | No reconciliation, no overflow recovery, no reparse-point policy, no long paths |
| Performance claims | **C** | Measured, fixable — but two of three headline numbers are wrong as written |
| Windows platform correctness | **C−** | Missing hard links, On-Demand hydration, ADS, sparse/compressed files, MAX_PATH |
| Service architecture & concurrency | **D** | No job model, no writer serialisation, side-effecting GETs, no rate limiting |
| Sensitive-data handling | **C** | Correct instinct (redaction); undermined by indexing secret file contents |
| Test & verification plan | **C−** | 5 test files for 21 modules; no fault-injection, no Windows CI, no perf regression gates |
| Planning hygiene | **D+** | No estimates, no acceptance criteria, no SLOs, no migration story, no rollback |
| Scope discipline | **D** | Three products in one; two of them have strong incumbents |
| Documentation quality | **A−** | Clear, specific, decision-table driven. Better than most startup design docs |

**Overall: strong design instincts, unproven numbers, and unverified platform assumptions sitting directly under the two features that can lose a user's files or their secrets.**

> **Recommendation: insert a Phase 0 (de-risking spikes) and do not begin Phase 2 in earnest until the six gates in §7 pass.** Roughly 3–5 days of work that will either confirm the architecture or move it before you have written 8,000 lines around it.

---

## 2. The ten findings that matter most

Ranked by expected harm × probability. "Blocking" = should be resolved before the phase that depends on it.

| # | Finding | Severity | Blocking |
| :-- | :--- | :---: | :---: |
| 1 | **Recycle Bin silently permanently deletes** oversized files and files on drives with no bin — i.e. the exact targets of the lifecycle engine | **Critical** | Yes (Phase 3) |
| 2 | **The vault's trust anchor is the Windows session, not the biometric gate.** Any code running as the user can unwrap the master key | **Critical** | Yes (Phase 4) |
| 3 | **The search index stores plaintext of the secrets the vault is meant to protect** (`.env`, `.pem`, `id_rsa` content in FTS5, unencrypted DB) | **Critical** | Yes (Phase 2/4) |
| 4 | **"Securely removed" is false on modern storage** (SSD wear-levelling, TRIM, VSS, cloud versioning, thumbnail caches) | **High** | Yes (Phase 4) |
| 5 | **Recycle-bin undo is not implementable as specified**; only soft-quarantine is genuinely undoable in-product | **High** | Yes (Phase 3) |
| 6 | **Soft quarantine crosses volumes** — moving D:\files to `%LOCALAPPDATA%` on C: is a full copy that can fail disk-full exactly when the user is freeing space | **High** | Yes (Phase 3) |
| 7 | **Watcher events are silently lost** on `ReadDirectoryChangesW` buffer overflow; watchdog 7.1.0 had a Windows starvation regression (fixed Nov 2026) | **High** | Yes (Phase 2) |
| 8 | **No concurrency model**: SQLite single-writer + synchronous uvicorn + side-effecting GETs + blocking hashing in handlers = UI freeze and `database is locked` | **High** | Yes (Phase 5) |
| 9 | **Search performance claim fails for prefix/substring**: measured **65 ms** at only 20k docs without a prefix index (vs 0.12 ms with one) | **Medium** | Yes (Phase 2) |
| 10 | **Semantic tier memory claim is off by orders of magnitude** with the described representation: ~153 KB/doc → **16.8 GB** at 100k docs | **Medium** | Yes (Phase 2) |

Plus one process finding that outranks several of the above: **there is no threat model, no data-flow diagram, and no failure-mode analysis anywhere in the document.** For a product that reads every document on a person's machine, hashes their files, encrypts their most sensitive data, and can delete their files, that is the single largest gap.

---

## 3. Security & threat model

### 3.1 The biometric gate is a UI ceremony, not a security boundary — **Critical**

The plan's stated design:

> Vault Master Key is wrapped with Windows `CryptProtectData` … This means only the logged-in Windows user account on this machine can unwrap the key.

That sentence is accurate, and it is precisely the problem. Microsoft's own documentation states:

> **An untrusted application can call the `CryptUnprotectData` function.** The call will fail only if `CRYPTPROTECT_SYSTEM` is specified.

So the effective access-control boundary of the vault is **"anything executing in this user's Windows session."** That includes:

- malware the user runs,
- a malicious browser extension with a native host,
- any unsigned script in a startup folder,
- a second Win-Shield process the attacker starts,
- and, most simply, a copy of `vault.db` plus a ten-line Python script.

Against all of those, the VeriFace-Shield gate provides **zero** protection, because the attacker does not need to go through your HTTP API at all — they call DPAPI directly. The HMAC-signed `VaultUnlockLease` has the same weakness: if the signing key is derivable or readable in-session, the lease can be minted locally.

**What the vault genuinely protects against, honestly stated:**

| Threat | Protected? |
| :--- | :---: |
| Another user account on the same PC | ✅ Yes |
| Stolen/shared drive, offline access, disk imaged and moved | ✅ Yes |
| Cloud sync accidentally uploading the vault blob | ✅ Yes (ciphertext only) |
| Someone shoulder-surfing / using the unlocked machine | ⚠️ Partly (auto-lock helps) |
| **Malware or any process running as the same user** | ❌ **No** |
| **A user who is already logged in and walks away** | ❌ No (unless lock timer is enforced) |

This is the same trade-off BitLocker makes, and it is a defensible one — **but the plan must stop calling it "zero-trust" and "real cryptographic protection",** because that wording will be read as a stronger guarantee than exists, in a product that markets itself on security.

**Three ways to make the gate real (pick one, or layer them):**

1. **TPM-backed key + user gesture.** Store the KEK in a TPM 2.0 key protected by `NCRYPT_UI_PROTECT`, or gate it with Windows Hello via `UserConsentVerifier` / `KeyCredentialManager` (WinRT, reachable from Python via `winrt`/`winsdk`). This is OS-enforced: silent malware cannot produce a Hello gesture. This is the honest way to make "biometric unlock" mean something.
2. **Passphrase-derived KEK (memory-hard).** Argon2id (not PBKDF2 — see §8.4) over a user passphrase, never stored. DPAPI becomes a *second* layer, not the first. This makes offline attack expensive and in-session attack impossible without the passphrase.
3. **Keep VeriFace as an assurance signal, not an access control.** It becomes UX ("who is at the keyboard"), presence/auto-lock, and audit evidence. Still valuable — just do not put it on the security architecture diagram as the control.

Also note an internal contradiction: the plan says the adapter exists to "decouple biometric ML memory from the file indexer", then offers `WINSHIELD_VERIFACE_MODE=inprocess` importing `veriface.ShieldEngine` directly. **You cannot have both.** In-process mode will blow the Tier 0 memory budget and couple the two crash domains. Pick sidecar-only and delete the in-process option.

### 3.2 The loopback channel to VeriFace-Shield is unauthenticated — **High**

`http://127.0.0.1:8000` with no authentication means:

- **Any local process can impersonate VeriFace-Shield.** A malicious process that binds `:8000` first will happily return `{"status": "PASS", "assurance_level": "HIGH_ACTIVE_OPTICAL"}` for any request. The vault opens.
- **Verdict replay.** If the PASS verdict is not cryptographically bound to a server-generated nonce that your daemon issued for that specific unlock attempt, a single genuine capture can be replayed forever.
- **Port squatting on the sidecar kills the user's vault access** (denial of service) and the plan's own diagnosability story.

**Required:** a shared secret established at install time (or a per-boot HMAC key in a DPAPI-protected file) used to sign both the challenge and the verdict; a monotonic nonce + timestamp with a replay window; and a `verify` response that includes a hash of the challenge. Also verify the *executable identity* of the peer if you can. None of this is in the plan.

### 3.3 No threat model document — **High (process)**

There is no STRIDE/LINDDUN table, no trust-boundary diagram beyond the box-and-arrow flowchart, no abuse-case list, and no assets/actors enumeration. For this product the missing analysis includes:

- **Ransomware-shaped behaviour.** A tool that reads every file, computes hashes, then **encrypts** files and **deletes the originals** is, behaviourally, ransomware. EDR products will flag it. The plan has no story for code signing, SmartScreen reputation, AV vendor allowlisting, or a "these writes are expected" explanation for enterprise EDR. This will bite at first external distribution, hard.
- **The index as an asset.** The FTS DB is a searchable map of the user's entire disk. It needs its own protection line in the model — currently it has none.
- **Data-remnant analysis.** Where does plaintext of a vaulted file still exist after "secure removal"? VSS shadow copies, Windows Search index, thumbnail cache, `$UsnJrnl`, OneDrive version history, Windows Defender scan cache, pagefile. See §4.3.
- **Local API as an attack surface.** See §6.1.

### 3.4 DNS rebinding and CSRF against the local daemon — **High**

Loopback binding is **not** an authentication control. The two classic attacks apply:

- **DNS rebinding:** a malicious page sets `evil.com` → `127.0.0.1`, then issues `POST http://evil.com:8765/v1/cleanup/execute`. The browser sends it to your daemon with `Origin: http://evil.com`. If you don't validate `Host`/`Origin`, **a random website can trigger a cleanup of the user's files.**
- **CSRF on state-changing endpoints:** `POST /v1/vault/unvault/{id}`, `POST /v1/cleanup/execute`, `POST /v1/biometric/verify` (PIN brute force).

The plan lists CSP, `X-Frame-Options`, nosniff, and Referrer-Policy — all good, and all irrelevant to rebinding. **Required, and none currently in the plan:**

- Strict `Host` header allowlist (`127.0.0.1:8765`, `localhost:8765` only) — this is *the* rebinding defence.
- `Origin` validation on every state-changing request; reject absent/mismatched.
- A per-session bearer token generated at daemon start, injected into the page, required on every API call (and *not* in the URL, which leaks to history/process lists).
- `SameSite=Strict` + `HttpOnly` for any cookie; no CORS headers at all.
- Rate limiting + exponential backoff + lockout on `/v1/biometric/verify` and `/v1/biometric/fallback`. **Without this, the PIN fallback is brute-forceable over HTTP** at ~45 attempts/second (measured: 22.5 ms per PBKDF2-SHA256 verification at 120k iterations), i.e. a 6-digit PIN falls in ~6 hours, a 4-digit PIN in ~4 minutes.

---

## 4. Vault correctness

### 4.1 The envelope design is right — credit where due

Per-file 32-byte DEK, 12-byte nonce, AES-256-GCM with `vault_id + original_name` as AAD, DEK wrapped by a DPAPI-protected master key, plus a printed recovery key. This is the correct architecture and it is better than most hobby implementations. Three specific notes:

- **Nonce handling.** A single random 96-bit nonce per DEK is fine, and because each file gets a *fresh* DEK, nonce-reuse risk is essentially zero. Good. But `vault_items` lists a single `nonce_b64` column — you need **two distinct nonces**: one for the content ciphertext, one for the DEK wrap. As written, the schema is ambiguous and invites a real nonce-reuse bug. Specify `content_nonce` and `dek_wrap_nonce`.
- **Integrity of the whole record.** GCM authenticates the ciphertext, but nothing authenticates the *metadata* (original path, size, timestamps). An attacker with write access to the (unencrypted) DB can swap `original_path` and `original_name` between two vault items and your AAD check will not notice the swap, because you will pass the *new* name as AAD. Bind the metadata into a MAC alongside the DEK wrap, or store the encryption-time metadata inside the encrypted blob header.
- **`CryptProtectData` optional entropy.** Pass a static per-app entropy value. It is not a secret, but it prevents *other* apps on the same box from trivially unwrapping the blob with a one-liner.

### 4.2 Crash-safety of the lock operation is under-specified — **High**

The plan says plaintext is removed "after encrypted blob verification (SHA-256 round-trip check)". A round-trip check is necessary but **not sufficient**. The correct ordering, which must be written into the plan and tested:

1. Write ciphertext to `<vault_id>.wsv.tmp` in the vault directory.
2. `flush()` + `os.fsync(fd)` on the file.
3. `os.replace()` to the final name (atomic within the volume).
4. `fsync` the **directory** (POSIX idiom; on Windows use `FlushFileBuffers` on a directory handle, or accept the weaker guarantee and document it).
5. Verify the on-disk ciphertext decrypts and hashes to the expected plaintext SHA-256 — **reopen and re-read from disk**, do not trust the in-memory buffer.
6. Commit the `vault_items` row (WAL, `synchronous=FULL` for this transaction specifically).
7. *Only then* unlink the plaintext.

Without step 2/3 and step 6-before-7, a power loss mid-lock gives you either a zero-byte vault entry or an unlinked plaintext with no ciphertext. For the class of files this feature handles (the only copy of a passport scan), that is unrecoverable data loss. **This is the single most likely way to destroy a user's data in the whole product**, and it is currently one sentence in the plan.

### 4.3 "Securely removed" is false — **High**

> Original plaintext file is securely removed

On modern Windows this is not achievable from user-mode Python, and the plan should say so plainly:

| Residue source | Why overwrite-in-place doesn't help |
| :--- | :--- |
| SSD wear levelling + TRIM | The controller remaps; your overwrite lands on different physical cells |
| NTFS journal (`$LogFile`) | Metadata and small-file contents can persist |
| Volume Shadow Copies / restore points | A full prior copy exists, untouched |
| `$UsnJrnl` | Names and change records persist (32 MB default history) |
| Windows Search index | If the path was indexed by Windows, snippets may persist |
| Thumbnail / icon cache | Image previews persist in `thumbcache_*.db` |
| Cloud sync | OneDrive version history holds the plaintext |
| Pagefile / hiberfil | Decrypted buffers may be paged out |

**Recommendation:** delete the phrase "securely removed". Replace with: *"The plaintext is unlinked (best-effort). Copies may remain in system caches, restore points, cloud version history, or the pagefile; Win-Shield cannot guarantee erasure on SSDs. For high-assurance erasure, enable BitLocker and use full-disk encryption."* Also offer to (a) purge VSS for the file's volume with user consent — no, that's too destructive; better: **warn**. And (c) clear the FTS entry for the file on lock.

### 4.4 Recovery and key lifecycle — **High**

For a vault holding irreplaceable documents, the failure modes are asymmetric: **losing access is far worse than an attacker reading the ciphertext**, because losing access is guaranteed to happen (password reset, reimage, hardware failure, profile corruption) while theft is speculative.

The plan mentions "a one-time printable Recovery Key export during Vault initialization" and nothing else. Missing:

- **Mandatory verification** at init: make the user re-type the recovery key before the first file is locked. A recovery key the user never tested is not a recovery key.
- **KEK versioning** (`kek_id` on each vault item) so keys can be rotated without re-encrypting everything, and so a v2 format can decrypt v1 blobs.
- **Vault integrity self-test** on startup and on demand: can the master key be unwrapped? do all DEKs unwrap? does a sampled blob decrypt? Surface the answer as a health indicator, before it matters.
- **DPAPI failure taxonomy**: distinguish "wrong user", "different machine", "profile corrupted", "credential changed" — each needs a different message and a different recovery path.
- **Recovery-key rotation** and a documented "vault migration to a new PC" flow.
- **An export/migration blob** so a user is not locked to one machine without a full unvault of everything.

---

## 5. Cleanup safety and undo — the weakest subsystem

This is the area I would fix first, because the product's promise is explicitly **"zero accidental permanent data loss"** and the mechanism cannot deliver it.

### 5.1 `send2trash` permanently deletes in exactly the target conditions — **Critical**

Microsoft documents that `SHFileOperation`/`IFileOperation` with "allow undo" means *"preserve undo information, **if possible**"*. When it is not possible, **the file is deleted permanently, with no error.** The conditions:

- the item is **larger than the Recycle Bin quota** (default is a small percentage of the volume),
- the **volume has recycling disabled** ("Don't move files to the Recycle Bin"),
- the file is on a **network share or mapped drive**,
- the file is on **removable media** where no `$RECYCLE.BIN` exists,
- path length / permission / sharing edge cases.

`send2trash`'s own tracker has carried this as a known caveat since 2018 ("Windows backend can really delete files in some conditions"), and independent 2026 code reviews of other products found the same class of bug shipping in production — one of them with the memorable reproduction *"Trashing a 25 GB folder of RAWs on a 256 GB drive deletes it permanently while the UI says Recycle Bin."*

Now intersect that with the plan's own lifecycle rules:

> Stale Downloads installers/archives (`.exe`, `.msi`, `.zip`, `.iso`) older than N days
> Large dormant files (≥ 100 MB, untouched for ≥ 90 days)

**The product's primary use case is precisely "delete large old files" — the exact set that exceeds bin quotas and lives on external drives.** On a low-end machine with USB storage, this is not an edge case; it is the main path.

Aggravating factors in the plan as written:

- The pinned dependency list includes `send2trash` but **not `pywin32`**, which means you get the *legacy* `SHFileOperationW` backend rather than the `IFileOperation` path. (And even the `IFileOperation` path needs `FOFX_RECYCLEONDELETE` plus per-item `PostDeleteItem` inspection to distinguish "recycled" from "deleted" — `send2trash` does not surface that outcome.)
- `send2trash` does not report *where* the file went (no `$I` file ID), so you cannot verify the result or reconstruct an undo path.
- No `SHQueryRecycleBin` pre-check, no volume capability probe, no `fAnyOperationsAborted` check.

**Required before Phase 3 ships:**

1. **Capability probe per volume** at scan time: is there a `$RECYCLE.BIN` for this SID? is recycling enabled by policy? what is the bin quota (`SHQueryRecycleBin`)? is it a network/removable volume?
2. **Pre-flight size check**: item size vs remaining bin quota.
3. **Refuse, don't fall back.** If recycling is not possible, *do not delete*. Offer soft-quarantine instead. A refusal is a bug report; a silent permanent delete is a lawsuit.
4. **Verify the outcome**: after the call, assert the source path no longer exists **and** the item is enumerable in the bin. Record the `$I` record if you can get it.
5. **Default to soft-quarantine**, with Recycle Bin as an explicit opt-in per action.
6. **Never** auto-execute any cleanup. Every action is user-approved, per item, with a dry-run preview.

### 5.2 Recycle-bin undo is not implementable as specified — **High**

`POST /v1/cleanup/undo/{action_id}` is listed as covering the journal's actions, which include Recycle Bin moves. There is **no supported API on Windows to restore a file from the Recycle Bin.** Microsoft's own guidance is to enumerate the bin's shell folder and invoke the `Restore` verb through `IContextMenu` — i.e. drive Explorer's UI automation from Python. The old `winshell.undelete` did something like this and is effectively unmaintained.

**Honest options:**

- **(a) Recommended:** make soft-quarantine the *only* undoable mode, and make Recycle Bin actions non-undoable in-product, with the UI saying so and linking to the Recycle Bin. Cheap, honest, correct.
- **(b)** Implement your own trash: move files into a per-volume store with an `$I`-equivalent JSON sidecar, so restore is a rename. This is what the plan's soft-quarantine already is — so just use it consistently and drop the Recycle Bin dependency for undo.
- **(c)** Implement shell COM enumeration + `IContextMenu` restore via `comtypes`/`pywin32`. Possible, ~200–400 lines, brittle across Windows versions, needs Windows CI. Not worth it for v1.

Either way, the plan must stop implying that `send2trash` gives you undo. It gives you *a place the file probably went*.

### 5.3 The undo journal is not transactional — **High**

The plan calls it a "Transactional Cleanup Executor" but filesystem operations and SQLite writes cannot share a transaction. Failure modes:

- Process killed between `move()` and the journal `INSERT` → **orphaned file, no record.** The user cannot find it; the file is in a hashed quarantine folder with no mapping.
- Journal row written, `move()` fails → **phantom record** pointing at a file still in place; a later "undo" moves the wrong thing or errors.
- Batch of 50: 30 moved, crash. Is the action partially applied? Is it undoable? Undefined.

**Required: write-ahead intent logging.**

```
1. INSERT journal(intent) with action_id, source, dest, state='pending'   -- commit
2. perform the filesystem move
3. UPDATE journal SET state='done'                                        -- commit
4. On startup: reconcile — for every 'pending' row, check both paths and
   resolve to 'done' or 'aborted' (idempotent, safe to run repeatedly)
```

Plus: an `action_group_id` so a multi-file operation is undoable as a unit; a checksum recorded before the move so restore can prove byte-for-byte identity (the plan's manual test asserts this — good — but there's no mechanism for it); and a per-volume quarantine so §5.4 doesn't happen.

### 5.4 Quarantine crosses volumes — **High, and easy to miss**

> Soft Quarantine (moves file into `%LOCALAPPDATA%\WinShield\quarantine\<action_id>\`)

`%LOCALAPPDATA%` is on the system drive. Quarantine a file from `D:\` (a second internal drive, an SD card, a USB HDD — all common on low-end machines) and this becomes **a full cross-volume copy**: read the whole file, write the whole file, then delete the source. Consequences:

- **It can fail with disk-full on C:** — while the user's stated goal was to free up space. The "safe" path is the path that fills the system drive.
- It is **non-atomic** (a crash leaves a partial copy *and* the original, or worse, a deleted original with a partial copy if ordering is wrong).
- It **doubles the time and I/O** for large archives/ISOs — the very files lifecycle cleaning targets.
- It **cannot restore atomically** (again a full copy back).
- On a nearly-full disk it makes the situation worse before it makes it better.

**Fix:** per-volume quarantine root, e.g. `<volume>:\$WinShield\quarantine\...` (with `$` prefix to discourage Explorer browsing and a hidden/system attribute), created on demand, with a fallback to the system drive **only** for small files and only with an explicit warning. Same-volume moves are `MoveFileEx` renames: atomic, instant, no extra space. This one change removes a whole class of data-loss bugs.

Also missing: a **retention/purge policy** for quarantine (it will grow without bound), a **size cap with eviction warning**, and a rule that the quarantine directory is excluded from indexing **and from the watcher** (see §9.1).

### 5.5 Duplicate "keep" heuristics will anger users — **Medium**

"newest / shortest path / non-Downloads folder" is a reasonable default but will sometimes propose deleting the file the user actually uses. Missing:

- **Never auto-delete** — the plan is right that it doesn't, but make it an explicit invariant with a test.
- **Show all metadata for each candidate** — modified, created, accessed, path depth, whether any copy is vaulted, whether any copy is inside a synced folder.
- **Hard links must be detected before declaring a duplicate.** Two hard links to the same inode have identical content, identical size, and **identical file ID**. Deleting one reclaims **zero bytes**. If the plan's Stage 1 groups by `size_bytes`, a file with 5 hard links shows as a "duplicate group" reclaiming 4× its size — which is a lie. **Group by (volume, file_id) first**, and treat same-`file_id` entries as one file. This is a concrete correctness bug the plan will ship.
- **Sparse and compressed files**: `size_bytes` vs allocated size can differ enormously. Reclaimable-bytes math will be wrong. Report both "logical" and "on-disk" size.
- **pHash near-duplicates must never be auto-deleted**, only surfaced for review with a side-by-side preview. Screenshots and UI mockups are a classic false-positive cluster for `dHash` (mostly-white layouts, similar structure). Use `pHash` (DCT-based) as well as `dHash`, require matching aspect ratio, and gate on a minimum image entropy.

---

## 6. Service architecture, concurrency, and API design

The plan describes a FastAPI daemon with a watcher, an indexer, a deduper, a hasher, a sensitivity scanner, and a vault — all touching one SQLite database — and never states a concurrency model. This is the second-largest structural gap after the threat model.

### 6.1 Every operation shares one SQLite writer — **High**

WAL mode gives you concurrent readers but **exactly one writer**. The plan has at least five writers: the folder watcher, the incremental scanner, the dedupe hash-persister, the sensitivity tagger, and every API mutation. Under load this produces `SQLITE_BUSY` / "database is locked", which will manifest as random 500s and lost index updates.

**Required:**
- A single writer **thread** (or asyncio task) owning all writes, fed by a bounded queue. Reads go direct on a pooled connection with `PRAGMA query_only=1`.
- `PRAGMA busy_timeout=5000` on every connection.
- Batched transactions (e.g. 500 rows) for indexing, not one commit per file — a per-file commit at 50k files is ~50k fsyncs.
- Explicit `synchronous=NORMAL` for the index, and `FULL` for vault/journal critical sections (see §4.2). These are different durability needs; one global pragma is wrong.
- `PRAGMA quick_check` on startup, and a documented recovery path for a corrupt DB (rebuild the index; **never** lose the vault metadata, which lives in the same file — consider a **separate DB file for vault metadata** so index corruption cannot touch it).

That last point matters: putting `vault_items` and the index in the same SQLite file means a corrupt index (very likely over years of WAL churn and power loss) can take the vault's *metadata* with it, and then your ciphertext blobs are unopenable even though they are intact. **Split the files.**

### 6.2 Blocking work in async handlers, and side-effecting GETs — **High**

- `GET /v1/dedupe/scan`, `GET /v1/lifecycle/scan`, `POST /v1/index/scan` are described as scan triggers. A scan takes minutes. Held open in a request handler, it will hit client/proxy timeouts, block the event loop if implemented synchronously, and give the UI no progress.
- Default uvicorn is one worker with one event loop. A `def` handler runs in the threadpool (default 40 threads) — fine — but an `async def` handler doing `hashlib` / `sqlite3` / `os.walk` **freezes the whole UI**, including the search box.
- Hashing and extraction must never run on the loop.

**Required:** a job model.

```
POST /v1/jobs {kind: dedupe_scan, params} -> 202 {job_id}
GET  /v1/jobs/{id}            -> {state, progress, counters, error}
GET  /v1/jobs/{id}/events     -> SSE stream
POST /v1/jobs/{id}/cancel     -> 202
```

With: one active scan job per kind, a bounded `ThreadPoolExecutor` sized from the hardware tier, cooperative cancellation checks between files, resumable checkpoints (see §7.5), and all `async def` handlers containing zero blocking calls. Two named invariant tests: *"a full scan never increases p95 search latency above X"* and *"cancel stops within 2 seconds."*

### 6.3 The hardware governor is under-specified as a control system — **Medium**

The tier matrix is a good idea, but as written it is a lookup table, not a controller. Problems:

- **No hysteresis.** "High CPU (> 75%)" is a *momentary* reading. A build or an AV scan will flip a user from Tier 2 to Tier 0 and back several times a minute. Every flip implies model load/unload and index-format changes. You need an EWMA over ~30 s, a dwell time (e.g. don't re-evaluate for 5 minutes), and a two-threshold Schmitt trigger.
- **`< 6 GB` free/total RAM conflates two different things.** "Free RAM < 6 GB" is true on almost every 8 GB machine and also on a 32 GB machine running Chrome. "Total RAM < 6 GB" is what you mean for tiering. Also, use **available** (reclaimable) memory, not free.
- **No transition semantics.** What happens to Tier-2 vectors when you drop to Tier 0? Answer must be: they stay on disk, are not queried, and are not built; queries silently degrade to lexical with a UI indicator. Write this down.
- **No index-format migration story.** If Tier 1 and Tier 2 produce different vector representations, a machine that changes tier (or a user who roams a data directory) must handle both. Version the vector format.
- **Battery/AC polling**: `psutil.sensors_battery()` on Windows polls; pick a sane interval (30–60 s), cache it, and don't let it be a wakeup source on a laptop.
- Needs a **deterministic mock injection point** — the plan says this, good, keep it, and make the governor a pure function of a `HardwareProfile` snapshot so it is trivially testable.

### 6.4 Indexing scope misses the biggest real-world case — **High (see §9.3)**

`AppData` is excluded, which is right. But `%LOCALAPPDATA%\WinShield` *is inside `AppData`* — and the plan puts the database, WAL, quarantine, and vault there. If the exclusion matcher is ever wrong (case-sensitivity, 8.3 names, junctions, `\\?\` prefixes), the watcher will watch its own DB writes, the indexer will try to index `.wsh` blobs and the WAL, and you get a **feedback loop** that spins at 100% CPU. Also the WAL is rewritten constantly → constant watcher events → constant rescans.

**Required:** an absolute-path, canonicalised, hard-coded self-exclusion of the data directory that is applied *before* any pattern matching, plus a startup assertion and a test.

---

## 7. Performance claims: measured vs. claimed

I built real indexes rather than reasoning about them. Source: `audit/bench_clean.py`, results in `audit/bench_results.json`.

### 7.1 FTS5 — the "sub-50ms" claim is conditionally true

20,000 documents × 500 words each (10M words indexed):

| Tokenizer | Index size | Full-token query | Prefix query (`rep*`) | Substring query (`port`) |
| :--- | ---: | ---: | ---: | ---: |
| `unicode61 remove_diacritics 2` — **the plan's choice** | 147.7 MB | **0.05 ms** | **64.7 ms** ❌ | 0.02 ms (0 hits — no substring support) |
| `unicode61` + `prefix='2 3'` | 174.9 MB | 0.12 ms | **0.12 ms** ✅ | 0.05 ms (0 hits) |
| `trigram` | 315.3 MB | 0.52 ms | 0.86 ms | **0.14 ms** ✅ (50 hits) |

Earlier run at 60k docs: `report*` took **435 ms** p50. Prefix-query cost scales with the number of distinct terms in the index, so on a real 100k+ document library a bare `unicode61` index gives you **hundreds of milliseconds** on the query shape users type most (they type half a word and expect results). On a low-end CPU, multiply by 3–5.

**Findings:**

1. The plan's Tier 0 description says "BM25 + **trigram/prefix matching**" while specifying `tokenize='unicode61'`. **These are mutually exclusive.** `unicode61` gives you neither substring matching nor cheap prefix matching.
2. **Substring search silently returns zero results** with the plan's tokenizer. A user searching `passw` for `passwords.txt` gets nothing. This is the classic "search is broken" bug report.
3. **Fixing it has a real cost on the hardware this product targets:** `trigram` costs **2.1× the index size** (315 MB vs 148 MB for 10M words). On a 100k-doc corpus that is roughly 1.5 GB of index. On a 64 GB eMMC low-end laptop that is not acceptable as a default.
4. **Recommended configuration:** `prefix='2 3'` on the main table (cheap: +18% size, prefix queries go from 65 ms → 0.12 ms, a **540× improvement**), plus an **optional** trigram table used only for substring/fuzzy, built lazily and only above a certain tier, or only for filename/short-text columns. Do not index full 256 KB bodies into a trigram table.
5. Treat "sub-50ms" as an **SLO with a stated corpus size and hardware baseline** (e.g. "p95 < 50 ms at 100k files on a 4-core/8 GB laptop, full-token queries; p95 < 120 ms for prefix"), not as a design fact. Then **write a test that enforces it**, or it will regress silently.

### 7.2 Idle memory — the 60–120 MB target is optimistic

Measured: **25.2 MB RSS** for a bare Python 3.13 + uvicorn + FastAPI `/healthz` daemon. That is your floor. Then add:

| Component | Rough steady-state cost |
| :--- | ---: |
| Baseline + uvicorn + FastAPI | 25 MB *(measured)* |
| `pydantic` + `pydantic-settings` model graph | 10–20 MB |
| `watchdog` threads + buffers | 5–15 MB (grows with watched roots) |
| `httpx` client + TLS | 5–10 MB |
| **`Pillow`** (imported for dHash) | **15–40 MB** |
| **`numpy`** (imported for semantic index) | **15–30 MB** |
| `cryptography` (imported on vault use) | 10–20 MB |
| SQLite page cache + FTS structures | 10–50 MB depending on corpus |
| Python heap fragmentation over days | +20–40% |

Realistic idle figure with Pillow and numpy imported: **120–200 MB**, and higher after a large scan (SQLite cache + fragmentation). That does not fit "~60–120 MB" and definitely does not fit Tier 0 on a 4 GB machine.

**Fixes:** lazy-import `Pillow`, `numpy`, and `cryptography` on first use and unload where possible; run dHash and the semantic index in a **separate short-lived worker process** so their memory is returned to the OS between runs; cap SQLite `cache_size`; and **measure it**. Publish a HUD number that is real (the plan already plans a "Hardware HUD" — make it show actual RSS, so the claim is self-verifying).

### 7.3 Semantic tier memory — off by orders of magnitude

The plan says Tier 1 uses "pure-Python/NumPy hashed n-gram + TF-IDF cosine similarity (**<15 MB RAM**)" with "a lightweight sparse/dense local vector blob per file", and "≤ 2 MB per doc".

Measured: a single 7,306-character document produces **1,594 unique 4-grams**; stored in a Python `dict` that is **~153 KB**, i.e. **~164 KB/doc** in string-keyed form. Projected:

| Docs | Python-dict sparse vectors |
| ---: | ---: |
| 1,000 | 0.17 GB |
| 10,000 | 1.68 GB |
| **100,000** | **16.8 GB** ❌ |

So "≤2 MB per doc" is what you get if you *choose* a fixed 512-dim dense `float32` vector (2 KB/doc — 1,000× smaller than the dict). The plan conflates an unspecified "blob" with an unachievable memory budget.

Measured for the realistic option — 100k × 512-dim `float32` dense = **205 MB** resident, and a brute-force cosine scan takes **11.1 ms/query** on this container (3–5× slower on a low-end CPU → 35–55 ms, before lexical fusion and post-filtering).

**Required, and absent from the plan:**

- A **concrete vector representation**: hashed to fixed dimension (256–512), `int8` or `float16` quantised, stored as a single BLOB, memory-mapped as one contiguous `numpy` array (not a row-per-file BLOB scan).
- An explicit **memory budget per tier**, with a formula: `docs × dim × bytes_per_component + index overhead`, and a **document cap** above which semantic indexing simply stops ("semantic index covers the 50,000 most recent/modified files").
- An honest statement that `int8` quantisation of a hashed n-gram bag is a **lexical** method — it finds co-occurrence, not meaning. It will not answer "invoice from the vendor in Berlin" unless those words appear. Do not call it semantic search in the UI; call it "related terms" or "fuzzy". (If you want real semantics, you need an ONNX MiniLM-class INT8 model: ~22 MB model, ~90 MB runtime, per-tier gated. That is a Tier 2 feature only.)
- Storage in SQLite blobs at 100k docs means a **sequential scan of 205 MB per query** — acceptable at 11 ms, not acceptable if it grows. State the cap. Or note `sqlite-vec` / a memory-mapped `.npy` sidecar as the growth path.

### 7.4 Crypto and hashing throughput — these claims are fine

Measured on this container, single-threaded:

| Operation | Throughput | Implication |
| :--- | ---: | :--- |
| SHA-256 | 1,077 MB/s | A 500 GB dedupe pass = ~8 min of pure hashing *if* I/O allows |
| SHA-1 | 1,340 MB/s | No reason to use it |
| MD5 | 649 MB/s | Slower than SHA-256 on modern CPUs — don't bother |
| **BLAKE3** | **4,655 MB/s** | **4.3× SHA-256**; pip wheels exist for Windows |
| AES-256-GCM encrypt | 1,363 MB/s | Vault lock of a 4 GB file ≈ 3 s I/O-bound — fine |
| PBKDF2-SHA256, 120k iters | 22.5 ms | **Below OWASP** (see §8.4) |
| PBKDF2-SHA256, 600k iters | 106.8 ms | OWASP current recommendation |
| scrypt (n=2¹⁵, r=8, p=1) | 89.3 ms | Memory-hard; 32 MB working set |

So: **the hashing choice in the plan is defensible but inconsistent** — it says "full BLAKE3/SHA-256" and then pins neither `blake3` nor explains the fallback. Pick **BLAKE3** (4× faster, matters on a low-end CPU) with a documented SHA-256 fallback for verification of external hashes. And note the real bottleneck in dedupe is **disk I/O, not CPU** — on a 5400 rpm HDD you will be doing ~100 MB/s, so the hashing algorithm barely matters for the *first* pass. It matters for *repeat* passes, which is why incremental hashing with a persistent hash cache is the real optimisation, and the plan's `files` table does store `full_hash` — good — but there is no statement that Stage 3 is skipped for files whose `(size, mtime_ns)` are unchanged.

### 7.5 No indexing throughput budget — **Medium**

The plan never states a target like "10,000 files indexed in X minutes on Y hardware", which means nobody can tell whether the implementation is acceptable. Based on the above, for 10k files averaging 100 KB with 256 KB extraction caps: ~5 min CPU-bound on a low-end machine, plus hashing if dedupe runs concurrently. **Write the budget down and benchmark it in CI**, and make the indexer **resumable** (a checkpoint row per root: last completed path + a queue table) so a cancelled or crashed scan does not start from zero.

---

## 8. Sensitive-data handling

### 8.1 The index leaks what the vault protects — **Critical**

This is the most serious *internal contradiction* in the plan.

- Phase 2 indexes **content snippets** into `files_fts` for `.env`, `.key`, `.pem`, `.json`, `.yaml`, `.ini` — i.e. **the exact file types Phase 4 classifies as CRITICAL and locks in the vault.**
- That FTS table lives in an **unencrypted SQLite file** at `%LOCALAPPDATA%\WinShield\`.
- The plan then says the vault provides "real cryptographic protection for sensitive files".

Net effect: for every secret file on the machine, Win-Shield creates a **second, unencrypted, greppable copy of the first 256 KB** — on disk, backed up by whatever backs up the user profile, indexed by any disk-forensics tool, and readable by the same in-session attacker that defeats DPAPI (§3.1).

**Fixes, in order of preference:**

1. **Never index content for files flagged HIGH/CRITICAL.** Index *metadata only* (name, path, size, dates, type). Search across the filename/path still works; the secret payload never enters the index.
2. **Redact at extraction time**, before the text ever reaches FTS: run pattern matching first, replace matches with `[REDACTED:<type>]`, and store only the redacted text. The plan's intent ("redacted finding snippets") is right but it is applied to *findings*, not to the *FTS content*. Apply it to both.
3. Encrypt the FTS content column at rest (SQLCipher, or a custom encrypted blob with FTS over metadata only). Note SQLCipher adds a native dependency and conflicts with the "no compiler" goal — probably not worth it versus option 1.
4. Let the user **exclude extensions entirely** and default `.env`, `.pem`, `.key`, `.pfx`, `id_rsa`, `*.kdbx` to metadata-only.

Also: on vault lock, **delete the file's FTS row and any extracted text**, and add a test that asserts `SELECT count(*) FROM files_fts WHERE content_snippet LIKE '%BEGIN PRIVATE KEY%'` is zero after a scan of a synthetic key.

### 8.2 Detection quality is unfalsifiable as planned — **Medium**

There is no corpus, no precision/recall target, and no false-positive budget, so "sensitivity detection works" cannot be tested. In practice, regex + Shannon entropy over developer folders produces a **very high** false-positive rate (base64 in images, hashes in lockfiles, minified JS, test fixtures) and a **high** false-negative rate (any secret past the 256 KB extraction cap; secrets in binary files; secrets split across lines).

Specific corrections:

- **Luhn is not enough** to suppress card-number false positives; real payment-card detection also needs BIN prefix ranges and length constraints, and even then it fires on test data.
- **Aadhaar needs the Verhoeff checksum**, and **PAN** needs its structural rule + the fact that there is no public checksum (so cap the confidence at MEDIUM). Without checksums, 12-digit and 10-char patterns will fire on order numbers and invoice IDs constantly. For an Indian user base this is the difference between a useful feature and noise.
- **Scan coverage should match the deduper's coverage.** The deduper reads *whole files*; the sensitivity scanner reads *256 KB*. A private key at byte 900 KB of a `.txt` log is hashed but not scanned. Either scan a head+tail sample plus full scan for `HIGH`-risk extensions, or state the limitation.
- Define a **labeled evaluation set** (synthetic secrets, real-looking negatives, a lockfile, a minified bundle, an image) and assert precision ≥ 0.9 / recall ≥ 0.9 on it. That is the only way this claim becomes testable.

### 8.3 The audit log needs the same hardening as the vault — **Medium**

`audit_log` is described as "append-only" but nothing enforces it. An attacker in-session will delete their traces. If the audit log is a security control (it is presented as one), then: append-only by construction (a separate SQLite DB with an `UPDATE`/`DELETE` trigger that raises, or a hash-chained append-only file), a chain hash so truncation is detectable, and no raw secrets in it (the plan says this — good, enforce with a test).

Also, the audit log will contain the user's **filenames and search terms** if you log them. That is itself sensitive. Decide and document what is logged; default to paths hashed or redacted, and never log search *queries* (they are the most revealing thing about a person).

### 8.4 PIN fallback: below current guidance and wrong factor class — **Medium**

- **Iterations:** 120,000 for PBKDF2-HMAC-SHA256 is **5× below** the current OWASP recommendation of 600,000. Measured cost at 600k is 107 ms — perfectly acceptable for a once-per-unlock operation on a low-end CPU. Fix the number (and store the iteration count in the record so it can be upgraded).
- **Better:** use **Argon2id** (`argon2-cffi`, ships wheels, no compiler) with a memory cost that a low-end laptop can afford (~64 MB, ~100–200 ms). Memory-hardness matters far more than iteration count against GPU attack, and it is the OWASP first choice.
- **Factor class:** a 4–6 digit PIN is a **low-assurance** factor. Concretely: a 4-digit PIN is 10,000 candidates; at 22.5 ms each that is **4 minutes** of offline attack. Even at 600k iterations it is **18 minutes**. So the PIN *must not* be the thing that wraps the master key on its own. Either (a) require ≥ 8 characters and a device-bound component (TPM), or (b) present it as "convenience unlock for a vault whose key is already device-bound", and never let it raise the assurance level used in the audit trail to the same value VeriFace uses.
- **Naming:** logging PIN unlocks as `FALLBACK_AUTHENTICATED` is consistent with the plan's enum, but reusing the same label that VeriFace-shield uses for its own fallback will confuse the audit trail. Namespace it: `WINSHIELD_FALLBACK_PIN` vs `VERIFACE_FALLBACK_*`.
- **Rate limiting** — see §3.4. Without it none of the above matters.

---

## 9. Windows platform correctness

The plan is written as if Windows were POSIX with a DPAPI bolted on. These are the gaps that will produce real bug reports.

### 9.1 Paths and names — **High**

| Issue | Why it bites | Fix |
| :--- | :--- | :--- |
| **MAX_PATH (260)** | Deep `Documents`/OneDrive trees routinely exceed it. `os.walk` silently returns short paths; Python's `open` fails with `FileNotFoundError` on long paths unless the process is long-path-aware | Use `\\?\` extended-length prefixes internally, canonicalise once at the boundary, and set the long-path manifest/registry awareness. Test with a 300-char path. |
| **Case-insensitivity** | `Files.txt` and `files.txt` are the same file; your `path UNIQUE` constraint will treat them as different if you store the as-given case, producing duplicate rows and a fake dedupe group | Store a **normalised key** (`NTFS case-fold`) in a separate `path_key` column with the UNIQUE index; keep the display path as-is |
| **Reserved device names** | `CON`, `PRN`, `AUX`, `NUL`, `COM1`… cannot be opened by normal APIs even with extensions in some cases | Detect and skip with a logged reason |
| **Trailing dots/spaces**, Unicode NFC/NFD | Two distinct-looking names map to one file | Normalise to NFC; never trust the string |
| **Alternative Data Streams** | A `.txt` can hide a 10 MB secret in `file.txt:secret` — invisible to your extractor, invisible to Windows Explorer | Read `:Zone.Identifier`/all streams? At minimum, document that ADS content is not scanned, and record ADS presence as a sensitivity signal. |
| **Junctions & symlinks** | Recursion loops, and **double-counting**: the same file reached via two paths appears to be two files | Track visited `(volume_serial, file_id)` to break loops and dedupe the walk |
| **`\\?\` + relative paths** | The extended prefix disables normalisation — `.` and `..` are no longer resolved | Canonicalise **before** prefixing, never after |

### 9.2 Locked and in-use files — **High**

`pagefile.sys`, `hiberfil`, `.ost`/`.pst`, `.mdf`, `.vhd`, anything open in Excel/Photoshop, and half the contents of `ProgramData` will fail to open with a sharing violation. The plan has no error taxonomy. Required: a per-file outcome enum (`ok | locked | access_denied | too_large | not_found | transient | skipped_by_policy`), a retry-with-backoff queue for `transient`, and counters surfaced in the UI. Without it, "indexed 84,000 files" hides that 6,000 were unreadable and search will mysteriously miss things.

### 9.3 OneDrive / Files On-Demand will download the user's entire cloud library — **High**

This is a genuinely product-killing bug and it is not mentioned once in the plan. On modern Windows, OneDrive files are **placeholders**: they have real names, sizes, and timestamps but no local content. Reading one **triggers hydration** — Windows blocks the read until the file is downloaded from the cloud.

So: user adds their `OneDrive` folder → your indexer reads every file (≤256 KB each) → **OneDrive downloads the entire library** → the user is on a metered connection, out of disk, and furious. This is a well-documented failure mode of "find in files" tools and backup agents; multiple open-source projects shipped this bug and had to fix it in 2026.

The corresponding trap in the other direction is just as bad: to avoid hydration, some tools skip **all reparse points** — but OneDrive folders *are* reparse points (`IO_REPARSE_TAG_CLOUD_*`), so a naive "skip reparse points" walk **silently indexes nothing at all** in OneDrive, reporting a clean scan of zero files.

**Required:**
- Check `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS (0x400000)`, `FILE_ATTRIBUTE_RECALL_ON_OPEN (0x40000)`, and `FILE_ATTRIBUTE_OFFLINE (0x1000)` from **directory metadata only** (reading attributes does not hydrate).
- Default policy: **index metadata only for dehydrated files**; never hydrate without explicit opt-in. Show a pre-flight estimate: *"412 files (6.2 GB) are online-only. Index names now, or download them?"*
- Distinguish **real links** (symlink/junction, where `LinkTarget != null`) from **non-link reparse points** (cloud placeholders, dedup, HSM) and only refuse to descend into the former.
- Mark content-derived fields as "pending" so a later scan fills them in once the file becomes local.

### 9.4 Watcher reliability — **High**

Two independent, documented problems:

1. **`ReadDirectoryChangesW` buffer overflow drops events.** When more changes arrive between reads than the buffer holds, Windows completes the call with **zero bytes** and `ERROR_NOTIFY_ENUM_DIR`, meaning *"changes were lost, re-enumerate the directory."* Libraries frequently ignore this and continue as if nothing happened. This is a live, repeatedly-rediscovered 2026 bug class across Rust, Go, and JS watchers. The plan's debounce (300 ms) does not address it — debouncing *increases* the chance of overflow by reading less often.
2. **`watchdog` 7.1.0 shipped a Windows regression** (Nov 2026) where `get_events()` waited for a full quiet timeout, so *no events at all* were dispatched while a watched tree was continuously active. It passes on Linux; it starves on Windows. Fixed in Nov 2026 — **so the plan must pin a known-good version and test this exact scenario.**

**Required:**
- Pin `watchdog` explicitly and add a regression test: write a file every 200 ms for 5 s and assert events arrive during the churn.
- Treat overflow as a **first-class event**: on `ERROR_NOTIFY_ENUM_DIR` (or zero-byte read), mark the watched subtree dirty and schedule a **rescan of that subtree**.
- **Belt and braces:** a periodic reconciliation scan (e.g. every 30 min idle, or on daemon start) that re-walks the root and diffs against the index. Every serious desktop search tool has one; a watcher alone *will* drift. The plan's "instant search" promise is really a promise about the *reconciliation* design, and it has none.
- Handle **root unavailable**: USB drive ejected, network share offline, drive letter remapped. Without it, every search returns hundreds of stale results pointing at `D:\` paths that no longer exist, which is the #1 user-visible quality complaint in this category.
- Handle **rename** explicitly (delete + create with the same `file_id`) so a rename does not trigger a full re-extract and re-hash of a 4 GB file.
- Raise the RDCW buffer size (the default `watchdog` buffer is small) and/or watch per-root rather than per-subdirectory to reduce handle count.

### 9.5 `USN Journal` is deferred, which is correct — but the trade-off should be stated

The plan says USN is "left as an optional elevated provider". Good call: it requires an **admin-elevated handle on the volume**, and it has a hard history limit (default ~32 MB) after which the oldest records are discarded, so a first run still needs a full MFT enumeration. But note what you give up:

- No **rename/delete history** you can trust (USN gives you `FILE_DELETE` records with FRN + parent FRN, but reconstructing the **full path of a deleted file** is genuinely hard — the parent may also be gone).
- No incremental catch-up after the daemon was off (your watcher only sees events while running; USN would let you replay).
- **Everything (voidtools)** gets its famous near-zero-overhead speed precisely from USN + MFT. Your FTS5-on-watchdog architecture is a different, heavier design. Be honest in the README about the trade-off (no admin = no USN = periodic rescans).

---

## 10. Test and verification plan

The plan lists five test files for 21 modules and no CI. Specific gaps:

### 10.1 Missing test *classes*, not just missing tests — **High**

| Missing class | Example test that must exist |
| :--- | :--- |
| **Fault injection** | `SIGKILL`/`TerminateProcess` between every pair of steps in the cleanup and vault sequences; assert no data loss and full reconciliation |
| **Disk full** | Fill the volume, then attempt quarantine/vault/index; assert graceful, informative failure with no partial state |
| **Locked file** | Hold a file open with a share-deny handle; assert `locked` outcome, no crash, retry queued |
| **Drive removal** | Index a USB folder, then unmount mid-scan; assert no stale rows and no crash |
| **DB corruption** | Truncate/flip bytes in the SQLite file; assert `quick_check` catches it, index rebuilds, **vault metadata survives** |
| **Long paths / Unicode / case** | Property-based tests over generated path sets including 300-char, Devanagari, emoji, trailing dots |
| **Watcher overflow** | Write 5,000 files in a burst; assert the index converges (this is where the plan has zero coverage) |
| **Performance regression** | Assert p95 search latency and peak RSS on a fixed 100k-file fixture |
| **Security** | Assert no secret appears in FTS/logs/audit; assert Host/Origin rejection; assert rate limiting on `/v1/biometric/verify`; assert no unauthenticated API call succeeds |

### 10.2 The tests as written will pass on Linux while Windows is broken — **High**

`mypy`, `ruff`, and `pytest` on a dev's machine or in a Linux container will exercise **none** of: DPAPI (`ctypes` + `Crypt32`), `send2trash`'s Windows backend, `ReadDirectoryChangesW`, MAX_PATH behaviour, case-insensitive paths, USN, NTFS hard links, OneDrive attributes. That is most of the risk surface.

**Required:** a **Windows** CI matrix (GitHub Actions `windows-latest`, Python 3.12), plus `pytest.mark.skipif(sys.platform != "win32")` markers that are *visible* in the report so a Linux run does not look green when a third of the suite was skipped. Also add: `pip-audit` / `osv-scanner` for dependency CVEs, `bandit` or `semgrep` for security linting, and a **lockfile with hashes** (`uv.lock` or `pip-compile --generate-hashes`) — a security product that installs unpinned transitive dependencies is a supply-chain hole.

### 10.3 `mypy --strict` on this codebase is a trap — **Low, but plan it**

Heavy `ctypes` (DPAPI structures), `sqlite3.Row`, and `psutil` will require a large number of `# type: ignore` comments, which then hide real errors. Decide the policy up front: `--strict` on pure-logic modules, a relaxed profile (`--disallow-untyped-defs` only) for the platform layer, and `--warn-unused-ignores` so stale ignores fail the build. The plan's blanket `mypy winshield` will either be noisy or selectively ignored in a way nobody audits.

### 10.4 Manual verification is a happy-path script — **Medium**

The four manual steps test only success. Add negative manual tests: disconnect VeriFace *during* an unlock; lock a file that is open in another app; quarantine a 30 GB file to a nearly-full disk; kill the daemon mid-scan and restart; unplug the drive being scanned.

---

## 11. Planning hygiene and delivery

| Gap | Consequence | Fix |
| :--- | :--- | :--- |
| **No estimates anywhere** | The plan cannot be scheduled or staffed. Realistically this scope (21 modules, ctypes FFI, COM/shell, crypto, ML tiers, biometrics, web UI, CLI, tests) is **4–8 months of one experienced developer**, or 8–12 weeks for two. | Add per-phase estimates with a range, and a critical path |
| **No acceptance criteria / definition of done** | "Phase 3 complete" is unfalsifiable | Each phase gets 3–6 binary, testable exit criteria (see §7 gates) |
| **No SLOs** | Every performance claim is decorative | Numeric SLOs + regression tests: search p95, index throughput, peak RSS per tier, cleanup latency |
| **No schema migration story** | `PRAGMA user_version` + numbered migrations must exist from day one; otherwise the first schema change bricks every install | Alembic-style migration runner, tested |
| **No rollback / uninstall** | A user who wants out must be able to unvault everything, remove the daemon, and delete the data dir cleanly | `winshield uninstall --vault-out <dir>` and a documented manual path |
| **No upgrade path for the vault format** | Same as schema: `kek_id` + format version in every blob | Already covered in §4.4 |
| **No packaging/distribution plan** | Python + native deps + a background service = PyInstaller/Nuitka, an installer (MSIX/WiX), a code-signing cert (~$300–500/yr, EV cert for SmartScreen), auto-update, and **AV vendor false-positive management** | Decide now; it materially affects dependency choices (e.g. avoid `numpy` if a Nuitka onefile build gets flagged) |
| **No observability** | Bugs are invisible in the field. For a privacy tool you *want* no telemetry — so build a **local, exportable diagnostic bundle** (logs, hardware profile, index stats, error counters) the user can attach to a bug report | `winshield diagnose --out bundle.zip` |
| **No license/notice handling** | `watchdog` Apache-2.0, `cryptography` Apache-2.0/BSD, `Pillow` MIT-CMU, `send2trash` BSD-3, Python PSF. Any ONNX model is a separate licence. | `NOTICE` file + a licence check in CI |
| **Python 3.12 pinned but 3.13/3.14 exist** | Free-threaded builds and `sqlite3` changes will land; pin the interpreter in `pyproject.toml` (`requires-python = ">=3.12,<3.13"`) | Do it, and record why |

---

## 12. Scope and positioning — the strategic finding

The plan builds **three products**: a search engine, a disk cleaner, and a security vault. Each has a mature incumbent:

| Capability | Incumbent | Honest assessment |
| :--- | :--- | :--- |
| Instant Windows search | **Everything** (voidtools) — USN/MFT-based, sub-ms, ~10 MB RAM, free | You will not beat it on speed, footprint, or maturity. Your FTS5 design is heavier and slower by construction (§9.5). **Do not compete here.** |
| Search + launcher | PowerToys Run, Wox, Flow Launcher | Crowded, but these are launchers, not file-content search |
| Duplicate finding | dupeGuru, Czkawka, Duplicate Cleaner, AllDup | Strong, mature, free. Differentiator available: **safe, reversible, explained** cleanup for non-technical power users |
| Disk cleanup | TreeSize, WinDirStat, Storage Sense, WizTree | Very strong for *visualisation*; weak on *safe lifecycle policy* |
| Encrypted vault | VeraCrypt, Cryptomator, 7-Zip, BitLocker, Windows EFS | Mature, audited. Your differentiator must be **friction**, not crypto strength |

**Where the real, defensible gap is:** nobody currently ships *"a local tool that finds what's safe to delete, explains why in plain language, and can always undo it — on a cheap laptop."* That is a genuine product. The vault is a good second act because it shares the same trust relationship ("you already trust this tool with your file list").

**Recommendation — narrow v1:**

1. **Ship the Cleaner first** (dedupe + lifecycle + reversible quarantine + undo). It is the highest-value, lowest-risk, most differentiated piece, and it exercises the platform code (paths, hard links, loops, locks, OneDrive) that everything else depends on.
2. **Ship the Vault second**, once §3.1 and §4 are resolved. Treat it as an *encryption-at-rest feature*, honestly described, not a "zero-trust biometric platform".
3. **Ship Search as a thin FTS5 layer over the index you already built** — a "find" box in the cleaner UI, not an Everything competitor. Drop semantic search from v1 entirely (it is the least differentiated, most memory-hungry, and least measurable feature). Add it in v3 if the index proves fast and the memory budget allows.
4. **Keep the hardware tiering** — it is the most original idea in the document and it directly serves the stated market.

This roughly halves the v1 surface, which is the difference between shipping and not shipping.

---

## 13. What is genuinely strong (do not lose this)

Credit where it is due — a fair audit says what is right:

1. **The envelope-encryption design is correct.** Per-file DEK, GCM, AAD binding, DPAPI-wrapped master key, printed recovery key. Better than most implementations. Fix the trust anchor (§3.1), not the crypto.
2. **Local-first with no cloud is the correct posture** for this category in 2026, and it is a real differentiator as more tools become subscription/telemetry-based.
3. **Multi-stage dedupe (size → 4 KB partial → full hash)** is the standard, correct algorithm, and the plan gets the ordering right (cheapest discriminator first).
4. **The Recycle Bin + undo-journal *instinct* is right.** The execution has holes, but "never lose data" is the correct north star and most competitors do not have it.
5. **Hardware-adaptive tiering is genuinely novel** for this category and directly serves the low-end-hardware persona. It is also the hardest thing to get right (§6.3) — which makes it worth prototyping early.
6. **Zero-build web UI is the right call.** No bundler, no node_modules, no supply chain, minimal footprint, tiny attack surface. Correct engineering judgement.
7. **Explicit refusal to touch system paths, plus an audit log**, are the right instincts for a tool that deletes files.
8. **Pinning `ruff` + `mypy --strict` + `pytest` from day one** is good hygiene, and rarer than it should be.
9. **The document itself is well written** — decision tables, explicit trade-offs, named endpoints, ASCII/Mermaid architecture. The failure is not in thinking; it is in *verification*.

---

## 14. Revised plan: insert Phase 0, then reorder

### Phase 0 — De-risking spikes (3–5 days, no product code)

Six throwaway scripts, each answering a question that can currently invalidate the plan. Each gate is **pass/fail with a number.**

| Gate | Spike | Pass criterion |
| :--- | :--- | :--- |
| **G1 — Trash safety** | Probe recycling capability on C:, D:, a USB stick, a network share, and a 3 GB file vs bin quota. Call `send2trash` and detect the permanent-delete case. | You can **reliably predict**, before calling, whether a file will be recycled; refusal path works |
| **G2 — DPAPI reality check** | Encrypt with `CryptProtectData`; decrypt from a *different* process as the same user; then attempt as a different user; then rename the machine's profile dir. | You have written down, correctly, exactly what the vault protects against |
| **G3 — Watcher under load** | 5,000-file burst + continuous churn; observe overflow and event starvation on the pinned `watchdog` version. | Overflow is detected and a subtree rescan converges the index within 30 s |
| **G4 — Index benchmark on target hardware** | 100k files, FTS5 with `prefix='2 3'` vs bare `unicode61`, prefix and substring queries; measure p50/p95 and index size on the **weakest machine you intend to support** | You have a real SLO number, from a real low-end CPU |
| **G5 — Memory reality** | Full daemon with Pillow + numpy + cryptography imported; measure RSS idle, after a scan, after 24 h; then try Tier 0 with them lazy-loaded | A published, measured per-tier number (likely 90–180 MB, not 60–120) |
| **G6 — OneDrive** | Add a synced folder with online-only files; count hydration events and bytes downloaded | Zero hydration by default; metadata-only indexing works |

If G1, G2 or G3 fails in a way you cannot design around, **the product architecture changes** — far better to know now.

### Phase order after Phase 0

| Phase | Content | Change from the plan |
| :--- | :--- | :--- |
| **0** | Threat model + 6 spikes | **New, blocking** |
| **1** | Config, schemas, hardware governor (pure function, testable) | Keep; add hysteresis + measured budget |
| **1b** | **Platform layer**: path canonicalisation, long paths, case-fold keys, file-ID-based walk, error taxonomy, OneDrive policy, self-exclusion | **New** — pull this forward; everything depends on it |
| **2** | SQLite schema + versioned migrations + single-writer queue + FTS5 (`prefix='2 3'`) + watcher with overflow recovery + **periodic reconciliation** | Substantially strengthened |
| **3** | Dedupe + lifecycle + **per-volume** quarantine + write-ahead journal + capability-probed cleanup + undo (quarantine only) | Reframed: safety first, Recycle Bin optional and verified |
| **4a** | Sensitivity scanner (redaction-first, checksum-validated, **metadata-only indexing for flagged types**) | Reframed: stop the index leak |
| **4b** | Vault (fsync-ordered lock, split vault DB, KEK versioning, self-test, recovery verification) + honest gate (TPM/Hello or passphrase KEK) | Trust anchor fixed |
| **5** | API (**job model**, auth token, Host/Origin validation, rate limiting), UI, CLI, packaging, Windows CI | Concurrency + auth added |
| **6** | Semantic search (**only if** G4/G5 leave headroom) | Deferred, optional, capped |

### The three invariants to write into the codebase as tests

1. **No cleanup path can permanently destroy data the user did not explicitly approve, on any volume type.** (Test: matrix of volume types × file sizes × interrupted states.)
2. **The index never contains a plaintext secret, and a locked file leaves no index trace.** (Test: synthetic keys → assert zero matches in DB, logs, audit.)
3. **`p95 search latency` and `peak RSS` stay within the published tier budget.** (Test: fixed 100k fixture in CI, failing the build on regression.)

---

## 15. Risk register

| Risk | P | Impact | Mitigation |
| :--- | :---: | :---: | :--- |
| User loses files to a "recycled" but permanently deleted cleanup | **High** | **Catastrophic** | G1 + capability probe + refuse-don't-fallback + default quarantine + verified outcome |
| User loses vault access (password reset / reimage) | **High** | **Catastrophic** | Verified recovery key at init + KEK versioning + self-test + migration/export |
| Index leaks secrets the vault protects | **Med** | **Severe** | Metadata-only indexing for flagged types; redact at extraction; purge on lock |
| Security claim overpromises → reputational damage | **High** | High | Rewrite the claims honestly (§3.1); document the threat model |
| Watcher drift → "search misses files" | **High** | High | Overflow recovery + periodic reconciliation + drive-offline handling |
| EDR/AV flags the tool as ransomware | **Med** | High | Code signing, behavioural transparency, AV allowlist process, staged rollout |
| OneDrive hydration incident | **Med** | High | G6 + attribute check + metadata-only default + pre-flight estimate |
| Scope too large → never ships | **High** | High | Narrow v1 to Cleaner + Vault (§12) |
| SQLite corruption takes the vault with it | **Low** | **Catastrophic** | Separate DB file for vault metadata + `quick_check` + backups |
| Cross-volume quarantine fills system drive | **Med** | High | Per-volume quarantine roots (§5.4) |
| VeriFace sidecar unavailable → user locked out | **Med** | Med | PIN/passphrase fallback with rate limiting; document the dependence |
| Semantic tier cannot fit memory budget | **High** | Low | Deferred to Phase 6; capped; measured |

---

## 16. Immediate action list

**Stop / rewrite now (hours):**
1. Delete the phrases "securely removed", "zero accidental permanent data loss", and "zero-trust" from the plan and all UI copy until they are true.
2. Change Tier 0's FTS spec from `unicode61` alone to `prefix='2 3'` (+ optional trigram), and drop the "trigram/prefix matching" claim from the `unicode61` row.
3. Split `nonce_b64` into `content_nonce` and `dek_wrap_nonce`.
4. Add the self-exclusion of `%LOCALAPPDATA%\WinShield` as a hard-coded, pre-pattern rule.
5. Change `GET /v1/…/scan` to `POST /v1/jobs`; add `GET /v1/jobs/{id}` and cancellation.

**Design before coding (days):**
6. Write the threat model (assets, actors, trust boundaries, STRIDE table) and the honest security claim.
7. Decide the vault trust anchor: TPM/Hello, passphrase KEK, or "session-scoped, honestly described".
8. Write the durability spec: write-ahead cleanup journal, fsync ordering for vault lock, startup reconciliation.
9. Write the cleanup capability matrix (volume type × recycling enabled × size vs quota → recycle | quarantine | refuse).
10. Specify the per-volume quarantine roots and the retention policy.
11. Specify the job/concurrency model and the single-writer queue.
12. Add Host/Origin validation, a session token, and rate limiting to the API spec.
13. Raise PBKDF2 to 600k or move to Argon2id; require a stronger PIN or a device-bound factor.

**Then run Phase 0 (G1–G6) before writing product code.**

---

## 17. Open questions I could not resolve from the plan

1. **Is there existing code?** Several findings (journal ordering, fsync before unlink, watcher recovery, GET side effects) may already be handled in an implementation. A code audit would resolve them.
2. **What is the actual VeriFace-Shield API contract?** Is there a pinned OpenAPI schema, an authentication mechanism, and a verdict signature? The gate's security depends entirely on this and it is asserted, not specified.
3. **What is the target hardware baseline?** "Low-end" ranges from a 2015 i3/4 GB/HDD to a 2023 i3-N305/8 GB/eMMC. SLOs and tier thresholds are meaningless without a named machine.
4. **Windows versions in scope?** Windows 10 is end-of-support in October 2025; if 10 is dropped, `IFileOperation`, TPM 2.0, and Windows Hello are all safely available and several design constraints relax.
5. **Distribution model?** Free/OSS, paid, or personal? This changes the packaging and code-signing requirements substantially (and whether the AV false-positive problem is solvable at all).
6. **Is the vault meant for a user's *only* copy of a document, or for copies that also exist elsewhere?** This single decision determines how much of §4.2/§4.4 is mandatory.
7. **Does VeriFace-Shield actually work today**, with a measured APCER/BPCER, or is it also a plan? If both projects are greenfield, the biometric gate is a dependency on an unvalidated dependency.

---

## Appendix A — Measured results (reproducible)

Method: `audit/bench_clean.py`, Python 3.13, SQLite 3.46.1, 2 vCPU container, ~2 GB RAM. FTS5 index built over 20,000 synthetic documents of 500 words each (10M words). WAL checkpointed before measuring size.

```json
[
  {"variant": "unicode61 (plan's tokenizer)", "build_s": 2.2, "size_mb": 147.7,
   "full token": 0.05, "prefix": 64.72, "substring_hits": 0},
  {"variant": "unicode61 + prefix='2 3'",     "build_s": 3.6, "size_mb": 174.9,
   "full token": 0.12, "prefix": 0.12,  "substring_hits": 0},
  {"variant": "trigram",                       "build_s": 9.4, "size_mb": 315.3,
   "full token": 0.52, "prefix": 0.86,  "substring": 0.14, "substring_hits": 50}
]
```

Latencies in ms (mean of 10 runs, LIMIT 50).

Supplementary measurements:

| Measurement | Result |
| :--- | ---: |
| Idle RSS: Python + uvicorn + FastAPI `/healthz` | 25.2 MB |
| SHA-256 (64 KB chunks) | 1,077 MB/s |
| SHA-1 | 1,340 MB/s |
| MD5 | 649 MB/s |
| BLAKE3 | 4,655 MB/s |
| AES-256-GCM encrypt / decrypt | 1,363 / 1,273 MB/s |
| PBKDF2-SHA256 120,000 iters | 22.5 ms |
| PBKDF2-SHA256 600,000 iters | 106.8 ms |
| scrypt n=2¹⁵, r=8, p=1 | 89.3 ms |
| Unique 4-grams, 7,306-char doc | 1,594 |
| Python `dict` sparse vector, per doc | ~153 KB → **16.8 GB at 100k docs** |
| Dense 512-dim float32, 100k docs | 205 MB |
| Brute-force cosine, 100k × 512 | 11.1 ms/query |

**Caveat:** a low-end Windows laptop will be 3–5× slower on all CPU-bound figures. Treat any measured result within 3× of a budget as a failure.

## Appendix B — Sources

**Platform behaviour**
- `SHFileOperation` / `FOF_ALLOWUNDO` semantics — https://learn.microsoft.com/en-us/windows/win32/api/shellapi/nf-shellapi-shfileoperationa
- Restoring from the Recycle Bin requires shell `IContextMenu` enumeration (MSFT guidance) — https://microsoft.public.platformsdk.shell.narkive.com/eWwGSZ1d/undoing-a-delete-after-shfileoperation-with-the-fof-allowundo-flag
- `send2trash` Windows backends and the permanent-delete caveat — https://github.com/arsenetar/send2trash ; https://github.com/arsenetar/send2trash/issues/28
- `CryptProtectData` / `CryptUnprotectData`, per-user scope, "an untrusted application can call CryptUnprotectData" — https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata ; https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptunprotectdata
- USN change journal: record structure, admin requirement, `FSCTL_ENUM_USN_DATA`, deleted-file path reconstruction difficulty — https://learn.microsoft.com/en-us/windows/win32/fileio/walking-a-buffer-of-change-journal-records
- OneDrive Files On-Demand hydration on read; `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` = 0x400000 — https://www.solvingmicrosoft365.com/guides/onedrive-files-on-demand-deep-dive/

**Search / FTS5**
- FTS5 `prefix=` option, `trigram` tokenizer, compile-time flags — https://sqlite.org/fts5.html
- CPython's Windows `sqlite3` build defines `SQLITE_ENABLE_FTS5` (so FTS5 is available) — https://github.com/python/cpython/commit/58d6f2ee3aeb699156d4784acccd2910d27982e7

**Watchers**
- `watchdog` 7.1.0 Windows event-starvation regression under continuous churn (fixed Nov 2026) — https://github.com/gorakhargosh/watchdog/issues/1469
- `ReadDirectoryChangesW` zero-byte completion = lost changes (`ERROR_NOTIFY_ENUM_DIR`), reproduced across several 2026 projects — https://github.com/oven-sh/bun/issues/42936 ; https://github.com/homebase-id/filesync/issues/424

**Cryptography / auth guidance**
- OWASP Password Storage Cheat Sheet: PBKDF2-HMAC-SHA256 ≥ 600,000 iterations; Argon2id preferred — https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html

**Biometrics standards**
- ISO/IEC 30107-3:2023 scope (presentation attacks at the capture device; excludes system-level security) — https://www.iso.org/standard/79520.html
- CEN/TS 18099:2024 biometric injection attack detection; separate from PAD — https://hyperverge.co/blog/iad-cen-ts-18099-testing/

---

*This audit was produced from the implementation plan alone. Findings marked "only code can confirm" should be re-verified against the actual source before being treated as defects; findings grounded in vendor documentation and measurement are independent of the implementation.*
