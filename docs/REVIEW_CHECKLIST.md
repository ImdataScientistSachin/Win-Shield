# Win-Shield — Mandatory Self-Review Checklist (Step 5)

Run this checklist in writing against every diff before concluding a task (per `instructions.md` §5 Step 5):

1. **No Placeholders or Fake Implementations:** Does any code path look implemented but act as a placeholder (`pass`, `...`, hardcoded constant return)?
2. **No Dead Logic:** Is there any branch that can never be taken, condition that can never be false, `try/except` that cannot fire, or unused parameter?
3. **Copy & Identifiers:** Are there typos in identifiers, strings, or user-facing copy? Does all UI/doc copy obey `instructions.md` Rule N4 (every security claim traces to `THREAT_MODEL.md` with honest limitations)?
4. **Clean Imports & Symbols:** Are there any unused imports, variables, parameters, or exported symbols?
5. **Comment Honesty:** Does any comment state something the code does not do, or merely restate *what* instead of explaining *why*?
6. **Single Source of Truth:** Is there a second, subtly different implementation of something we already have (especially path canonicalization, hashing, or DB commits)?
7. **Crash & Safety Argument:** Would a crash or exception at any line leave the user's files, `cleanup_journal`, `vault.db`, or `index.db` in an unrecoverable or secret-leaking state?
8. **Gate Proof:** Did `.\.venv\Scripts\python.exe scripts\verify.py` exit `0` after the final edit, including explicit Windows test accounting?
