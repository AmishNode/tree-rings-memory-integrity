# Tree Rings: Correction integrity in independently permissioned AI memory

**Research prototypes • Synthetic data only • AI-assisted research**

## Research question

Can a memory system respect a correction made in another independently
permissioned system without acquiring access to the corrected value or the
reason for the correction?

These small experiments apply established software engineering techniques
(causal supersession, append-only records, tombstones and authenticated
messages) to the problem of portable AI memory. They are not claims of
novel cryptographic techniques or evidence of a vulnerability in a deployed
product. They are executable regression-test examples for memory designers.

## Experiments

| Experiment | Question | Observed result |
| --- | --- | --- |
| 001 — Correction integrity | Does filtering by read permission before supersession resolution allow stale data to reappear? | Yes, in the deliberately flawed resolver. Resolving the complete causal graph first prevents that outcome in the tested fixtures. 34 test cases passed, including 192 value/provenance permission combinations in 3 graph tests. |
| 002 — Blind invalidation | Can a previously shared snapshot be invalidated without revealing the replacement, reason or correction provenance? | Yes, under the specified trust and delivery assumptions. 31 test cases passed, including separate spawned processes, eight permission combinations, replay, delayed import, tampering and transaction-failure tests. |

Total: **65 passing test cases**, with no failures or errors, on Python 3.13.5
and SQLite 3.46.1. Counts are test methods; parameterized subtests are included
within those methods and are not added to the total.

### 001: Permission and validity are different

The negative control filters the event graph to what the reader can access,
then resolves the current version. A hidden correction makes an obsolete
visible value appear current. The candidate resolves all causal supersession
metadata in a trusted service before checking value and provenance permissions.

An inaccessible current version yields the same generic unavailable response
as a missing or unresolved version. Unresolved conflicts fail closed; an
authorized merge explicitly supersedes each conflicting head.

### 002: Invalidation without correction disclosure

Two independently permissioned in-memory stores exchange an authenticated
notice for a pre-registered, recipient-specific random export handle. The
notice's allowlisted fields are the operation, issuer, audience, handle and
HMAC authentication tag. There is no replacement, reason, private provenance,
or digest of those secret fields in the notice. In the observed fixture the
notice was 194 bytes; other allowed identifier lengths can yield other sizes.

A paired-world test holds the export handle and channel key constant while
changing the correction, reason and provenance. Both scenarios yield identical
wire bytes and identical receiving SQLite states. A semantic revocation and a
correction also produce identical notices in the tested fixture.

The receiver creates an immutable tombstone and removes the active imported
payload atomically. Replayed notices, delayed imports, and local read regrants
do not resurrect that particular export. This does not modify unrelated local
memory or convey permission to write new content. A fresh export requires a
separate authorized provisioning action.

## Run locally

Use Python 3.13 with the built-in sqlite3 module. No third-party dependencies,
network access, credentials or existing database files are needed.

```bash
python3.13 experiments/tree_rings_correction_integrity.py
python3.13 experiments/tree_rings_blind_invalidation.py
```

Both scripts create SQLite databases exclusively in memory and return nonzero
if their test suite fails. The results directory contains actual terminal
output from a local rerun. Random synthetic handles and authentication tags,
process identifiers where displayed, and elapsed times can differ between runs.

Verify the captured files with SHA256SUMS.txt. On a system with GNU coreutils:

```bash
sha256sum -c SHA256SUMS.txt
```

On macOS:

```bash
shasum -a 256 -c SHA256SUMS.txt
```

## Assumptions and limitations

- The source, receiving adapters, local permission administration, caller
  identity, database integrity and initial export binding are trusted.
  Experiment 001 assumes access to complete causal metadata.
- HMAC authenticates messages between endpoints sharing a secret; either
  endpoint can generate a valid MAC. It is not nonrepudiation, asymmetric
  signing or protection against a compromised endpoint.
- The spawned-process integration test is a controlled local demonstration,
  not a hardened distributed security boundary. Its trusted harness provisions
  and routes inputs via local pipes; it does not implement a production network
  transport, authenticated content-sharing protocol or hostile-peer parser.
- Notice delivery and permission to signal are required. An offline receiver,
  or a receiver for which signaling is withheld, may continue using stale
  data. No claim of global immediate consistency is made.
- The notice exposes the targeted previously shared handle, issuer, audience,
  and fact of invalidation. Timing, frequency, availability changes, correlation,
  and other side channels are outside the paired-world result.
- In-memory transactions do not establish durability across crashes or
  restarts. Local logical deletion is not secure physical erasure and cannot
  retract previously disclosed information.
- Provenance in experiment 001 is recorded, permissioned and protected against
  normal SQL mutation; it is not cryptographically authenticated.
- These scripts validate specific synthetic fixtures rather than proving all
  possible implementations or real deployed AI memory systems are secure.

## Next research questions

1. Can a receiver recover missed invalidations after a restart without exposing
   correction contents?
2. How should freshness policy trade offline availability against obsolete-data
   suppression?
3. Can asymmetric signatures, scoped issuer keys and key rotation reduce trust
   in receiving endpoints?
4. How do derived summaries and caches inherit invalidation without leaking the
   correction?

## Inspiration and contribution

The initial question was inspired by a public discussion on separate memory
sharing directions and supersession:
[GitHub comment, December 24, 2026](https://github.com/openai/codex/issues/51940#issuecomment-8030762751).

These prototypes are AI-assisted research artifacts. Their inputs are entirely
synthetic; no personal accounts, conversations, memory exports or real memory
databases were used as fixtures. Results were executed and reproduced, not
inferred from the intended behavior.
