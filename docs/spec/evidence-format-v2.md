# auditrail evidence format v2

Status: draft, implemented by `auditrail` (Python) and `verifier/` (Rust). The two
implementations are independent and must agree on every case in
[`vectors/`](vectors/). If you write a third, run it against those vectors.

The words MUST and MUST NOT are used in the RFC 2119 sense.

## 1. Goal and non-goals

A third party who does not trust the operator of an AI agent should be able to
check, offline and with a single small program, that a record of what the agent
did **was not rewritten after the fact**, and to see exactly which things the
check did *not* cover.

Non-goals: judging whether a recorded action was safe, detecting malicious
content, or proving that nothing happened outside the recorded tool set.
Section 8 lists what verification can and cannot prove.

## 2. Conventions

- **Canonical JSON** (used wherever bytes are hashed or signed): UTF-8; object
  keys sorted by Unicode code point; separators `,` and `:` with no whitespace;
  strings escaped only where JSON requires it (`"`, `\`, and U+0000-U+001F, using
  `\b \f \n \r \t` where they exist and `\u00xx` in lowercase hex otherwise);
  non-ASCII characters are written as themselves, not as `\u` escapes.
  Records MUST NOT contain floating-point numbers; durations are integer
  microseconds, and any other fractional value is a string.
- **Hash**: SHA-256, written as 64 lowercase hex characters.
- **Signature**: Ed25519 (RFC 8032), written as 128 lowercase hex characters.
  Keys are 32 bytes, written as 64 hex characters. Ed25519 is the only algorithm this format defines; a record
  or anchor names another one with the optional `sig_alg` member (3.2, 5), and a verifier that does not
  implement it says so (6) instead of guessing.
- **key_id**: the first 16 hex characters of `SHA-256(raw 32-byte public key)`.
- **Timestamps**: UTC, `YYYY-MM-DDTHH:MM:SSZ`.
- A ledger is a UTF-8 text file, one canonical JSON object per line, `\n` line endings.

### Reading files (what a verifier MUST accept and reject)

Two verifiers that disagree about an odd input give an attacker the input the weaker
one accepts, so reading is specified exactly. A verifier MUST:

- reject a file that is not valid UTF-8 (`TAMPERED_LEDGER`, no `bad_seq`);
- answer `LEGACY_FORMAT` (not OK, and not a tamper alarm) when the first non-blank line has no `"format":`
  member: that is a v0.1 ledger, which may hold floats and cannot be signed, so these rules do not apply to it.
  The test is a plain substring check, so every implementation answers identically even on input it could not
  parse. A v2 record that lost its `format` field lands here too, which is still not OK;
- split lines on `\n` only, ignore one trailing `\r` per line, and skip a line made only
  of spaces, tabs and `\r`. Any other character (U+2028, U+0085, form feed, ...) is
  content, not a line break or blank;
- parse each remaining line as one JSON object (RFC 8259) and reject: a duplicate key in
  any object (keys compared after escape decoding, code point by code point, with no
  normalisation), `NaN`/`Infinity`, any number with a fraction or
  exponent, `-0`, any integer outside -2^63..2^63-1, a lone surrogate (in a string or a
  key), a byte-order mark, and nesting deeper than 64 levels (the record object is level 1; every value inside an object or an array, a scalar included, is one level deeper than the container that holds it, for example an integer inside 62 arrays nested in one member of the record is at level 64 and is accepted, inside 63 it is at level 65 and refused; both reference implementations behave so).
  A rejected line is `TAMPERED_LEDGER` with `bad_seq` = the number of records read before it;
- treat hex fields (`hash`, `sig`, ...) as lowercase ASCII only: a signature with a space,
  a capital letter, a prefix, or the wrong length is invalid, never "close enough";
- treat `true`/`false` as not integers (Python's `True == 1` must not leak into a comparison).

A timestamp is valid only as `YYYY-MM-DDTHH:MM:SSZ` with ASCII digits, a real calendar date
(leap years included), hour <= 23, minute and second <= 59, and year 1970-9999.

## 3. Records

Every record has:

| field | type | meaning |
|---|---|---|
| `format` | int | `2` (absent in v0.1 records, which verify the same way). An integer other than `2` is declined with `UNSUPPORTED_FORMAT` once the record's hash has held (6). **Current behaviour of both reference implementations:** a `format` that is present but is not a JSON integer (`"2"`, `true`, `null`) is not examined at all, so such a record is accepted like one with `format` 2 when its hash and signature hold; the type is not enforced. A third implementation that treats a non-integer `format` as an error would disagree with both. |
| `seq` | int | 0 for the first record, then +1 each; no gaps |
| `ts` | string | when the recorder wrote it |
| `kind` | string | `call`, `heartbeat`, `a2a_send`, `a2a_recv`, `a2a_ack`. Absent in v0.1 records, meaning `call` |
| `prev_hash` | string | `hash` of the previous record; 64 zeros for `seq` 0 |
| `hash` | string | see 3.1 |
| `key_id`, `sig` | string | present when the recorder signs (see 3.2) |
| `sig_alg` | string | optional; **absent means `ed25519`**, and an Ed25519 writer MUST leave it out (see 3.2) |

Further fields depend on `kind`.

**`call`**: `agent_id`, `session_id`, `trace_id`, `policy_version`, `policy_hash`, `tool`,
`categories` (sorted list), `args_digest`, `decision` (`allow`, `deny`,
`sandboxed`, `error`), `reason` (string or null), `result_digest` (string or
null), `duration_us` (int or null). `policy_hash` is the SHA-256 of the whole policy in force
(64 lowercase hex, or null when the writer does not know it): a version string can be reused after the
rules change, the hash cannot, so every recorded decision can be tied to the exact rules that produced it.
Arguments and results are never stored,
only `SHA-256` of their canonical JSON. For `error`, `reason` is the exception
type plus a digest of its message unless the operator opted into storing the text.

**`heartbeat`**: `recorder_id`, `tools` (sorted list of wrapped tool names),
`policy_version`, `policy_hash`, `calls_attempted`, `calls_recorded` (counts since
this writer's previous heartbeat), `interval_s`.

**`a2a_send` / `a2a_recv` / `a2a_ack`**: `agent_id`, `peer`, `msg_id`,
`msg_digest` (SHA-256 of the canonical signed envelope), and for `a2a_recv` a
`status` of `accepted` or `rejected`. See section 9.

**`origin`** (optional, additive): a `call` or event record may carry `origin` with the value `"client"`. A recorder
adds it, inside the signed record, to every record it wrote because a client asked for it; the recorder's own records
(its heartbeats, for example) have no `origin`. A verifier hashes and checks the member like any other and attaches no
meaning to it; what it implies about trust (the recorder signs a client's statement, not its own observation) is in
SECURITY.md. It does not change the format version.

### 3.1 Hash

```
hash = SHA-256( prev_hash || canonical(record without "hash" and "sig") )
```

`||` is concatenation of the 64-character `prev_hash` string and the canonical
JSON text, both as UTF-8. `key_id`, when present, is part of the hashed body.

### 3.2 Signature

```
sig = Ed25519( "auditrail/record/v2\n" || hash )
```

where `hash` is the 64-character hex string as ASCII bytes. The domain tag
prevents a signature made for one purpose from being replayed for another.
`sig` is outside the hashed body.

`sig_alg`, when present, names the signature algorithm and **is inside the hashed body** (only `hash` and `sig`
are excluded, 3.1), so it is committed to by `hash` and by the signature. The domain tag does not change with
the algorithm. Rules:

- grammar: 1 to 32 ASCII characters from `a-z`, `0-9` and `-`, matched as a whole (a trailing newline or space is
  not part of a token); anything else is `MALFORMED_RECORD`;
- `"ed25519"` is never written: the default is expressed by omission, so one meaning has one encoding. An
  explicit `"sig_alg":"ed25519"` is `MALFORMED_RECORD`;
- the format defines no token other than the implied `ed25519`; it neither names nor reserves others.

Because an Ed25519 record has no `sig_alg`, its bytes, `hash` and `sig` are exactly what they were before the
member existed.

## 4. Why signatures, and what they need

A hash chain alone proves only internal consistency: anyone who can write the
file can edit a record and recompute every later hash. Signing makes a rewrite
require the recorder's private key. This holds only if the agent, and anyone
who might want to rewrite history, cannot read that key (section 7).

## 5. Anchors and witnesses

An **anchor** pins the ledger head at a moment:

```
body   = { anchor_version, seq, head_hash, prev_anchor, created_at [, key_id] }
anchor_hash = SHA-256( canonical(body) )
line   = body + { anchor_hash [, sig] [, sink_ref] }
sig    = Ed25519( "auditrail/anchor/v2\n" || anchor_hash )          (version 2 only)
```

- `anchor_version` 1 is unsigned; 2 carries `key_id` (inside `body`) and `sig`; **3** is a signed anchor whose
  algorithm is not Ed25519: it carries `sig_alg` (grammar and rules as in 3.2, never `"ed25519"`) inside `body`,
  next to `key_id`, and is otherwise version 2. An Ed25519 anchor stays version 2. `sig_alg` on a version-1 or
  version-2 line, or a version-3 line without a valid one, is `TAMPERED_ANCHOR`.
- `prev_anchor` is the previous anchor's `anchor_hash` (64 zeros for the first),
  so the anchors file is itself a chain.
- `sink_ref` says where a copy was published; it is not hashed.
- An anchor line MUST NOT contain any other field.

A **witness** is a place the ledger owner cannot rewrite alone (a public git
repository, a timestamping service, a customer's storage). The owner publishes
each anchor line there. A verifier holding a copy from the witness does not
need the owner's `anchors.jsonl` at all. Anchors contain only hashes and times.

## 6. Verification

Run these checks in order; the optional inputs decide which checks run. Each failure has a status.

A **definite** finding (every status except `UNSUPPORTED_ALGORITHM` and `UNSUPPORTED_FORMAT`) ends the
verification at once, at the first place the order below reaches it. `UNSUPPORTED_ALGORITHM` and
`UNSUPPORTED_FORMAT` do **not**: they are inconclusive and can be provoked by anyone who can edit the file (add a
`sig_alg`, set `format` to 3), so a verifier remembers the first one it meets, carries on with every other
check, and reports it only if nothing definite was found. Otherwise an attacker without the key could turn a
`BAD_SIGNATURE` or `REWRITTEN` into "could not judge".

| # | check | failure status |
|---|---|---|
| 1 | the file reads under the rules in section 2; `seq` is the integer 0,1,2,...; `prev_hash` links; `hash` recomputes | `TAMPERED_LEDGER` (+`bad_seq`) |
| 2 | **if trusted public keys were given:** every record has a non-empty string `key_id` and `sig`; the key is trusted; `sig_alg`, if present, is valid (3.2) and names an algorithm this verifier implements and the trusted key belongs to; the signature verifies | `UNSIGNED_RECORD`, `UNKNOWN_KEY`, `MALFORMED_RECORD`, `UNSUPPORTED_ALGORITHM`, `BAD_SIGNATURE` (+`bad_seq`). A record naming an algorithm other than its trusted key's is `BAD_SIGNATURE` ("algorithm mismatch"). |
| 2b | after a record's hash (and signature, if keys were given) hold: `sig_alg`, if present, is valid (3.2); `ts` is a valid timestamp; `kind`, if present, is a string; `policy_hash`, if present, is null or 64 lowercase hex; a `heartbeat` has `tools` (list of strings) and integer `calls_attempted` / `calls_recorded` | `MALFORMED_RECORD` (+`bad_seq`) |
| 3 | **if an anchors file was given:** each line is well formed and its `anchor_hash` recomputes; `prev_anchor` links; with keys given, version-2 lines are signed by a trusted key and version-1 lines are refused; the ledger has a record at each anchored `seq` whose `hash` equals `head_hash` | `TAMPERED_ANCHOR`, `UNSIGNED_ANCHOR`, `UNKNOWN_KEY`, `BAD_SIGNATURE`, `TRUNCATED`, `REWRITTEN` |
| 4 | **if a witness copy was given:** the same per-line and ledger checks as 3 (without `prev_anchor` linking) | same |
| 5 | **if a maximum gap was given:** the ledger has at least one heartbeat (`NO_HEARTBEAT`); no heartbeat reports `calls_attempted != calls_recorded` (`UNRECORDED_CALLS`); no interval between the first record, each heartbeat, and the last record exceeds the gap (`HEARTBEAT_GAP`) | as named |

On success the verifier MUST report `OK` together with `anchored_upto` (highest
anchored `seq`, or null) and `unanchored_tail` (records after it), and MUST list
every check it was not asked to run. A verifier that prints a bare "OK" is not conformant.

`SINK_UNREACHABLE` (a configured witness could not be read) is not tampering
evidence, but the verifier MUST NOT claim the anchor was checked.

What "could not be read" covers, as the two reference implementations behave today:

- Python (`verify_anchors`, `verify_witness_file`): a witness file or anchors file that does not exist, or that exists but
  cannot be opened or read (a directory, a file another process holds exclusively, no permission), is
  `SINK_UNREACHABLE`; so is a sink reference whose sink is not configured. It is inconclusive (exit 1), not tampering.
  The command line `auditrail verify --anchors FILE` is stricter: a FILE that is not a file at all is an unreadable
  *input* and stops with `[ERROR]` and exit 2 before any verification (the library function still treats a missing
  anchors file as "no anchors", which `auditrail anchor` relies on to create one). A missing `--witness-file` stays
  `SINK_UNREACHABLE`.
- Rust (`auditrail-verify`): it has no sinks and reads the `--witness` file before verifying, so a witness file that
  cannot be read is reported as `[ERROR] <file>: <reason>` on standard error with exit 2 and no verification result; `SINK_UNREACHABLE`
  is never produced by it. This is a known difference between the two programs (a missing witness is exit 1 in Python
  and exit 2 in Rust); the conformance vectors do not include an unreadable witness.

The no-floating-point rule of section 2 also applies to anchor lines and witness lines: both implementations read them
with the same strict reader, so a number with a fraction or exponent in an anchor line (for example `"seq":0.0`) makes
the line malformed, reported as `TAMPERED_ANCHOR` ("malformed anchor line"), not as a valid anchor with a different type.

### 6.1 Precedence (the order both reference implementations follow)

1. **Reading** (section 2): not UTF-8, an unparseable line or a forbidden value is `TAMPERED_LEDGER`; a first
   record with no `"format":` member is `LEGACY_FORMAT`.
2. **Records, in `seq` order, one record at a time**, each record in this order:
   1. `seq`, `prev_hash`, `hash` → `TAMPERED_LEDGER`;
   2. `format` an integer other than 2 → *remember* `UNSUPPORTED_FORMAT`, go on (the record is then still
      checked as below);
   3. if keys were given: `UNSIGNED_RECORD`, `UNKNOWN_KEY`, `MALFORMED_RECORD` (`sig_alg`); then the **key's
      type is compared with the algorithm the record claims** (absent = `ed25519`): a record claiming an
      algorithm other than its key's → `BAD_SIGNATURE` ("algorithm mismatch"), *whether or not the claimed
      algorithm is implemented*; only if they agree and this verifier does not implement that algorithm →
      *remember* `UNSUPPORTED_ALGORITHM` and do not judge that record's signature; then a signature that does
      not verify → `BAD_SIGNATURE`;
   4. the field rules (2b) → `MALFORMED_RECORD`.
   The first definite finding in this walk ends the verification, so an earlier record's `MALFORMED_RECORD`
   outranks a later record's `TAMPERED_LEDGER`.
3. **The owner's anchors file**: line checks (`TAMPERED_ANCHOR`, `UNSIGNED_ANCHOR`, `UNKNOWN_KEY`,
   `BAD_SIGNATURE`; a line whose algorithm is not implemented is remembered and the line is still compared with
   the ledger), then `TRUNCATED` / `REWRITTEN`, then the witness sinks, anchor by anchor (`SINK_MISMATCH`; a sink that cannot be reached, `SINK_UNREACHABLE`, is *remembered* like an
   unsupported algorithm, because the `sink_ref` that names it is neither hashed nor signed and anyone can edit it). The Python
   implementation stops this per-anchor walk at the first anchor whose sink cannot be reached, so a later
   `SINK_MISMATCH` is not reported in that case (a known residual, see SECURITY.md).
4. **The witness copy**: the same, line by line.
5. **Heartbeats** (if a maximum gap was given): `NO_HEARTBEAT`, `UNRECORDED_CALLS`, `HEARTBEAT_GAP`.
6. Only now, if nothing definite was found: the **remembered** `UNSUPPORTED_*` or `SINK_UNREACHABLE` (the earliest one
   in the order above), with `anchored_upto` / `unanchored_tail` of what *was* covered; otherwise `OK`.

Conformance vectors 25-36 pin this order and the mismatch rule (an edit plus a `sig_alg` or `format: 3` is
reported by the signature or the witness; an edit in the unanchored tail with every following record given a
`sig_alg` is `BAD_SIGNATURE`; a record that carries the `key_id` of the trusted Ed25519 key but names another
algorithm, as written by a genuine other-algorithm writer that reuses that key, is `BAD_SIGNATURE`). A writer with a
*different* key has a different `key_id`, which a verifier given only the Ed25519 key does not know: that is
`UNKNOWN_KEY`, as for any foreign key. A `.pub` file that does not hold exactly 32 bytes of key is refused before
verification starts (the Rust verifier: "public key must be 32 bytes", exit code 2).

### 6.2 The two inconclusive statuses

`UNSUPPORTED_ALGORITHM` and `UNSUPPORTED_FORMAT` are *inconclusive, not OK*. They are failures (exit code 1).
They are **not** evidence of tampering and they are **not** evidence of its absence: someone without the key can
cause either one by editing the file, so a result of this kind never means the records were left alone.

- `UNSUPPORTED_ALGORITHM`: trusted keys were given, a record (or anchor) names the algorithm its **trusted key
  is registered as**, and this verifier does not implement that algorithm, so the signature could not be
  checked. Every key read from a `.pub` file is an Ed25519 key, so for file input this status **cannot occur**:
  a claimed algorithm other than `ed25519` is an algorithm mismatch (`BAD_SIGNATURE`) before it can be
  "unsupported". It remains for a verifier whose trusted keys carry an explicit type (the Python `TrustedKeys`
  API) and for a future key-file form. It is **not** `OK`: a verifier MUST NOT report `OK` for a
  ledger in which any covered record used an algorithm it did not check while signatures were required.
  Without trusted keys signatures are not checked at all; the result may be `OK` and MUST list the algorithms
  it could not check (records and anchors).
- `UNSUPPORTED_FORMAT`: a record's `format` is an integer other than `2` although its hash holds. A ledger
  whose hash rule differs will fail as `TAMPERED_LEDGER` before this is reached; that is a limit of reading a
  format one does not know.

When two verifiers implement different algorithms, each answers from its own set; for an algorithm only one
implements, the other MUST answer `UNSUPPORTED_ALGORITHM` and never `OK`.

**Machine-readable reports.** The JSON a verifier prints is not part of the evidence format. The member
`unchecked_algorithms` (the algorithm tokens, in records or anchors, that were not checked) was added with this
change and is an *additive* member: it is present on `OK` and on `UNSUPPORTED_*` results of both reference
implementations, and the Rust verifier prints it (as `[]`) on every result while the Python one omits it on
definite failures. A consumer MUST NOT assume the member is always present, and MUST treat a missing member as
"none".

## 7. Key custody (what makes the signatures mean something)

- The recorder's private key MUST be unreadable by the agent: a separate OS user,
  a separate host, or a KMS/TPM that signs on request. `auditrail recorder`
  provides the separate process; the operating-system separation is yours to arrange.
- Publish the public key with the first anchor, somewhere the operator cannot
  quietly change. Rotation: start a new key, anchor with both for an overlap,
  retire the old one; verifiers pass both public keys.
- Anchors only help if the witness copy exists. An anchor nobody else holds is
  just another line the operator can delete.

## 8. What verification proves and does not

Proves, for records up to the last witnessed anchor and given the trusted keys:
they were not edited, reordered, inserted, or removed; they were written by the
holder of the recorder key; and the recorder's own count of calls it saw matches
what it wrote.

Does **not** prove:

- anything about records after the last anchor (the tail);
- that every action went through the recorder. Tools that were not wrapped leave
  no trace, and heartbeats list only what was wrapped. Closing this needs an
  architecture in which the agent holds no credentials except through the guard,
  and cross-checking against the called system's own logs;
- anything if the recorder host, or the recorder key, is compromised;
- anything if the witness colludes with the operator;
- that a recorded action was safe, or that a message's content was benign.

## 9. Agent-to-agent messages

Each agent has its own Ed25519 key; a registry maps agent ids to public keys.

```
envelope body = { v:2, msg_id, sender, recipient, ts_ms, trace_id, categories, payload, key_id }
sig           = Ed25519( "auditrail/a2a/v2\n" || canonical(body) )
msg_digest    = SHA-256( canonical(body + {sig}) )
receipt body  = { v:2, msg_digest, recipient, received_ms, key_id }
receipt sig   = Ed25519( "auditrail/receipt/v2\n" || canonical(receipt body) )
```

The sender writes `a2a_send` with `msg_digest`; the receiver verifies, writes
`a2a_recv` (keeping the sender's signature), and returns the receipt; the
sender verifies it and writes `a2a_ack`. Cross-checking two ledgers
(`auditrail reconcile`) then reports `RECV_WITHOUT_SEND`, `SEND_WITHOUT_RECV`
and `ACK_WITHOUT_RECV`. `categories` carries the sender workflow's trifecta
categories so the receiver's policy inherits them.

A signed message proves who sent it. It does not make its content safe.

## 10. Conformance

[`vectors/`](vectors/) holds numbered cases (ledgers, keys, witness copies,
`expected.json`); the directory is the list. Cases 01-15 cover a valid ledger, edits with and without recomputed
hashes, truncation, a rebuilt ledger under another key, a heartbeat gap, unrecorded
calls, a nonsense timestamp, a malformed `policy_hash`, a float, a non-UTF-8 file, and a genuine v0.1 ledger. Cases 16-24
cover the algorithm identifier and format version: a record or anchor whose `sig_alg` differs from the trusted key's,
an unsupported algorithm, an upper-case or newline-terminated `sig_alg`, an explicit `ed25519`, `format` 3, and anchors
of `anchor_version` 3. Cases 25-36 pin the order in which findings are reported when an edit is combined with a
`sig_alg` or `format` 3, with keys, anchors or a witness copy in different combinations (the ordering rule is stated earlier in this document). Case 37 is
a signed record whose line also carries an earlier duplicate key: the parsed record, hash and signature are unchanged,
and the line is still rejected. `vectors/generate.py`
regenerates them byte-for-byte.

Vectors prove the common cases. For the rest, the reference implementations are also
held to each other by property-based tests: random ledgers must verify in both; any
field edit or raw byte corruption must be rejected, and with the same status, by both;
re-hashing after an edit must still fail the signature check; and garbage input must
produce a status, never a crash (`tests/test_fuzz.py`, `tests/test_reader_agreement.py`,
`verifier/tests/robust.rs`). A third implementation should be run against the same suites.
