# audit

Append-only audit log for one vault. The log lives in a directory the vault
code chooses (outside the guest disk, so it can be read while the vault is
locked). Each record is one JSON line. The line stores the SHA-256 of the
previous record, and a small `head.json` commits the tip. `Verify` reports
the first place that chain does not hold: an edited line, a missing line, a
reordered line, a file cut short, or bytes past the committed tip.

## API

```go
l, err := audit.Open(dir, audit.WithClock(now), audit.WithMaxBytes(1<<20))

e, err := l.Append(audit.Entry{
    Vault:  "prod",
    Plugin: "git",
    Kind:   "host.added",
    Fields: map[string]string{"host": "github.com"},
})

rows, err := l.Query(audit.Filter{Plugin: "git", Since: e.Time}, 20)

if err := l.Verify(); err != nil {
    var br *audit.BrokenLink
    if errors.As(err, &br) {
        // br.File, br.Line, br.Seq, br.Reason
    }
}
```

`Open` creates the directory at mode `0700`. It verifies the chain once.
Before that, it repairs a crash that left exactly one good record past
the head, or a single cut-off line at the end of the newest segment.
A log that still fails verification opens, so `Verify` can name the
break. `Append` on that log returns the break and does not write.

`Append` ignores `Entry.Time` and stamps UTC from the clock passed to
`WithClock` (`time.Now` when omitted). `Fields` is copied; nil and empty
are stored as `{}`. The call fsyncs the new line and the tip before it
returns. It does not re-read older records. It only checks that
`head.json` still matches the tip from `Open` and that the current
segment's length is unchanged. Call `Verify` to detect tampering.

`Query` returns matches newest-appended first (sequence order, not
timestamp order). An empty `Plugin` or `Kind` matches any value. `Since`
and `Until` are inclusive; a zero time is unbounded. `limit` 0 means no
limit. A negative limit is an error. The result is always a non-nil slice.

`Verify` returns nil when every record hashes, each `prev` is the previous
record's hash, sequence numbers are `1..n`, and `head.json` names that
tip. Otherwise it returns a `*BrokenLink`:

| `Reason` | Meaning |
| --- | --- |
| `edited` | The line is not the canonical record, or its hash does not match its body. |
| `removed` | A sequence number is missing and does not appear later. |
| `reordered` | A record is present but is not the successor the previous hash points at. |
| `truncated` | The file ends mid-record, the tip is missing, or `head.json` is gone. |
| `extended` | A well-formed record sits past the committed head. |

`File` is the segment base name (`000001.jsonl`) or `head.json`. `Line` is
1-based inside that file. `Seq` is the sequence on the bad record, or the
first missing sequence when the tail was cut.

Share one `*Log` across goroutines. Do not copy it. Do not use two `*Log`
values on the same directory at once. A later `Open` sees records the
first has committed; further `Append` calls on the first then fail because
its tip is stale. Re-open after the first log is finished to continue the
chain.

`DefaultMaxBytes` is 1 MiB.

## On disk

```
<dir>/
  000001.jsonl
  000002.jsonl
  head.json
<dir>.anchor.json
```

One record per line, no pretty-printing:

```json
{"seq":1,"time":"2026-12-18T15:00:00Z","vault":"prod","plugin":"git","kind":"host.added","fields":{"host":"github.com"},"prev":"0000000000000000000000000000000000000000000000000000000000000000","hash":"<sha256>"}
```

`hash` is the hex SHA-256 of that object with the `hash` field removed,
encoded by `encoding/json` (struct field order, map keys sorted, `&`, `<`,
and `>` left as themselves). `prev` on the first record is 64 zero digits.
Later records set `prev` to the previous record's `hash`. `time` is
RFC3339Nano in UTC.

`head.json` is `{"seq":N,"hash":"...","file":"000001.jsonl","size":<bytes>}`.
`file` is the segment that holds record `N`, and `size` is that file's
committed length. The head is replaced by writing `head.json.tmp`,
fsyncing it, and renaming it over `head.json`.

Files are mode `0600`. Names that are not `NNNNNN.jsonl` are ignored, so a
leftover `head.json.tmp` is not part of the chain.

## Seals, the anchor and starting over

A log opened with `WithKeys` also keeps a MAC with its head, made with the
state key, which is in memory only after an approval:

```
head.json          {"seq":7,...,"mac":"<hex>","prev":5}
                   {"seq":9,...,"sealed":{"seq":7,"hash":"...","mac":"<hex>","prev":5}}
<dir>.anchor.json  {"seq":7,"hash":"...","mac":"<hex>"}
```

- `mac` covers the log's name, `seq`, `hash` and `prev`, the sequence
  number of the head that was MACed before this one. A head written
  without the key has no `mac` and carries the last one that had
  (`sealed`). Heads MACed before `prev` existed have none and still
  check.
- The anchor is a file beside the log's directory (not in it) with the
  last MACed head's `seq` and `hash` under a MAC of its own. It is
  written after each MACed head.
- The first append made with the key checks all of it. Records written
  without the key are named in a `log.unsealed` entry (`from`, `to`).
  With a valid anchor, an empty or missing log, a head with no MAC, a MAC
  that does not match, a head sealed before the anchor, or another record
  at the anchor's place is refused: that append and every later one
  return an error that wraps `ErrDamaged`, and `Inspect`/`Verify` return a
  `*BrokenLink` whose `File` is the anchor's name. Without an anchor the
  same findings are only noted, and the note has `anchor: missing` (or
  `mismatch`).
- `StartOver` is the way out of a log that takes no entries. It moves the
  segments, the head and the anchor into `<dir>/set-aside-<UTC time>/` and
  starts a new log whose first entry, `log.started-over`, records the old
  head (`old_seq`, `old_hash`), the old anchor (`sealed_seq`,
  `sealed_hash`), the folder (`archive`) and the reason (`why`). It needs
  the state key in memory and refuses a log with nothing wrong
  (`ErrNotDamaged`). The caller asks the person first.

What this does not show: a process of the same user that kept an earlier
copy of the log, its head and its anchor together can put all three back,
and that is a log the app really wrote. A process can also delete the
anchor; the next seal then says `anchor: missing` in the log and goes on.

## Decisions

- The directory is per vault, and rotation is per file inside it, because
  one unbounded file is awkward to copy and to fsync. The hash chain does
  not reset when a new file starts: the first line of `000002.jsonl` points
  at the last line of `000001.jsonl`.
- Each line carries its own hash as well as the previous hash. An edit that
  does not recompute the hash is reported on the edited line. A removal or
  reorder is reported on the first line that no longer follows. The head
  exists so cutting the tail off, which leaves a shorter valid chain, is
  still visible.
- Rotation keeps a record whole. When the current file is non-empty and the
  next line would pass the size limit, that line starts a new file. A line
  larger than the limit is still written, into an empty file. One encoded
  record may not exceed 1 MiB (including the newline). `Verify` and `Query`
  refuse a segment larger than 64 MiB instead of reading it. `WithMaxBytes`
  rejects a limit that could grow a legitimate segment past that.
- `Open` verifies the full chain once and keeps the tip in memory.
  `Append` then checks two cheap things: `head.json` still matches that
  tip, and `os.Stat` of the current segment still equals the committed
  size. It does not re-read or re-hash older segments, so a long log does
  not make every append slower and concurrent appenders do not queue
  behind a full scan. A same-size in-place reorder between `Open` and
  `Append` is caught by the next `Verify`, not by `Append`. A size change,
  or a head that no longer matches the remembered tip, makes that
  `Append` return an error.
- `Query` parses lines and does not recompute hashes. A cut-off or
  non-JSON line fails the query. A line that is still JSON but no longer
  matches its hash is returned, so the bytes can be inspected after
  `Verify` has named the break. Call `Verify` before treating query
  results as intact.
- Newest-first is append order. The clock can go backwards; sequence
  numbers do not.
- In-process safety is an `RWMutex` on the one `*Log`. Append holds the
  write lock for the tip check, the record fsync, and the head replace.
  Query and Verify hold the read lock, so they never observe a partial
  line.
- No third-party modules. Canonical bytes come from `encoding/json`.

## Open issues

- A rewrite that recomputes every hash and replaces `head.json` to match
  is indistinguishable from a log that was written that way. Detecting
  that needs a commitment kept outside this directory (the Secure Enclave
  is the natural place). This package does not anchor the tip.
- `Open` repairs only one crash shape. If the chain up to `head.json` is
  intact and exactly one well-formed record follows it, in the head's
  file or as the only line of the next segment, `Open` fsyncs the head
  forward onto that record. If the only extra bytes are a cut-off line
  at the very end of the newest segment and the bytes before it match
  the head exactly, `Open` truncates that partial line away, and removes
  the next segment when the partial line was the whole file. Two or more
  extra records, a record whose hash does not match, or a cut-off line
  with anything else past the head stay a `BrokenLink`. `Append` does
  not repair; only the next `Open` does.
- There is no cross-process file lock. Two processes writing the same
  directory can interleave.
- An empty `Plugin` or `Kind` in a filter is the wildcard, so a query
  cannot ask for only the entries whose plugin or kind is blank.
- Directory fsync errors `EINVAL` and `EPERM` are ignored so a platform
  that cannot sync a directory still commits the rename. Anything else
  fails the append. This has been tested on macOS, not on Windows.
- `Fields` are stored in plaintext. Callers have to keep secrets, command
  output, and token-shaped strings out of the log. This package does not
  redact.
- Segment numbers stop at `999999`.
