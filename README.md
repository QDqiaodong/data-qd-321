# Resumable storage scrubber

`Scrubber.begin(manifest)` freezes a trusted mapping of flat object names to expected SHA-256 digests. `step(budget)` reads at most that many objects and persists its findings and resume position in one SQLite transaction. Use `findings(cycle)` to inspect healthy, damaged, missing and unreadable files. A running pass keeps its manifest across restarts. The budget counts files. One large file can still take a long time, and steps serialize while reading. Supply immutable regular files from a directory controlled by the application. The scrubber retains findings and detects defects without repairing them.

## Online patches

On Linux a running pass can replace a few 64 KiB blocks of an object without rewriting
it, so a reader never needs a private copy of the whole object. `publish_patch(name,
base_sha, next_sha, blocks, *, checkpoint=None)` only touches a manifest object that this
pass has already checked `ok`, and only while the pass is still running. `base_sha` must
match both the manifest digest and the actual current version; the 1–4 block numbers are
zero-based, in range, and every block is exactly 64 KiB. The object must stay the same
length (block-aligned, 1–256 MiB).

The patch body is written to a file inside the object directory; SQLite holds metadata
only (put the database outside that directory). New content is verified by the whole-object
SHA-256, and only then committed: `True` is returned, the running pass adopts `next_sha`,
and the object's old finding is cleared. A digest that does not match raises
`PatchDigestMismatch` (a `ValueError`, importable from `scrub`) and leaves bytes, findings
and cursor untouched. Invalid names, digests or ranges raise `ValueError`. Replaying the
most recently committed patch returns `False` without clearing any later finding.

`open_object(name)` returns a closable, context-manageable handle whose `read(offset,
length)` may read any range of the version pinned at open time. A handle opened before a
publication keeps returning the whole old version even after newer handles see the new
one. A publish that would supersede a still-open older handle raises `PatchBusy` (a
`RuntimeError`); retry after closing it. The directory never holds more than the objects
plus 512 KiB of patch data, and the next `step` re-reads every object whose finding was
cleared, even behind the resume cursor.

Passing `checkpoint` with at least two blocks calls it after the first block is durable and
before the version is published. Killing the writer there, or letting the hook raise,
leaves the old version readable and its finding intact; retrying the same call completes
the publication.

## Run locally

Python 3.9+ with the standard library. Patch publication is supported on Linux (it relies on
`pread` and file descriptors staying valid across renames and unlinks). The tests spawn a
helper process to exercise a killed writer. The demo uses two synthetic local files and a
missing manifest entry.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
```

Expected demonstration output

```text
reopened=true alpha=ok beta=damaged gamma=missing
```
