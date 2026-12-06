# Resumable storage scrubber

`Scrubber.begin(manifest)` freezes a trusted mapping of flat object names to expected SHA-256 digests. `step(budget)` reads at most that many objects and persists its findings and resume position in one SQLite transaction. Use `findings(cycle)` to inspect healthy, damaged, missing and unreadable files. A running pass keeps its manifest across restarts. The budget counts files. One large file can still take a long time, and steps serialize while reading. Supply immutable regular files from a directory controlled by the application. The scrubber retains findings and detects defects without repairing them.

## Run locally

Python 3.9+ with the standard library. The demo uses two synthetic local files and a missing manifest entry.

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
