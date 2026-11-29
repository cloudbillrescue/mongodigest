# mongodigest

**Zero-dependency, zero-network, single-binary forensic CLI for MongoDB 4.4–8.0+ structured JSON slow logs and `system.profile` exports.**

[中文文档](README_zh.md)

Legacy `mtools` (`mloginfo`, `mlogfilter`) stops at MongoDB 4.2 plaintext logs and crashes on modern JSON Logv2 logs. Raw `jq` handles one line at a time, doesn't group identical queries with different literal IDs, and loads gigabyte logs painfully slowly.

`mongodigest` streams GB-scale `.log`, `.log.gz`, `stdin`, and `mongoexport` `system.profile` JSONL files in constant memory, normalizes queries into redacted **Query Shapes**, ranks real cost (`CPU`, `disk reads`, `docsExamined`, `keysExamined`) instead of raw log count, and surfaces production-safe **ESR index recommendations** with explicit risk triage.

---

## Why `mongodigest`?

- **Zero External Dependencies (`go.mod` has 0 third-party packages):** Pure Go stdlib. Auditable in minutes.
- **Zero Network Calls (`net/http` is not even imported):** 100% air-gapped offline execution. No telemetry, no credentials, no data leaves your laptop or jump box.
- **GB-Scale Streaming Without OOM:** Custom 1 MiB buffered reader bypasses Go's 64 KB `bufio.Scanner` limit so queries with 5,000-element `$in` lists never abort, and auto-detects `.gz` streams via magic bytes.
- **Guaranteed Literal Redaction:** All IDs, strings, numbers, dates, and `$in` arrays collapse to `?` / `[?]` before aggregation, reporting, or `--export-prompt`.
- **Breaks the "Sort by Count" Trap:** Surfaces low-frequency `COLLSCAN` assassins (e.g., 10 slow entries driving 80% of CPU and gigabytes of disk reads) and flags write-hot collections where adding an index is `[HIGH RISK]`.
- **Hourly-Normalized `diff`:** Compare `before.log` and `after.log` across different capture durations (`/hour` rates) to prove real optimization ROI.

---

## Quick Start (1-Second Offline Demo)

Try it immediately with zero production files — `mongodigest` ships with synthetic MongoDB 7.0 slow logs built into the binary:

```bash
mongodigest demo
mongodigest demo diff
mongodigest demo --out demo-report.html --export-prompt prompt.md
```

### Screenshots

**Terminal Triage (`mongodigest demo`)**

![mongodigest terminal demo](assets/demo-terminal.png)

**Self-Contained Offline HTML Report (`--out demo-report.html`)**

![mongodigest HTML report demo](assets/demo-html.png)

---

## Install

### Using `go install` (Go 1.23+)
```bash
go install github.com/cloudbillrescue/mongodigest/cmd/mongodigest@latest
```

### Pre-built Static Binaries
Download the single binary for Linux, macOS, or Windows (`amd64` / `arm64`) from [GitHub Releases](https://github.com/cloudbillrescue/mongodigest/releases).

---

## Usage

### Analyze slow logs (`mongod.log`, `.gz`, `system.profile`, or `stdin`)
```bash
# Basic terminal triage (auto-sorts by CPU, or falls back to duration if cpuNanos is absent)
mongodigest analyze mongod.log

# Analyze gzipped Atlas or production logs and export a shareable single-file HTML report
mongodigest analyze mongod.log.gz --out report.html

# Filter to one database, sort by disk bytes read, and export a 4KB redacted AI prompt
mongodigest analyze mongod.log --ns game. --sort read --export-prompt prompt.md

# Stream from stdin and pipe JSON into jq
zcat mongod.log.gz | mongodigest analyze - --format json | jq '.findings'

# Analyze mongoexport system.profile JSONL
mongoexport --uri="$MONGO_URI" -c system.profile --out profile.jsonl
mongodigest analyze profile.jsonl --out profile-report.md
```

### Verify optimizations (`diff`)
```bash
# Compares raw totals AND hourly-normalized rates (works even if capture windows differ)
mongodigest diff before.log.gz after.log.gz --out diff-report.html
```

---

## What It Detects (5 Production DBA Rules)

1. **`MONGO-COLLSCAN-001` (`[NEEDS VALIDATION]` / `[HIGH RISK]`):** Low-count, high-cost `COLLSCAN` killers, paired with **Equality → Sort → Range (ESR)** compound index suggestions. Automatically elevates to `[HIGH RISK]` if the same collection has heavy write traffic in the log.
2. **`MONGO-IXSCAN-001` (`[NEEDS VALIDATION]`):** `IXSCAN` illusions where `keysExamined / nreturned` is huge, an in-memory `SORT` stage triggers, or a large `$in` list combines with `sort`.
3. **`MONGO-WRITE-001` (`[HIGH RISK]`):** Write-heavy `update` / `insert` / `delete` hotspots ranked by CPU, collection write locks (`locks.Collection.acquireCount.w`), and `flowControl` — warns against blind secondary indexing.
4. **`MONGO-BULK-001` (`[HIGH RISK]`):** High-return bulk reads (`returned / docsExamined >= 50%`) where adding indexes rarely helps; points to covered projections, caching, or hot collection splits.
5. **`MONGO-REPLAN-001` (`[NEEDS VALIDATION]`):** Plan-cache thrashing (`replanned: true`) caused by overlapping/competing indexes.

---

## `--export-prompt`: Safe AI Troubleshooting

Pasting raw multi-GB logs into an LLM hits context limits and leaks customer PII. `--export-prompt` runs the offline Go streaming engine first, strips every scalar literal, and outputs a ~3–4 KB redacted digest with Principal DBA review prompts — zero network calls made by `mongodigest`.

```bash
mongodigest analyze mongod.log.gz --export-prompt - | pbcopy
```

---

## About & Independent Disclaimer

Built by **Fang He** from real-world production database and cloud cost rescue work at [CloudBillRescue](https://cloudbillrescue.com/database-performance-rescue/) (read-only audits, 45B+ doc `COLLSCAN` hotspots, and high-concurrency gaming/SaaS workloads).

*Independent open-source project. Not affiliated with, endorsed by, or sponsored by MongoDB, Inc. "MongoDB" is a trademark of MongoDB, Inc.*

## License

[MIT](LICENSE)
