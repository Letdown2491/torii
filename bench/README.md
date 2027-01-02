# Benchmark

`bench/` measures torii, and optionally other relays, with one corpus and one workload, so every release can be compared with the last and with other relays.

## What it measures

`relaybench` generates a corpus of 252,017 events: 1,000 authors with 200 notes and 50 replies each, a quarter of the notes mentioning someone, plus each author's profile and follow list. Its keys and content are fixed, so every run uses the same corpus. Then it measures:

- **query**: the latency of seven typical client queries (an author's timeline, a feed of 500 authors, 20 events by id, mentions, 100 profiles, the latest notes, a thread's replies), then throughput over 32 connections.
- **write**: 16 writers each publishing their own notes, with up to 64 unacknowledged: events per second and the time to each OK.
- **live**: 100 subscribers each waiting for a writer's notes, and how long each event takes to reach all of them.

It also records startup time, disk use and peak memory. Memory is what the container engine reports for the relay's cgroup, which includes the page cache of the files it reads, so it overstates the heap.

## Running it

```sh
cargo build --release -p torii
bench/run.sh                           # torii alone
bench/run.sh torii strfry rnostr       # and the others
```

It needs podman or docker, and cargo to build `relaybench` (or set `RELAYBENCH` to a built one). Each relay runs in a container on a fresh volume, pinned to `RELAY_CPUS` (0-3), with `relaybench` on `CLIENT_CPUS` (4-7). Results go to `bench/results/run-<time>/<relay>.jsonl`. A relay that won't start is recorded as such, and the run goes on.

`bench/check.py <torii.jsonl>` compares a run with `baseline.json` and fails on a large regression, or when a measurement is missing or torii never came up. CI runs the query and write phases on every push and pull request to main, and checks them this way. CI machines vary a lot, so it only catches big regressions, such as a delay on every reply or a disk sync per event.

## Results

Runs are kept in `results/` by release, on a laptop with 6 cores and 12 threads, with each relay on 4 threads (2 cores) and `relaybench` on 6 others. torii's figures for 0.44.0-dev (the store's schema 3) and 0.43.1 are the medians of four runs of each, taken in turns on the same day; strfry and rnostr are from the 0.40.0 run. Times are p50 / p99:

| | torii 0.44.0-dev | torii 0.43.1 | strfry | rnostr |
|---|--:|--:|--:|--:|
| `author_timeline` p50 / p99 | 0.6 / 1.6 ms | 0.6 / 0.9 ms | 0.6 / 0.9 ms | 0.4 / 0.5 ms |
| `feed_500_authors` p50 / p99 | 4.2 / 5.1 ms | 4.5 / 5.7 ms | 7.9 / 10.3 ms | 2.7 / 4.0 ms |
| `ids_20` p50 / p99 | 0.3 / 0.8 ms | 0.3 / 0.4 ms | 0.4 / 0.7 ms | 0.3 / 0.4 ms |
| `mentions` p50 / p99 | 0.9 / 2.5 ms | 0.7 / 1.0 ms | 1.1 / 1.6 ms | 0.6 / 0.9 ms |
| `profiles_100` p50 / p99 | 1.1 / 1.5 ms | 1.2 / 1.6 ms | 2.1 / 2.6 ms | 0.8 / 1.1 ms |
| `recent_kind1` p50 / p99 | 0.8 / 1.0 ms | 0.8 / 1.1 ms | 0.9 / 1.4 ms | 0.5 / 0.7 ms |
| `thread_replies` p50 / p99 | 0.2 / 0.3 ms | 0.2 / 0.3 ms | 0.2 / 0.3 ms | 0.2 / 0.2 ms |
| Query throughput | 4,290/s | 3,986/s | 813/s | 4,511/s |
| Load | 12,391/s | 9,648/s | | |
| Writes | 16,550/s | 13,418/s | 6,482/s | 7,857/s |
| Write ack p50 / p99 | 61 / 114 ms | 76 / 103 ms | 160 / 254 ms | 111 / 205 ms |
| Live delivery p50 / p99 | 17 / 28 ms | 20 / 30 ms | 95 / 135 ms | 77 / 124 ms |
| Disk | 355 MB | 500 MB | 448 MB | 499 MB |
| Peak memory | 128 MB | 133 MB | 15 MB | 75 MB |

Some things to keep in mind when reading it:

- torii answers `mentions` and `thread_replies` with fewer events, by design. It serves a member their follows' notes and their own inbox, so a note by a stranger that mentions one of the reader's follows isn't part of the answer. strfry and rnostr return every match.
- strfry and rnostr import the corpus with their own tools. torii has no import command, so it receives the corpus over websockets, which also measures how it takes a large load.
- torii's query p99s can be high because it is queried right after its own load, while its pages are still being read from disk, and the first few queries vary most from run to run. A second pass gives p99s of about 1 ms or less for all but the feed, and the same times for 0.44.0-dev and 0.43.1.
- The machine should be idle. A run during a big build or under memory pressure gave torii query times 5 to 10 times slower, so rerun anything that looks off before reading much into it.
