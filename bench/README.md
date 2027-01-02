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

Runs are kept in `results/` by release, on a laptop with 6 cores and 12 threads, with each relay on 4 threads (2 cores) and `relaybench` on 6 others. The latest kept runs are from 0.41.0; 0.42.0 and 0.43.0 haven't been benchmarked here yet, so the figures below predate 0.42's new store indexes and 0.43's static builds. For 0.41.0, torii's figures are the median of three runs; 0.40.0, strfry and rnostr are from the single 0.40.0 run. Times are p50 / p99:

| | torii 0.41.0 | torii 0.40.0 | strfry | rnostr |
|---|--:|--:|--:|--:|
| `author_timeline` p50 / p99 | 0.9 / 1.9 ms | 0.8 / 5.6 ms | 0.6 / 0.9 ms | 0.4 / 0.5 ms |
| `feed_500_authors` p50 / p99 | 4.6 / 5.9 ms | 4.8 / 5.8 ms | 7.9 / 10.3 ms | 2.7 / 4.0 ms |
| `ids_20` p50 / p99 | 0.3 / 0.9 ms | 0.3 / 4.4 ms | 0.4 / 0.7 ms | 0.3 / 0.4 ms |
| `mentions` p50 / p99 | 1.2 / 2.4 ms | 1.1 / 14.0 ms | 1.1 / 1.6 ms | 0.6 / 0.9 ms |
| `profiles_100` p50 / p99 | 1.2 / 1.7 ms | 1.2 / 2.1 ms | 2.1 / 2.6 ms | 0.8 / 1.1 ms |
| `recent_kind1` p50 / p99 | 0.9 / 1.3 ms | 1.0 / 1.7 ms | 0.9 / 1.4 ms | 0.5 / 0.7 ms |
| `thread_replies` p50 / p99 | 0.2 / 0.4 ms | 0.2 / 1.8 ms | 0.2 / 0.3 ms | 0.2 / 0.2 ms |
| Query throughput | 3,992/s | 4,212/s | 813/s | 4,511/s |
| Writes | 13,370/s | 5,098/s | 6,482/s | 7,857/s |
| Write ack p50 / p99 | 76 / 97 ms | 172 / 1325 ms | 160 / 254 ms | 111 / 205 ms |
| Live delivery p50 / p99 | 14 / 23 ms | 33 / 52 ms | 95 / 135 ms | 77 / 124 ms |
| Disk | 500 MB | 497 MB | 448 MB | 499 MB |
| Peak memory | 156 MB | 267 MB | 15 MB | 75 MB |

Some things to keep in mind when reading it:

- torii answers `mentions` and `thread_replies` with fewer events, by design. It serves a member their follows' notes and their own inbox, so a note by a stranger that mentions one of the reader's follows isn't part of the answer. strfry and rnostr return every match.
- strfry and rnostr import the corpus with their own tools. torii has no import command, so it receives the corpus over websockets, which also measures how it takes a large load.
- torii's query p99s can be high because it is queried right after its own load, while its pages are still being read from disk. A second pass gives p99s under 1 ms. In 0.40.0 its write ack p99 also varied a lot from run to run, from 0.2 to 2.7 seconds. 0.41.0 fixed that: its three runs gave 86, 97 and 244 ms.
- The machine should be idle. A run during a big build or under memory pressure gave torii query times 5 to 10 times slower, so rerun anything that looks off before reading much into it.
