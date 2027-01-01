# Fuzz targets

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for the code that reads bytes torii doesn't control. None of them may panic, and two check more than that: see the last column.

| Target | What it feeds | Checks beyond not panicking |
| --- | --- | --- |
| `client_message` | Client messages on a signed-in member's connection, one per line: REQ and its filters, COUNT, NEG-OPEN and NEG-MSG, CLOSE, EVENT and AUTH, against a small store | |
| `upstream` | What an upstream relay sends, taken apart as the pool does, with its event checked against a filter and ingested; then the same event signed afresh, so it gets past the signature check into the store | A stored event reads back unchanged and still verifies |
| `legacy_decode` | A record from torii 0.38's store (`crates/torii-store/src/legacy.rs`) | Whatever decodes encodes back to a record that decodes to the same event and id, and the event, with the id its fields hash to, survives the JSON the store keeps |
| `nip98` | An `Authorization: Nostr <base64>` header for NIP-86, and a dashboard sign-in body | |
| `file_import` | An upload to the dashboard's import: JSON lines, or a Haven backup's ZIP | |
| `negentropy` | NIP-77 messages, as the relay a client syncs with and as the client of an upstream relay. The first byte picks the role | |

## Running them

cargo-fuzz needs nightly Rust and a C compiler. `run.sh` uses the nightly that CI pins:

```sh
rustup toolchain install nightly-2026-12-15 --profile minimal
cargo install --locked cargo-fuzz --version 0.13.1
fuzz/run.sh                          # every target, a minute each
SECONDS_EACH=600 fuzz/run.sh upstream
```

Each target starts from the seed corpus in `seeds/<target>/`, which is checked in, and from what earlier runs found in `corpus/<target>/`, which isn't. A crash fails the run and leaves its input in `artifacts/<target>/`; `cargo +nightly-2026-12-15 fuzz run <target> artifacts/<target>/crash-...` replays it. Once it's fixed, add a regression test for it next to the code, and the input to `seeds/<target>/`.

CI fuzzes every target for 30 seconds on pull requests that touch a parser, and for 20 minutes each every week (`.github/workflows/fuzz.yml`).

## How they reach torii's code

torii is a binary, so its code is a library (`crates/torii/src/lib.rs`) that `main.rs` calls, and the fuzz targets link that library. Its modules are private: only `torii::main` is meant for use outside, and, when built with `--cfg fuzzing` (which cargo fuzz sets), `torii::fuzz` (`crates/torii/src/fuzz.rs`). That module is the targets' way in: a small store with a member, their follow and a stranger, and one function per parser that calls the relay's own code. The store lives in the system's temp directory, in `torii-fuzz-<pid>`.

This directory is its own workspace with its own `Cargo.lock`, built only by cargo fuzz, so the relay's workspace and its pinned toolchain never see it.
