# A schema 2 store

`data.mdb` is a store written by torii 0.43.1's own store code (schema 2, keyed by event id), compacted. The tests upgrade copies of it to the current schema and check that nothing changed.

It holds events by three keys whose secrets are `11…11`, `22…22` and `33…33` (the byte repeated 32 times): 30 notes, five to a second, some tagging a key, a hashtag or the first note, and one deleted by its author; a profile and the older one it replaced; a follow list; two versions of an article, and a second article its author deleted by address; the two deletions; a note expiring in 2096 and one that had already expired; and a DM.

- `events.jsonl` is every event the store served, in its order: newest first, ties by id.
- `expired.json` is the expired note, which the store keeps but doesn't serve.
