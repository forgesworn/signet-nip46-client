# signet-nip46-client

NIP-46 remote-signer client in Rust. An app pairs with a signer over Nostr relays (`bunker://` or `nostrconnect://`), keeps a session that holds no connect secret, and asks the signer for its public key or a signature. The app never holds the signer's key. The crate opens no connection of its own: the caller passes in a relay object, and the async request methods use `tokio::time`, so they must run on a tokio runtime with the time driver enabled. Messages are kind 24133 events with NIP-44 v2 content. Library code must not name any game or application.

**Needs:** Rust with the tokio time driver. Nostr relays and a remote signer (such as My Signet) that holds the key. No money.

## Build & Test

| Command | Purpose |
|---------|---------|
| `cargo test` | Run all tests (the only command the README documents; there is no CI workflow) |

Cargo fetches dependencies on first build, including a git dependency pinned by revision. Tests use an in-memory relay and a fake signer and need no network. No lint or format command is documented. Rust edition 2024 is required.

## Structure

```
Cargo.toml      manifest; relay client pinned by git revision, nostr pinned =0.44.8
Cargo.lock
src/lib.rs      the whole crate: URIs, PendingPair, RemoteSigner, PersistedSession, Error
tests/          no_game_names.rs
NOTICE          origin of the code
```

## Conventions

- British English in prose and comments.
- Public surface: `parse_bunker_uri`, `RemoteSigner` (`from_bunker`, `connect`, `connect_with_secret`, `get_public_key`, `sign_event`, `request`, `persist`, `restore`), `PendingPair::start`, `await_signer`, `build_nostrconnect_uri`, `generate_connect_secret`, and `Error` (`Uri`, `Key`, `Connect`, `Signer`, `Timeout`).
- Replies are accepted only if from the signer, with exactly one `p` tag naming the client key, a valid signature, a matching id and decryptable content. Keep every one of those checks.
- `sign_event` verifies the returned event (signature, signer, kind, content, tags, `created_at` within 600 seconds). Keep that verification.
- Library code names no game or application (`tests/no_game_names.rs`).

## Key Files

| File | Purpose |
|------|---------|
| `src/lib.rs` | Entire implementation and unit tests |
| `Cargo.toml` | Pinned relay client revision and `nostr` version |
| `tests/no_game_names.rs` | Fails if a game or app name appears in library code |

## Common Pitfalls

- A build must hold exactly one copy of the pinned relay-client crate and of `nostr` (`=0.44.8`), or the caller's `Relay` and `nostr` types differ from this crate's. Do not bump either casually.
- `parse_bunker_uri` keeps only `wss://` relays (at most 8) and rejects URIs over 2048 bytes; do not loosen these limits.
- Content over 256 KiB is not decrypted. Do not remove the cap.
- `get_public_key` does not prove the signer holds that persona's key; have it sign something and verify.
- A stored 0.1 session does not load as a 0.2 `PersistedSession`; see "Coming from 0.1" in the README.
