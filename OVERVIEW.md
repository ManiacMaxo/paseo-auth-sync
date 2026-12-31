# Auth Sync

Auth Sync keeps one shared login for each supported AI provider synchronized across connected Paseo daemons. It prevents single-use OAuth refresh token collisions by electing one leader per provider to perform proactive refreshes and push updated tokens to peers.

## How it works

Each host inspects its local Paseo provider snapshot and joins the sync group for every supported provider that is enabled and available on that host. Hosts connect over any connected graph of Paseo host links (for example a daisy chain `a -> b -> c`, a star, or a mesh) in either direction, establish bidirectional plugin channels, exchange link-state topology, forward RPCs across intermediate hops, and elect the member with the lowest ASCII server ID as the leader for each provider.

Only the elected leader runs proactive OAuth refreshes for a provider. After a refresh succeeds, the leader writes the new credentials atomically to its local journal and provider store, then pushes the updated revision to every online peer in that provider group. On startup or after system sleep, each host pauses scheduled refreshes until a digest and pull round completes.

## Setup

- Requires Paseo `>=0.19.0` on macOS or Linux.
- Configure Paseo host links so your hosts form any connected graph (for example a daisy chain `a -> b -> c` or a hub-and-spoke star), and grant `daemon.manage` on each link. Each one-way link carries reverse calls and multi-hop forwarded RPCs, so a full mesh is not required.
- Keep the plugin runtime ID set to `paseo-auth-sync` on every participating host.
- Log in normally to each provider on one host. The watcher detects local logins and pushes credentials to peers in that provider group.

## Capabilities and settings

Supported version 1 providers:

- `claude`: macOS Keychain (`Claude Code-credentials`) or `~/.claude/.credentials.json`, preserving `mcpOAuth` entries and aborting if `keychainOverflow` is present.
- `pi`: `~/.pi/agent/auth.json` with `proper-lockfile` locking, strict typed object validation, rejection of `!command` entries, and per-sub-provider merging.
- `antigravity`: macOS Keychain (`gemini` / `antigravity`), Linux `secret-tool`, or `~/.gemini/antigravity-cli/cache/antigravity-oauth-token`, delegating refresh to the local `agy models` CLI command without embedded client secrets.
- `mistral-vibe`: macOS Keychain (`ai.mistral.vibe` and `ai.mistral.vibe.oidc`), Linux `secret-tool`, or `~/.vibe/.env` and `~/.vibe/oidc_tokens.json`.

Host-scoped settings under Settings > Plugins > Auth Sync:

- `enabled`: turn synchronization on or off on this host.
- `excludeProviders`: list of providers to keep local to this host.
- `syncPiEnvRefs`: allow syncing environment variable references in Pi API key entries (off by default).
- `warnOnAccountMismatch`: hold automatic pushes and alert if a local login changes account fingerprint.
- Refresh lead fraction, minimum and maximum lead minutes, anti-entropy interval, keychain poll interval, startup sync timeout, and leader settle delay.

## Data access, permissions, and limits

- Reads and writes local provider credential stores and maintains a mode `0600` write-ahead journal under `<PASEO_HOME>/plugin-data/paseo-auth-sync/journal.json`.
- Sends credentials only over Paseo host links (direct or multi-hop relayed through connected `paseo-auth-sync` hosts) to reachable peers that have the same provider enabled. Client UI views and logs never receive or print secret tokens.
- Uses an `agent.open.before` hook with a 15-second timeout that fails open if a leader is unreachable.
- Supports daisy-chained and multi-hop topologies (up to 8 hops) automatically; intermediate hosts forward RPCs without storing credentials for providers they do not participate in.
- Active Mistral Vibe sessions cache API keys in memory and read synced updates on the next session.
