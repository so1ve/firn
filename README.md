<img src="public/favicon.svg" alt="Firn" width="56" height="56" />

# Firn

Nix binary cache index for GHCR with isolated PR overlays, closure-safe GC, and
keyless GitHub Actions OIDC uploads.

Firn stores only store path metadata and signatures; compressed NAR blobs are stored
in GHCR and transfer directly via 302 redirects.

## Live Example

- **Cache & Dashboard**: [cache.so1ve.dev](https://cache.so1ve.dev)
- **CI Integration**: [so1ve/nur-packages](https://github.com/so1ve/nur-packages)

## Install CLI

```sh
# Run once
nix run github:so1ve/firn -- --help

# Or use nix shell
nix shell github:so1ve/firn
```

In a NixOS or Home Manager flake, add `inputs.firn.url = "github:so1ve/firn"`
and include `inputs.firn.packages.${system}.default` in `environment.systemPackages`.

## Deploy (Cloudflare Workers + D1 / libSQL)

Keep [cloudflare.config.ts](cloudflare.config.ts) unmodified so upstream binding
and routing updates merge cleanly. Instance-specific values (`FIRN_D1_DATABASE_ID`,
`FIRN_CUSTOM_DOMAIN`, `FIRN_PUBLIC_BASE_URL`, `FIRN_OWNERS_JSON`) live in GitHub
repository variables or a gitignored `.env.local` file.

### Fork + GitHub Actions (Recommended)

1. Fork this repository on GitHub and create a D1 database (`firn`) in your
   Cloudflare account.
2. Add **Repository Secrets** in your fork: `CLOUDFLARE_API_TOKEN` (Workers
   Scripts, D1, and Account Settings edit permissions) and
   `CLOUDFLARE_ACCOUNT_ID`.
3. Add **Repository Variables** in your fork:
   - `FIRN_DEPLOY` = `true`
   - `FIRN_D1_DATABASE_ID` = `<your-d1-database-id>`
   - Optional: `FIRN_CUSTOM_DOMAIN` (e.g. `cache.example.com`),
     `FIRN_PUBLIC_BASE_URL`, `FIRN_OWNERS_JSON`, `FIRN_GITHUB_APP_ID`,
     `FIRN_GC_PR_TTL_DAYS`, `FIRN_GC_MAIN_LRU_DAYS`, `FIRN_GC_MAX_SUBREQUESTS`,
     `FIRN_GC_CRON`, `FIRN_WORKER_NAME`, `FIRN_D1_DATABASE_NAME`,
     `FIRN_LIBSQL_URL`, `FIRN_MAIN_NARINFO_MAX_AGE`,
     `FIRN_TOUCH_THROTTLE_SECONDS`
4. Run the **Deploy Worker** workflow once (or push to `main`).
5. Configure the secrets below in the Cloudflare dashboard or via
   `cf workers secrets update`.

> **Turso / libSQL (`sqld` / `libsql-server`) instead of D1**: Skip D1 creation,
> set repository variable `FIRN_LIBSQL_URL` (or repository secret `LIBSQL_URL`
> if keeping the URL or embedded credentials private) and repository secret
> `LIBSQL_AUTH_TOKEN` (if required) instead of `FIRN_D1_DATABASE_ID`
> ([cloudflare.config.ts](cloudflare.config.ts) omits the D1 binding and
> [.github/workflows/deploy.yml](.github/workflows/deploy.yml) applies
> `migrations/` over Hrana HTTP), and set `LIBSQL_AUTH_TOKEN` (plus
> `LIBSQL_URL` if kept secret) in Worker secrets.

To stay up to date in a fork or one-click clone, use **Sync fork** on GitHub or
run the **Sync Upstream** workflow (choosing `latest-release` or `main`).

### One-click deploy (Cloudflare Workers Builds)

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/so1ve/firn)

Cloudflare automatically provisions the D1 database (`DB`) and deploys the
Worker. After the first deploy, set the `FIRN_*` build variables and runtime
secrets below in the Cloudflare dashboard, and apply `migrations/` with
`pnpm exec cf d1 migrations apply <your-d1-database-id>`.

### Local CLI deploy (`.env.local`)

#### 1. Generate signing keys

Generate two Ed25519 key pairs: one for the main cache and one for pull request
overlays.

```sh
firn keygen cache.example.com-1 -s main.key -p main.pub
firn keygen cache.example.com-pr-1 -s pr.key -p pr.pub
```

#### 2. Create D1 and `.env.local`

```sh
pnpm exec cf d1 create --name firn
```

Create a gitignored `.env.local` containing only your instance overrides:

```dotenv
FIRN_D1_DATABASE_ID=<your-d1-database-id>
FIRN_CUSTOM_DOMAIN=cache.example.com
FIRN_PUBLIC_BASE_URL=https://cache.example.com
FIRN_OWNERS_JSON='[...]'
```

To use Turso or any libSQL / Hrana HTTP service (`sqld` / `libsql-server`)
instead of D1, skip `cf d1 create`, set `FIRN_LIBSQL_URL` (or `LIBSQL_URL` if
keeping the URL secret) in `.env.local` instead of `FIRN_D1_DATABASE_ID`, and
upload `LIBSQL_AUTH_TOKEN` (plus `LIBSQL_URL` if kept secret) as Worker secrets
in step 3.

Environment variables (`vars` in runtime, configured via `FIRN_*` above):

- `PUBLIC_BASE_URL` (`FIRN_PUBLIC_BASE_URL`): public HTTPS URL of the cache
  (also used as the OIDC audience; defaults to `https://<first custom domain>`).
- `GC_PR_TTL_DAYS` / `GC_MAIN_LRU_DAYS` (`FIRN_GC_PR_TTL_DAYS` /
  `FIRN_GC_MAIN_LRU_DAYS`): PR expiry (default `3`) and closure-safe main LRU
  (default `15`).
- `GC_MAX_SUBREQUESTS` (`FIRN_GC_MAX_SUBREQUESTS`): max GitHub API subrequests
  per GC invocation (default `40` with D1, `20` with `LIBSQL_URL` on Cloudflare
  Workers Free; increase on Workers Paid, e.g. `800`).
- `MAIN_NARINFO_MAX_AGE` (`FIRN_MAIN_NARINFO_MAX_AGE`): `Cache-Control`
  `max-age` in seconds for main-cache `.narinfo` responses (optional; default
  `3600`).
- `TOUCH_THROTTLE_SECONDS` (`FIRN_TOUCH_THROTTLE_SECONDS`): minimum interval in
  seconds between `last_accessed_at` updates on cache hits (optional; default
  `86400`).
- `GITHUB_APP_ID` (`FIRN_GITHUB_APP_ID`): numeric GitHub App ID (optional;
  required for local manual pushes and private GHCR package pull fallback).
- `OWNERS_JSON` (`FIRN_OWNERS_JSON`): JSON array of allowed GitHub users/orgs,
  for example:

```json
[
  {
    "name": "so1ve",
    "owner_type": "user",
    "github_owner_id": 58381667,
    "github_installation_id": 98765432,
    "package_template": "{repo}-cache",
    "repo_packages": {
      "nix-config": "nixos-cache"
    },
    "manual_push_package": "manual-cache",
    "main_refs": ["refs/heads/main"],
    "allowed_repos": []
  }
]
```

`repo_packages` is optional and overrides `package_template` for specific
repositories (when `allowed_repos` is non-empty, every key in `repo_packages`
must also be listed in `allowed_repos`).

> For GHCR GC deletion, set `GITHUB_PACKAGES_TOKEN` to a GitHub **classic** PAT
> with `read:packages` and `delete:packages` scopes (GitHub Packages REST API
> rejects custom GitHub App installation tokens on package deletion). If you
> also set up a GitHub App for webhooks and local push, grant **Packages: Read &
> write** and **Pull requests: Read-only**, subscribe to `Pull request` events,
> and point the webhook URL to `https://cache.example.com/api/v1/webhooks/github`.

#### 3. Apply migrations, deploy, and upload secrets

See [.dev.vars.example](.dev.vars.example) for local development. In production,
apply migrations, deploy the Worker, and configure secrets via `cf`:

```sh
pnpm exec cf d1 migrations apply <your-d1-database-id>
pnpm run deploy
pnpm exec cf workers secrets update MAIN_SIGNING_KEY --worker firn --type secret_text < main.key
pnpm exec cf workers secrets update PR_SIGNING_KEY --worker firn --type secret_text < pr.key
pnpm exec cf workers secrets update GITHUB_PACKAGES_TOKEN --worker firn
pnpm exec cf workers secrets update GITHUB_APP_PRIVATE_KEY --worker firn --type secret_text < github-app.pem
pnpm exec cf workers secrets update GITHUB_WEBHOOK_SECRET --worker firn
pnpm exec cf workers secrets update MANUAL_TOKENS_JSON --worker firn
pnpm exec cf workers secrets update ADMIN_TOKEN --worker firn
```

When using Turso or libSQL instead of D1, apply `migrations/*.sql` with
`firn migrate --libsql-url ... --libsql-auth-token ...` instead of
`cf d1 migrations apply`, and upload `LIBSQL_AUTH_TOKEN` (plus `LIBSQL_URL` if
not set via `FIRN_LIBSQL_URL`) with `cf workers secrets update`.

> **High-concurrency CI tip**: Enable **Read Replication** on the D1 database in
> the Cloudflare dashboard. Firn automatically routes read-only cache lookups
> through D1 `first-unconstrained` read sessions, edge-caches `200` `.narinfo`
> hits in `caches.default` (never caching `404` misses), and returns `429` with
> `Retry-After` if D1 temporarily hits its resource limit so Nix backs off
> cleanly.

## Self-Hosting (Node.js / Docker / NixOS)

Self-hosted Firn uses Node 24's built-in `node:sqlite` (zero native builds),
applies migrations automatically on startup, schedules periodic GC in-process
(with no 50-subrequest Worker cap), and supports `*_FILE` variants for all
secret environment variables (`MAIN_SIGNING_KEY_FILE`, `PR_SIGNING_KEY_FILE`,
`GITHUB_PACKAGES_TOKEN_FILE`, `GITHUB_APP_PRIVATE_KEY_FILE`,
`GITHUB_WEBHOOK_SECRET_FILE`, `MANUAL_TOKENS_JSON_FILE`, `ADMIN_TOKEN_FILE`,
`LIBSQL_AUTH_TOKEN_FILE`).

### CLI (`firn serve`)

```sh
export PUBLIC_BASE_URL=https://cache.example.com
export OWNERS_JSON='[{"name":"so1ve","owner_type":"user","github_owner_id":58381667}]'
export MAIN_SIGNING_KEY_FILE=/path/to/main.key
export PR_SIGNING_KEY_FILE=/path/to/pr.key

firn serve --host 0.0.0.0 --port 8787 --db /var/lib/firn/firn.db
```

Pass `--libsql-url` and `--libsql-auth-token` (or set `LIBSQL_URL` /
`LIBSQL_AUTH_TOKEN`) to store index state in Turso or any libSQL / Hrana
endpoint instead of a local SQLite file. `LIBSQL_URL` accepts `libsql://`,
`https://`, `http://`, `wss://`, and `ws://` URLs (including self-hosted
`sqld` / `libsql-server`, `?tls=0`, and inline `?authToken=` / `?jwt=`). Set
`--gc-interval 0` (or `GC_INTERVAL_MINUTES=0`) to disable built-in periodic GC.

### Docker

Prebuilt multi-arch (`linux/amd64`, `linux/arm64`) images are published to
`ghcr.io/so1ve/firn`:

```sh
docker run -d --name firn -p 8787:8787 -v firn-data:/data \
  -e PUBLIC_BASE_URL=https://cache.example.com \
  -e OWNERS_JSON='[...]' \
  -e MAIN_SIGNING_KEY="$(cat main.key)" \
  -e PR_SIGNING_KEY="$(cat pr.key)" \
  ghcr.io/so1ve/firn:latest
```

### NixOS Module

The flake exports `nixosModules.default` with hardened systemd `DynamicUser`
and `LoadCredential` secret wiring:

```nix
{
  imports = [ inputs.firn.nixosModules.default ];

  services.firn = {
    enable = true;
    publicBaseUrl = "https://cache.example.com";
    mainSigningKeyFile = config.age.secrets.firn-main-key.path;
    prSigningKeyFile = config.age.secrets.firn-pr-key.path;
    adminTokenFile = config.age.secrets.firn-admin-token.path;
    owners = [
      {
        name = "so1ve";
        owner_type = "user";
        github_owner_id = 58381667;
      }
    ];
  };
}
```

## Other Serverless Platforms (Turso / libSQL)

[src/entry/web.ts](src/entry/web.ts) exports a standard Web Fetch handler
(`default.fetch` and `createWebApp`) backed by Turso or any libSQL / Hrana HTTP
endpoint (`LIBSQL_URL` and optional `LIBSQL_AUTH_TOKEN`), with zero native
dependencies and zero filesystem access at runtime. `LIBSQL_URL` accepts
`libsql://`, `https://`, `http://`, `wss://`, and `ws://` URLs (including
self-hosted `sqld` / `libsql-server`, `?tls=0`, and inline `?authToken=` /
`?jwt=`). Before deploying (or after adding migrations), apply
`migrations/*.sql` once with `firn migrate` (passing `--libsql-url` /
`--libsql-auth-token` or environment variables):

```sh
LIBSQL_URL=libsql://... LIBSQL_AUTH_TOKEN=... firn migrate
```

Then serve `public/` as static assets, point Vercel, Deno Deploy, Bun, or
Netlify Edge at `src/entry/web.ts`, and trigger periodic GC via your platform's
cron calling `POST /api/v1/admin/gc` (or `createWebApp().runScheduledGc()`).

## Web Dashboard

Opening the cache root URL (`GET /`) in a browser serves a server-rendered
dashboard showing:

- Cache summary (main/PR path counts, blob totals, priority, GC policy)
- Copyable `nix.conf`, GitHub Actions, and PR Overlay configuration snippets
- Live-filterable store paths table with direct `.narinfo` links
- Active PR overlays with remaining TTL and GitHub links
- Per-owner GHCR storage breakdown and `gc-blocked` package notices
- Optional **Admin** unlock (using `ADMIN_TOKEN`, stored in `sessionStorage`) to
  run dry-run/full GC or remove PR overlays directly from the browser

## GitHub Actions

Uses OIDC (`id-token: write`) with no repository secrets. Public keys are
fetched automatically from `/api/v1/public-keys`, and the action runs directly
on Node 24 with zero dependency installation or binary downloads.

```yaml
permissions:
  contents: read
  id-token: write
  packages: write

steps:
  - uses: actions/checkout@v7
  - uses: cachix/install-nix-action@v32
  - uses: so1ve/firn@v1
    with:
      server: https://cache.example.com
  - run: nix build .#default --print-out-paths >> "$FIRN_PATHS_FILE"
```

- **Explicit runtime closure (recommended)**: append build outputs to the
  automatically exported `$FIRN_PATHS_FILE` (or pass `paths` / `paths-file`) so
  Firn uploads only the runtime closure of final outputs, skipping build-time
  crates, patches, and vendored sources.
- **Zero-config fallback**: if no explicit paths are recorded, Firn diffs
  `/nix/store` and automatically drops unreferenced fixed-output derivations
  (FODs) and store-copied source files.
- **Partial-failure uploads**: pass `push-on-failure: "true"` to upload any
  paths recorded in `$FIRN_PATHS_FILE` (or built in `/nix/store`) even when a
  multi-target job fails.
- Refs listed in `main_refs` (default `refs/heads/main`) push to the main cache.
  Pushes from other branches skip cache upload gracefully.
- Internal `pull_request` jobs pull from and push to
  `/pr/<owner>/<repo>/<number>`. Fork PRs only pull from the main cache.

## Pull

Add the cache and main public key to `nix.conf` (or `flake.nix` `nixConfig`):

```text
extra-substituters = https://cache.example.com
extra-trusted-public-keys = cache.example.com-1:<MAIN_PUBLIC_KEY>
```

## Local Push

To push store paths from a local machine, configure `MANUAL_TOKENS_JSON` (for
example `{"so1ve":["<random-token>"]}`) and a GitHub App installation for the
owner. Firn exchanges a short-lived scoped GHCR upload token on demand.

```sh
export FIRN_SERVER=https://cache.example.com
export FIRN_TOKEN=<manual-token>

firn push ./result
# Or pipe paths from stdin (already-signed cache.nixos.org paths are skipped):
nix build .#default --print-out-paths | firn push --stdin
```

Use `--owner <name>` only if the same token is shared across multiple owners,
`--jobs <n>` to control upload concurrency (default `4`), `--include-upstream` to
upload paths already signed by `cache.nixos.org-1:`, and `--exclude-fods` to
skip unreferenced fixed-output derivations (FODs) and copied store sources
(useful in `post-build-hook` pipelines).

## Remote Administration

When `ADMIN_TOKEN` is configured on the server, the local CLI can inspect and
manage the remote cache from any machine (pass `--server` / `--token` or set
`FIRN_SERVER` / `FIRN_ADMIN_TOKEN`; add `--json` to any read/GC command for
machine-readable output):

```sh
export FIRN_SERVER=https://cache.example.com
export FIRN_ADMIN_TOKEN=<admin-token>

# Overview: public keys, GC policy, store path counts, per-owner blob usage & gc-blocked list
firn status

# List recently accessed store paths (optional: -q <text>, --owner <name>, --scope <scope>)
firn ls --limit 50
firn ls -q firefox --owner so1ve

# List active PR overlays and remaining TTL
firn pr ls

# Remove a PR overlay immediately (unreferenced blobs are cleaned on next GC)
firn pr rm so1ve latchshot 7

# Trigger GC on demand (add --dry-run to preview without mutating D1 or GHCR)
firn gc --dry-run
firn gc
```

## License

[MIT](LICENSE). Made by [Ray](https://github.com/so1ve) with ~~Tokens~~
