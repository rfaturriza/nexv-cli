# Language, Framework & Workflow Examples

`nexv run` decrypts secrets inside page-aligned locked RAM (`LockedBuffer`) and injects them directly into the child process environment. Because it operates at the OS process boundary, **no language SDK or `.env` loader library is required**—you can remove `dotenv`, `python-dotenv`, `godotenv`, and `dotenvy` from your projects.

## One-Time Project Setup

Initialize NEXV once per repository and migrate any existing `.env` file:

```bash
nexv init
nexv import .env --shred   # encrypts variables into your local vault and shreds .env
```

Or add secrets interactively without touching shell history:

```bash
nexv set DATABASE_URL
nexv set --env prod STRIPE_SECRET_KEY
```

Commit `nexv.toml` (it contains only project metadata and required key names—never secret values).

---

## Node.js, Next.js, Vite & Bun

Run development servers, builds, and tests directly through `nexv run`:

```bash
# Next.js / Node.js
nexv run -- npm run dev
nexv run --env prod -- npm run build

# Vite
nexv run -- pnpm vite

# Bun
nexv run -- bun run src/index.ts
```

Wrap common tasks in `package.json`:

```json
{
  "scripts": {
    "dev": "nexv run -- next dev",
    "build": "nexv run --env prod -- next build",
    "test": "nexv run --env test -- vitest run"
  }
}
```

Read variables normally—no `import "dotenv/config"` needed:

```ts
const databaseUrl = process.env.DATABASE_URL;
if (!databaseUrl) {
  throw new Error("DATABASE_URL is missing — start with `nexv run`");
}
```

---

## Python (FastAPI, Django, uv & pytest)

Replace `python-dotenv` with direct process injection:

```bash
# FastAPI
nexv run -- uvicorn app.main:app --reload

# Django
nexv run -- python manage.py runserver
nexv run --env prod -- python manage.py migrate

# uv & pytest
nexv run --env test -- uv run pytest
```

```python
import os

OPENAI_API_KEY = os.environ["OPENAI_API_KEY"]
DATABASE_URL = os.environ["DATABASE_URL"]
```

---

## Go (net/http, Gin, Fiber)

Run services and test suites without `godotenv.Load()`:

```bash
nexv run -- go run ./cmd/server
nexv run --env test -- go test ./...
```

```go
package main

import (
	"log"
	"os"
)

func main() {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Fatal("DATABASE_URL not set — run via `nexv run -- go run ./cmd/server`")
	}
}
```

---

## Rust (Axum, Actix, Tokio)

Eliminate `dotenvy` from your binary and test harness:

```bash
nexv run -- cargo run
nexv run --env test -- cargo test
```

```rust
let stripe_key = std::env::var("STRIPE_SECRET_KEY")
    .expect("STRIPE_SECRET_KEY must be injected via `nexv run`");
```

---

## Deno & Supabase Edge Functions

Pair `nexv run` with Deno's least-privilege `--allow-env` allowlist so the runtime can only read explicitly named keys:

```bash
# Deno with per-variable permission boundary
nexv run -- deno run --allow-net --allow-env=SUPABASE_URL,SUPABASE_SERVICE_ROLE_KEY main.ts

# Local Supabase Edge Functions
nexv run -- supabase functions serve
```

```ts
const supabaseUrl = Deno.env.get("SUPABASE_URL");
const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
```

---

## Dart & Flutter

### Dart Backend (`shelf`, `dart_frog`)

Server-side Dart reads injected variables directly from `Platform.environment`:

```bash
nexv run -- dart run bin/server.dart
```

```dart
import 'dart:io';

void main() {
  final dbUrl = Platform.environment['DATABASE_URL'];
  if (dbUrl == null || dbUrl.isEmpty) {
    stderr.writeln('Missing DATABASE_URL — run with `nexv run`');
    exit(1);
  }
}
```

### Flutter (`--dart-define` Without Shell History Leaks)

Because Flutter embeds client configuration at compile time via `--dart-define`, avoid interpolating `$SECRET` directly in your shell. Instead, wrap `flutter` with a small Dart launcher script executed under `nexv run`:

```dart
// tool/run_flutter.dart
import 'dart:io';

Future<void> main(List<String> args) async {
  const keys = ['API_BASE_URL', 'SENTRY_DSN'];
  final defines = [
    for (final key in keys)
      if (Platform.environment[key] case final value?)
        '--dart-define=$key=$value',
  ];

  final process = await Process.start(
    'flutter',
    [...args, ...defines],
    mode: ProcessStartMode.inheritStdio,
  );
  exit(await process.exitCode);
}
```

```bash
nexv run -- dart run tool/run_flutter.dart run
nexv run --env prod -- dart run tool/run_flutter.dart build apk --release
```

> **Security note:** Never embed private backend keys (such as database passwords or Stripe secret keys) into mobile client binaries with `--dart-define`. Keep private secrets strictly on your backend.

---

## Docker Compose & GitHub Actions CI/CD

### Docker Compose

`docker compose` interpolates `${VAR_NAME}` placeholders directly from the environment injected by `nexv run`—no plaintext `.env` file on disk:

```yaml
# docker-compose.yml
services:
  api:
    image: ghcr.io/acme/api:latest
    environment:
      DATABASE_URL: ${DATABASE_URL}
      REDIS_URL: ${REDIS_URL}
```

```bash
nexv run --env prod -- docker compose up -d
```

### GitHub Actions (with `setup-nexv`)

Use the bundled `actions/setup-nexv` action in headless CI workflows so secrets stay out of repository files and any accidental log output is redacted by NEXV's streaming DFA redactor:

```yaml
name: CI
on: [push, pull_request]

permissions:
  id-token: write
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: rfaturriza/nexv-cli/actions/setup-nexv@v1
      - name: Run integration tests
        run: nexv run --env test -- cargo test
```

---

## AI Coding Agents (Claude Code, Codex, Cursor, Windsurf, Antigravity)

Install project-level pre/post-tool hooks and explicitly allowlist only the safe commands an agent may run with injected secrets:

```bash
# 1. Install hooks & deny rules for supported AI coding agents
nexv agent guard --install

# 2. Explicitly allowlist safe test/check commands in the signed vault
nexv agent allow -- npm test
nexv agent allow -- uv run pytest
nexv agent allow -- cargo test
nexv agent allow -- go test ./...
```

### What Happens Under an AI Agent Session

1. **Blocked directly (fail-closed):** Attempts to run `nexv get`, `printenv`, `env`, shells (`sh -c`), or read `.env` / `vault.sqlite` are denied before execution.
2. **Stream-redacted on accidental logs:** If an allowlisted test suite accidentally prints a secret (raw, Base64, or URL-encoded) to `stdout` or `stderr`, NEXV masks it in real time across arbitrary chunk boundaries as `<redacted:KEY_NAME>`.
3. **Verifiable local audit trail:** Every injection is recorded in a tamper-evident BLAKE3 hash chain with Ed25519 row signatures and Post-Quantum `Ed25519 + ML-DSA-65` checkpoints:

```bash
nexv audit log --limit 10
nexv audit verify
```
