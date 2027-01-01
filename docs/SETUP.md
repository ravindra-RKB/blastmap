# Setup

## Command line only

No server, database or account is needed.

```powershell
go build -o bin/ ./cmd/blastmap
.\bin\blastmap.exe scan .
.\bin\blastmap.exe scan owner/repo
```

`GITHUB_TOKEN` is optional. Without it GitHub allows 60 API calls per hour, and a scan needs about two per repo.
`blastmap diff npm` also needs Docker and the image from `docker build -t blastmap:local .`

## Demo with test data

Needs Docker. Everything in it is made up, and nothing talks to github.com.

```powershell
docker compose --profile demo up --build -d
```

- BlastMap: <http://localhost:8080>. Click "Sign in with GitHub" and pick a user: `olivia` is the owner, `dev-amir` can push to
  most repos, `intern-kit` sees less.
- Buttons that cause webhooks: <http://localhost:9180/_demo>
- Stop and delete it: `docker compose --profile demo down --volumes`

## With the real GitHub

1. Start PostgreSQL: `docker compose up -d db`, or use your own (the tests run with version 18).
2. Create the GitHub App, see [GITHUB_APP.md](GITHUB_APP.md), and fill in `.env`.
3. Build with the web UI. It needs Go and Node.js 24 or newer (CI uses 26). On Linux, macOS and in Git Bash: `sh scripts/build.sh`. In PowerShell:

   ```powershell
   npm --prefix web ci --ignore-scripts
   npm --prefix web run build
   go build -o bin/ ./cmd/blastmap
   ```

4. Start: `.\bin\blastmap.exe serve --with-worker --env-file .env`. It creates the database tables itself.
5. Open the address, sign in, and wait for the first sync.

`blastmap worker` runs the background jobs in a process of its own. Several workers can run at the same time.

### Without webhooks

GitHub cannot send webhooks to `localhost`. BlastMap still works, it only learns about changes later. Run the parts separately
and sync more often:

```powershell
.\bin\blastmap.exe serve --env-file .env
```

```powershell
.\bin\blastmap.exe worker --resync 15m --env-file .env
```

### In production

- Put a reverse proxy with TLS in front and set `BLASTMAP_URL` to the `https://` address. Cookies are then `Secure`.
- Use a database user of its own and TLS to the database (`?sslmode=verify-full`).
- Back up the encryption key apart from the database. Without it everybody has to sign in again, nothing else is lost.
- The image has no shell, runs as an unprivileged user and needs no writable file system:
  `docker run --read-only --cap-drop ALL --env-file .env -v ./keys:/keys:ro -p 8080:8080 blastmap:local serve`

## Development

```powershell
docker compose --profile test up -d testdb
$env:BLASTMAP_TEST_DATABASE_URL = "postgres://postgres:test@127.0.0.1:55432/postgres"
go test ./...
```

| What | How |
|---|---|
| Lint | `golangci-lint run ./...` (version in `.github/workflows/ci.yml`) |
| Race check | `./scripts/race.sh`, in a container, so it also works on Windows |
| npm sandbox | `sh scripts/sandbox-test.sh` |
| Web | `cd web`, `npm ci --ignore-scripts`, `npm run build`, `npm test`, `npm run lint` |
| Tests of `fix` | need `git` in the PATH |
| Browser tests | `cd web`, `npx playwright test`. `CHANNEL=msedge` uses an installed browser |
| Fuzzing | `go test ./internal/workflow -fuzz 'FuzzParse$' -fuzztime 1m` |
| Generated SQL code | `sh scripts/generate.sh` |
| Licences of the libraries | `go run ./scripts/notices`, after a library was added or updated. CI checks the result |
| Golden files | `go test ./internal/cli -update`, then read the diff |
