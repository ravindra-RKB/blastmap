# Create the GitHub Apps

You create the apps and enter the credentials yourself. BlastMap never needs a personal access token.

There are two apps, because GitHub grants permissions per app and not per feature. An org that installs only the first one
can never be written to by BlastMap.

> The permission list is enforced by the fake GitHub in the tests, so it is known to be complete for the documented API.
> It has not been tried with the real GitHub yet, see [MORNING.md](MORNING.md).

## App 1: BlastMap (read-only)

1. Open **Your organization > Settings > Developer settings > GitHub Apps > New GitHub App**.
   Use a test organization first.
2. **Name:** anything that is still free, for example `blastmap-<your org>`. **Homepage URL:** your BlastMap address.
3. **Callback URL:** `<BLASTMAP_URL>/auth/callback`, for a local setup `http://localhost:8080/auth/callback`.
   Leave **Expire user authorization tokens** on. Leave **Request user authorization during installation** and
   **Device Flow** off.
4. **Webhook:** active. URL `<BLASTMAP_URL>/webhooks/github`. Secret: a random value, see below. GitHub cannot
   reach `localhost`. For a first local test turn the webhook off, and see "Without webhooks" in [SETUP.md](SETUP.md).
5. **Permissions**, all **Read-only**:

   | Permission | Why BlastMap needs it |
   |---|---|
   | Repository: Metadata | Mandatory. List of repos, and who has access to them |
   | Repository: Contents | Workflow files, `actions.lock`, `package.json`, `.blastmap.yml` |
   | Repository: Actions | List of environments |
   | Repository: Environments | Names of environment secrets |
   | Repository: Secrets | Names of repo and org secrets that a repo can use. GitHub never returns values |
   | Repository: Pull requests | Review queue |
   | Repository: Checks | Review queue: "waiting for CI" |
   | Repository: Commit statuses | The same, for older CI systems |
   | Organization: Members | Members, owners and teams |

   Everything except Metadata and Contents is optional. BlastMap then lists what it could not read on the Coverage page.
6. **Events:** Push, Pull request, Pull request review, Check suite, Status, Repository, Member, Membership,
   Organization, Team, Team add.
7. **Where can it be installed:** Only on this account.
8. Create the app. Copy the **Client ID**, generate a **client secret**, and generate a **private key** (GitHub downloads a
   `.pem` file).
9. **Install App** in the left menu, choose the organization, and choose the repos.

BlastMap does not ask for `Administration`. That would show branch protection and the default token permission, but it is
a lot of access for two facts. Both are marked as inferred or not analyzed instead.

## App 2: BlastMap Fixer (optional)

Only for opening pull requests that pin actions and reduce permissions.

1. Create a second app the same way. **Webhook:** not active. No callback URL.
2. **Permissions:**

   | Permission | Level | Why |
   |---|---|---|
   | Repository: Metadata | read | Mandatory |
   | Repository: Contents | read and write | Create a branch with the change |
   | Repository: Pull requests | read and write | Open the pull request |
   | Repository: Workflows | read and write | GitHub requires it for changes in `.github/workflows` |

3. Generate a private key, copy the client ID, and install the app on the same organization.

How it is limited: a person has to approve the exact diff, and needs push access to that repo on GitHub at that moment.
The token is made for one repo and these permissions, and is used once. BlastMap only creates new branches that start
with `blastmap/fix-`. It has no code that changes or deletes a branch.

## Enter the credentials

Copy `.env.example` to `.env`, and put both `.pem` files next to it. `.env` and `*.pem` are in `.gitignore`.

Make the two random values in PowerShell. Run it twice, once for `BLASTMAP_ENCRYPTION_KEY` and once for
`BLASTMAP_WEBHOOK_SECRET`:

```powershell
$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b)
```

On Linux and macOS: `openssl rand -base64 32`.

The webhook secret has to be the same in `.env` and in the settings of the app.
