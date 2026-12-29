# Create the GitHub Apps

You create the apps and enter the credentials yourself. BlastMap never needs a personal access token.

There are two apps, because GitHub grants permissions per app and not per feature. An org that installs only the first one
can never be written to by BlastMap.

> The permission list is enforced by the fake GitHub in the tests, so it is known to be complete for the documented API.
> It has not been tried with the real GitHub yet, see [MORNING.md](MORNING.md).

## App 1: BlastMap (read-only)

For a local setup this opens the form with everything filled in. Put in the name of your organization, compare the form with
the list below, turn **Allow wildcard matching** off, and continue with step 8.

```powershell
$org = "YOUR-ORG"; Start-Process "https://github.com/organizations/$org/settings/apps/new?name=blastmap-$org&url=http://localhost:8080&callback_urls%5B%5D=http://localhost:8080/auth/callback&public=false&webhook_active=false&metadata=read&contents=read&actions=read&environments=read&secrets=read&pull_requests=read&checks=read&statuses=read&members=read&events%5B%5D=push&events%5B%5D=pull_request&events%5B%5D=pull_request_review&events%5B%5D=check_suite&events%5B%5D=status&events%5B%5D=repository&events%5B%5D=member&events%5B%5D=membership&events%5B%5D=organization&events%5B%5D=team&events%5B%5D=team_add"
```

1. Open **Your organization > Settings > Developer settings > GitHub Apps > New GitHub App**.
   Use a test organization first.
2. **Name:** anything that is still free, for example `blastmap-<your org>`. **Homepage URL:** your BlastMap address.
3. **Callback URL:** `<BLASTMAP_URL>/auth/callback`, for a local setup `http://localhost:8080/auth/callback`.
   Turn **Allow wildcard matching** off. GitHub has it on in the filled-in form, and it would also accept other paths and subdomains.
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
8. Create the app and copy the **Client ID**. Then open **Credentials** in the left menu: **Client secrets > New secret**
   (GitHub shows it only once), and **Key pairs > New key** for the private key, a `.pem` file.
9. **Install App** in the left menu, choose the organization, and choose the repos.

BlastMap does not ask for `Administration`. That would show branch protection and the default token permission, but it is
a lot of access for two facts. Both are marked as inferred or not analyzed instead.

## App 2: BlastMap Fixer (optional)

Only for opening pull requests that pin actions and reduce permissions.

1. Create a second app the same way. **Webhook:** not active. No callback URL. This opens the form filled in:

   ```powershell
   $org = "YOUR-ORG"; Start-Process "https://github.com/organizations/$org/settings/apps/new?name=blastmap-fixer-$org&url=http://localhost:8080&public=false&webhook_active=false&metadata=read&contents=write&pull_requests=write&workflows=write"
   ```

2. **Permissions:**

   | Permission | Level | Why |
   |---|---|---|
   | Repository: Metadata | read | Mandatory |
   | Repository: Contents | read and write | Create a branch with the change |
   | Repository: Pull requests | read and write | Open the pull request |
   | Repository: Workflows | read and write | GitHub requires it for changes in `.github/workflows` |

3. Copy the client ID, make a private key under **Credentials > Key pairs**, and install the app on the same organization.
   This app needs no client secret.

How it is limited: a person has to approve the exact diff, and needs push access to that repo on GitHub at that moment.
The token is made for one repo and these permissions, and is used once. BlastMap only creates new branches that start
with `blastmap/fix-`. It has no code that changes or deletes a branch.

## Enter the credentials

This copies `.env.example` to `.env` and fills in random values for `BLASTMAP_ENCRYPTION_KEY` and `BLASTMAP_WEBHOOK_SECRET`,
without showing them:

```powershell
if (Test-Path .env) { "There is a .env already, nothing was changed." } else { $t = Get-Content .env.example; foreach ($k in "BLASTMAP_ENCRYPTION_KEY", "BLASTMAP_WEBHOOK_SECRET") { $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); $t = $t -replace "^$k=`$", "$k=$([Convert]::ToBase64String($b))" }; [IO.File]::WriteAllLines("$PWD\.env", $t) }
```

On Linux and macOS copy the file yourself, and make each value with `openssl rand -base64 32`.

Then enter the client ID and the client secret. Save the private keys next to `.env` as `blastmap.private-key.pem` and
`blastmap-fixer.private-key.pem`. For the second app also remove the `#` in front of its two lines. `.env` and `*.pem` are in
`.gitignore`.

The webhook secret has to be the same in `.env` and in the settings of the app.
