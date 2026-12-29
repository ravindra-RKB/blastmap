# Threat model

What BlastMap protects, against whom, and where the protection ends. Tests are named so that each claim can be checked.

## What is worth attacking

1. **The map itself.** It shows the shortest way into an organization. A leak is as bad as a leaked penetration test.
2. **GitHub tokens** of signed-in users and of the apps, and the private keys of the apps.
3. **The right to open pull requests** through the optional Fixer app.
4. **The machine** that parses files and packages written by strangers.

## Who attacks

| Attacker | Can do |
|---|---|
| Stranger | Send requests to the server, open pull requests, publish npm packages, name things on GitHub |
| Member of an org | Sign in, write workflow files, write Rego in the playground. May see only some repos |
| Member of another org on the same server | Sign in, and try the ids and names of the first org |
| Thief of a database copy | Read every row |

Not covered: somebody who controls the server or its environment variables, a compromised GitHub, and a compromised
browser. They have everything that BlastMap has.

## Trust boundaries

```mermaid
flowchart LR
  subgraph hostile[Written by others]
    A[Workflow files]
    B[npm archives]
    C[Webhooks]
    D[User rules]
    E[Browser]
  end
  A -->|size, depth and node limits| P[Parsers]
  C -->|signature, delivery id| Q[Job queue]
  E -->|session, origin, access list| S[API]
  D -->|separate process| R[Rego child]
  B -->|container without network| N[Archive reader]
  P --> DB[(PostgreSQL)]
  Q --> DB
  S --> DB
```

## Threats and answers

| Threat | Answer | Proof |
|---|---|---|
| Workflow file that eats memory or time | Limits on file size, nesting, YAML nodes and aliases | `FuzzParse`, `FuzzParseAction`, `FuzzParseExpr` |
| Text from a repo that changes the terminal or the page | Control characters removed in text output. React escapes, and the Content Security Policy forbids inline scripts | `TestGolden` (hostile), `TestHeadersAndPages` |
| Folder scan that leaves the folder through a symlink | `os.Root`, symlinks are not followed | `TestLocalDoesNotFollowSymlinks` |
| Forged webhook | HMAC-SHA256, compared in constant time, before the body is parsed | `TestWebhookChecks` |
| Replayed or late webhook | A known delivery id is dropped. A job never trusts the payload, it reads the current state from GitHub | `TestWebhookChecks`, `TestWebhooks` |
| Reading another org, or a hidden repo | One SQL function decides for every row. Queries have no other way to the data. Foreign keys include the org. Unknown and forbidden look the same (404) | `TestOrgsAreSeparate`, `TestPeopleSeeOnlyTheirRepos`, `TestViewersSeeOnlyTheirRepos`, `TestEveryRouteNeedsLogin` |
| Leaking hidden data through results | Findings and risks are computed on the part of the graph the viewer may see | `TestPeopleSeeOnlyTheirRepos`, `TestFixHidesPrivateActions` |
| Access that was removed on GitHub | The access list comes from GitHub with the user's own token and is cached for 5 minutes. An uninstalled or suspended app hides the org at once. Fixes ask GitHub again | `TestLostAccess`, `TestNewAccess`, `TestFixAccess` |
| Database copy | GitHub tokens are sealed with AES-256-GCM and bound to their row. Session ids are stored as hashes | `TestSeal`, `TestLogin` |
| Tokens in logs | A type that prints `[redacted]` | `TestSecretIsNeverPrinted` |
| Stolen session, forged requests | `HttpOnly`, `Secure` with https, `SameSite=Lax`. Writes need a matching `Origin`. OAuth with state and PKCE | `TestWritesFromOtherSites`, `TestLogin`, `TestHeadersAndPages` |
| Harmful user rule | Child process with an empty environment. No functions for network, files, time or environment. Limits on time, output and, on Linux and Windows, memory | `internal/playground` `TestRun` |
| npm archive that attacks the reader | Checksum of the registry is checked. The archive is read as a stream in a container without network, root, capabilities or writable disk. Limits on size, file count, processes and time. Nothing is unpacked, installed or run | `scripts/sandbox-test.sh`, `FuzzUnpack` |
| Path traversal and links in an archive | Nothing is written, so they have no effect. They are reported as a finding | `TestUnpackBlocks` |
| A pull request that lies about its risk | Its change is applied in memory only and never enters the graph. Its own ignore rules do not count | `TestQueueWithHostilePull` |
| A fix that changes more than it showed | The approval is bound to the hash of the exact change. It is computed again, and any difference stops it | `TestFixNeedsAFreshApproval` |
| A fix that pushes to a protected branch | No code exists that updates or deletes a branch. New branches only, through a token for one repo | `TestFixNeverTouchesForeignBranches` |

## What remains

- **BlastMap is a valuable target.** One server for many organizations collects many maps. Prefer one server per organization.
- **Access lists are up to 5 minutes old.** Somebody who lost access can still read for that long.
- **The delivery id is not signed by GitHub.** Somebody who records a valid webhook can replay it under a new id. That only
  makes BlastMap read the current state again.
- **Docker is the wall around npm archives.** A kernel or Docker bug would break it. The reader itself is memory safe Go.
- **There is no limit on requests per user.** Costly requests have time limits and a small number of slots, but a signed-in user can
  keep them busy. Put a rate limit in the reverse proxy.
- **Results are a model.** BlastMap does not see branch protection, cloud roles, self-hosted runners' networks or what a
  secret really opens. "No finding" does not mean "safe".

## Weaknesses in other projects

When a scan shows a real weakness in a public project, report it privately through that project's security policy. Never open a
public issue. Do not test on repos that you do not own, except for reading public files.
