# Demo in two minutes

You need Docker. The demo talks to a fake GitHub on your computer with a made-up organization, not to github.com. The first
build takes a few minutes, so start it before you talk.

```powershell
docker compose --profile demo up --build -d
```

| Time | Do | Say |
|---|---|---|
| 0:00 | Open <http://localhost:8080>, sign in, pick `dev-amir` | "Which of our third-party actions could do the most damage?" |
| 0:15 | **Findings**, open the first one | "One unpinned action reaches the npm token, the package, and the repo that installs it. Each step has a file and a line. `confirmed` is a fact, `inferred` is a conclusion with its reason." |
| 0:45 | **Explore**, search `NPM_TOKEN`, **Who can reach it?** | "The same graph, read backwards." |
| 1:05 | **Fixes**, `acme/sdk`, look at the diff, approve | "It pins the action to the commit behind the tag. Nothing is written before I approve exactly this diff." |
| 1:25 | **Reviews**, open the first pull request | "Open pull requests, the largest new risk first, and who each one waits for." |
| 1:45 | Sign out, sign in as `intern-kit`, open **Reviews** and the npm finding | "4 pull requests instead of 7, with the one we just opened, and the path stops before the repo `web`, because GitHub does not show it to this person. The database filters every step." |

<http://localhost:9180/_demo> has buttons that send webhooks, for example a push that adds a risk.

```powershell
docker compose --profile demo down --volumes
```
