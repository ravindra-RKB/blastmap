The first release. BlastMap answers one question: if this action, dependency or account is compromised, what can the attacker
reach?

**What it does**

- `scan`: findings with the whole attack path, a file and a line for every step, as text, JSON or SARIF
- `reach` and `who-can-reach`: ask the graph in both directions
- `fix`: a diff that pins actions to commits and lowers unused permissions
- `diff npm`: what a new version of a package adds, read in a container and never run (needs Docker and the image, which you build
  yourself with `docker build -t blastmap:local .`)
- `review`: open pull requests, the largest new risk first
- `serve`: the same for a whole organization in the browser, through a GitHub App that can only read

**Good to know**

- On 25 public repos that were not used for tuning, 5 of 98 different problems were reported wrongly.
- The server was tried in one small test organization with 8 repos.
- A path says what could happen. A repo without findings is not proven to be safe.
- Branch protection, rulesets and cloud roles are not part of the graph. Only npm packages connect repos.

**Check the download:** `checksums.txt` is signed. The two steps are in
[docs/RELEASE.md](https://github.com/ravindra-RKB/blastmap/blob/v0.1.0/docs/RELEASE.md#how-users-check-a-download).
