# Release

Nothing here has been run on GitHub yet. `goreleaser release --snapshot` was run locally, without signing.

## Once, before the first release

1. Create the GitHub repo and push. Then rename the Go module from `blastmap` to `github.com/<owner>/blastmap`
   (`go.mod` and all imports, and the `ldflags` in `.goreleaser.yaml`, `Dockerfile` and `scripts/build.sh`), if people
   should be able to use `go install`.
2. In the repo: **Settings > Environments > New environment > release**. Add yourself as required reviewer, and allow only
   tags `v*`.
3. **Settings > Rules > Rulesets**: protect `main`, and protect tags `v*` so that only you can create them.

Signing uses [cosign](https://docs.sigstore.dev/) without a key: GitHub proves which workflow made the signature. The
signature and the name of the repo are written to a **public** log, also when the repo is private.

Every archive contains `LICENSE` and `THIRD_PARTY_NOTICES.txt`, the licences of all libraries inside the binary. The release
stops when that file is out of date. The Docker image has both files in `/licenses`.

## Each release

Write the text of the release into [release-notes.md](release-notes.md) and commit it first.

```powershell
git tag -a v0.1.0 -m "v0.1.0"
```

```powershell
git push origin v0.1.0
```

Approve the job in the Actions tab. It creates a **draft** release. Check the files, then publish it by hand.

## How users check a download

```powershell
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json --certificate-identity-regexp "^https://github.com/<owner>/blastmap/\.github/workflows/release\.yml@refs/tags/v" --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Then compare the SHA-256 of the archive with the line in `checksums.txt`.
