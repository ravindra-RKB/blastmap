# Release

v0.1.0 was made on 29 December 2026 with the steps under "Each release". The settings in the next part are still open: the
module is not renamed, so `go install` does not work, and nothing protects `main`, the tags or the `release` environment.

## Once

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

Write the text of the release into [release-notes.md](release-notes.md) and commit it first. Keep every paragraph on one line,
because GitHub shows line breaks in releases.

```powershell
git tag -a v0.1.0 -m "v0.1.0"
```

```powershell
git push origin v0.1.0
```

The job in the Actions tab takes about 9 minutes (approve it there if the environment has a reviewer). It creates a **draft** release. Check the files, then publish it by hand.

## How users check a download

```powershell
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json --certificate-identity https://github.com/ravindra-RKB/blastmap/.github/workflows/release.yml@refs/tags/v0.1.0 --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

It has to print `Verified OK`. Then compare the SHA-256 of the archive with the line in `checksums.txt`:

```powershell
(Get-FileHash blastmap_0.1.0_windows_amd64.zip).Hash
```
