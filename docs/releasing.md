[← Back to the README](../README.md)

# Releasing

A release is a signed tag. Pushing it runs the Release workflow, which publishes the
image to `ghcr.io/rumkit/pingwin` (tags `X.Y.Z`, `X.Y`, `latest`) and creates a
GitHub Release with the binary and its checksum attached.

The image `ghcr.io/rumkit/pingwin:0.1` exists only after v0.1.0 is released. Until
then, build from source.

## Checklist

1. Bump `version` in `Cargo.toml` in a PR and squash-merge it.
2. `git checkout master && git pull`, then tag the merge commit and push the tag:
   ```sh
   git tag -s vX.Y.Z -m vX.Y.Z
   git push origin vX.Y.Z
   ```
   The workflow refuses to release if the tag does not match the `Cargo.toml`
   version, or if the tagged commit is not on `master`.
3. Watch the Release workflow in the Actions tab.
4. On the host: `docker compose pull && docker compose up -d`.
5. Check the Release page: the binary and `.sha256` are attached, and
   `sha256sum -c pingwin-x86_64-unknown-linux-musl.sha256` passes after download.

Release in version order: `latest` follows the most recent tag push. "Signed" is a
convention for the owner; the workflow does not verify the signature. Tags with a
`-` (pre-releases) are rejected, and so is a tag that already has a GitHub release.

## Redoing a failed release

Delete the GitHub release, the tag, and the image versions on ghcr.io if they were
pushed, then tag again. Once the image is public, prefer bumping to the next patch
version instead.

## First release only

A package pushed from a workflow starts **private**, even in a public repo. After the
first successful run, open the package on GitHub: Package settings, Change
visibility, Public. Until then, pulling needs `docker login ghcr.io` with a
`read:packages` token.

A public package cannot be made private again.

## Dry run

To test the workflow without a tag: Actions, Release, Run workflow. It builds the
image and runs the smoke test, but pushes nothing and creates no release.

## Notes

- `seed` and every other migration are frozen from the first published release
  (v0.1.0); schema changes append new migrations (see `CLAUDE.md`).
- amd64 only.
