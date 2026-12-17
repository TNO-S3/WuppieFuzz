# Contributing to WuppieFuzz

Thanks for taking the time to contribute! 🎉

This document intends to provide help to get started contributing to WuppieFuzz.
Please also feel free to help us improve it - you, as a new developer, are the
expert on what is difficult and unclear when starting out!

## Documentation

For a high-level overview of the project, please see the design overview in the
directory `design` in this repository. Its `README.md` file should get you
started.

To understand the internal workings of WuppieFuzz, you can use Rustdoc, which
generates documentation automatically from the doc comments in the code.

To view these, run `cargo doc` in the main repository directory. This generates
the HTML documentation in the `target/doc/wuppiefuzz` directory.

## Pull requests

If you find an opportunity for improvement and make changes to the code
accordingly, we would be delighted if you share those with us, so we can improve
the fuzzer. To that end, you can fork the repository, make changes in a new Git
branch, and submit a pull request for your branch to this repository. This allows
us to see the changes, make suggestions where applicable, and merge your changes
into our repository.

In the description of your pull request, please mention what issue it addresses,
and give a high-level overview of the changes. This allows us to understand your
proposal more easily.

Please keep in mind that we use the Apache 2.0 license for this repository. If
you contribute code, it will be made available under the same license.

## Commit messages and releases

Use Conventional Commit subjects for pull request titles, such as
`feat: add a mutator` or `fix(auth): handle empty tokens`. The PR-title check
accepts `feat`, `fix`, `docs`, `refactor`, `perf`, `test`, `build`, `ci`,
`chore`, and `revert`; scopes are optional. Mark breaking changes with `!` or a
`BREAKING CHANGE:` footer. Release Please uses these messages to select version
bumps and produce changelog entries (`feat` for minor, `fix`/`perf` for patch,
breaking changes for major). Use squash merging so the validated PR title
becomes the commit subject Release Please reads.

### Release flow

```mermaid
flowchart LR
    pullRequest[Contributor pull request]
    titleCheck[Conventional title check]
    mainMerge[Squash merge to main]
    releasePlease[Release Please opens or updates release PR]
    releaseMerge[Review and merge release PR]
    draftRelease[Create draft release and tag]
    distDispatch[Dispatch cargo-dist]
    sbomDispatch[Dispatch SBOM workflow]
    buildArtifacts[Build binaries and installers]
    publishRelease[Attest artifacts and publish release]
    generateSboms[Generate and attest per-binary SBOMs]
    attachSboms[Attach SBOMs to release]

    pullRequest --> titleCheck --> mainMerge --> releasePlease --> releaseMerge --> draftRelease
    draftRelease --> distDispatch --> buildArtifacts --> publishRelease --> generateSboms --> attachSboms
    draftRelease --> sbomDispatch --> generateSboms
```

1. The Conventional Commit workflow checks PR titles. Squash-merge accepted
   PRs to `main`; individual commit messages are not checked by that workflow.
2. On updates to `main`, Release Please opens or updates a release PR with the
   version and changelog changes, including `Cargo.toml`, `Cargo.lock`,
   `.release-please-manifest.json`, and `CHANGELOG.md`. Review this PR like any
   other change.
3. Merging the release PR makes Release Please create a version tag and draft
   GitHub Release. Because a tag created with `GITHUB_TOKEN` does not trigger a
   normal tag-push workflow, Release Please explicitly dispatches
   `.github/workflows/release.yml` and `.github/workflows/release-sbom.yml`
   with that tag.
4. cargo-dist builds the configured platform binaries, archives, and
   installers. `cargo-auditable` embeds the resolved Cargo dependency graph in
   the binaries. The build generates `THIRD_PARTY_NOTICES` from `about.toml`;
   cargo-dist includes it in platform archives. The `license` command prints
   the project license and generated notices.
5. cargo-dist attests the built release artifacts, uploads them to the draft,
   and publishes it. The separate SBOM workflow waits for publication, then
   scans each full WuppieFuzz executable with Syft and creates a CycloneDX 1.7
   JSON SBOM and GitHub SBOM attestation for its digest. It also creates and
   attests a source SBOM. The Windows ZIP and MSI are scanned independently.

The SBOM workflow attaches each SBOM after its attestation succeeds. The
published release can temporarily lack SBOMs, and a failed workflow can leave
them missing. To retry, dispatch `release-sbom.yml` with the release tag. The
repository must allow assets to be added to published releases.

The source SBOM describes cargo-dist's `source.tar.gz`; submodule contents are
not included. Binary SBOMs use the dependency graph embedded in each executable;
they do not guarantee discovery of every native or system dependency. SBOM
filenames identify the source archive or platform package. The separate
cargo-dist updater binaries are not covered. SBOMs are published as JSON assets;
there is no text `SBOM.txt` or public `sbom` command.

### Setup and verification

Repository administrators must allow GitHub Actions to create pull requests
under **Settings > Actions > General** and permit the write permissions
requested by the release workflows. GitHub Artifact Attestations are supported
for public repositories and eligible GitHub Enterprise plans. Attestations do
not by themselves establish SLSA Level 3; no SLSA Level 3 claim is made. Verify
release attestations independently, for example with
`gh attestation verify <asset> --repo TNO-S3/WuppieFuzz`.
To verify a binary's SBOM attestation, first extract the executable from its
release archive or installer, then run:

```sh
gh attestation verify <executable> --repo TNO-S3/WuppieFuzz \
  --predicate-type https://cyclonedx.org/bom \
  --signer-workflow TNO-S3/WuppieFuzz/.github/workflows/release-sbom.yml
```

To exercise the cargo-dist build without publishing a release, dispatch
`.github/workflows/release.yml` with `tag=dry-run`:

```sh
gh workflow run release.yml --ref main --field tag=dry-run
```

Local builds require `cargo-about` to generate the ignored notice file:
`cargo install cargo-about --features cli --locked`. CI and release builds
install it automatically. If cargo-dist regenerates its workflow, run
`gh actions-lock --no-narrow` afterward to preserve configured commit-SHA refs
and refresh the transitive action lock.

## Issues

If you find a bug, but won't fix it yourself, we do still appreciate if you tell
us about it. You can file an issue in this repository to do so. Please use the
issue's description to specify

- the version of the fuzzer you are using
- what you're doing with it, e.g. the command line you used
- the behaviour you see
- the behaviour you would expect

This allows us to more easily understand the problem, and to reproduce it. If we
can't reproduce a problem, it's much harder to find out what's going on. This
means we might also ask you for (a minimized version of) the API specification
you are using, for instance.
