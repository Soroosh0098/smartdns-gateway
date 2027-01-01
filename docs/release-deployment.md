# Release verification and rollback rehearsal (0.6 development preview)

This phase provides an operator-only package verifier and isolated rehearsal. It is not an automatic production updater. A release must have a trusted expected SHA-256 and exact commit from its verified GitHub Actions run. A checksum downloaded from an untrusted source alongside an archive does not establish authenticity. Verify the artifact, release provenance and commit before running any newly downloaded executable.

## Verify and stage

Build the verifier from a reviewed, pinned checkout using the existing Go workflow, or use an already verified verifier from a previous installation:

```sh
go build -trimpath -o ./bin/smartdns-release-linux ./cmd/smartdns-release
./bin/smartdns-release-linux \
  -archive smartdns-gateway-dev-linux-amd64.tar.gz \
  -sha256 TRUSTED_ARCHIVE_SHA256 \
  -commit FULL_EXPECTED_COMMIT_SHA \
  -arch amd64 \
  -stage /path/to/private/new-release-directory
```

Use the matching amd64 or arm64 release. The verifier accepts the v0.5/v0.6 server archive layout: bounded compressed and expanded size, expected files only, no links, special files, traversal, duplicates, privileged modes, live state or active routing catalog. It inspects the Linux ELF and embedded Go build identity, exact clean Git revision and architecture before making a stage. The optional operator verifier binary in a v0.6 archive is inspected likewise. It does not execute package code. The marker `.release-verified.json` is written last in the newly created private staging directory. A missing marker means staging did not finish. An existing destination is always refused. The marker records the checked archive digest and revision, but does **not** prevent later file modification. Reverify from the original trusted archive if the stage is uncertain. Without `-stage` the command only checks the archive.

Build or obtain the verifier separately from a trusted source; never extract a new release with an unreviewed archive tool and execute the verifier from it to bootstrap trust. The two runtime images remain small: only the prebuilt gateway binary and required license files enter the scratch image, not the operator verifier, client tool, Go compiler or source tree.

## Operator-controlled upgrade

1. Confirm the current resolver/Caddy health and exact project identity. Record the current image ID, private configuration, managed state revision, certificate volume identity, correct Compose files and existing published/listening ports. Do not copy private files into source control or an archive intended for distribution.
2. Run an isolated staging rehearsal before cutover. Verify the expected release checksum and commit, prepare a new private staging directory, and build the candidate scratch image with the prebuilt verified binary. Give the candidate and prior image **distinct, immutable local tags/IDs**; never retag the only copy of the running image.
3. For managed mode, use the existing management backup operation to make a protected snapshot and record its revision. Verify the candidate's config using an isolated copy of the snapshot and the candidate binary or container. Do not run two writers against the active file. Review any state modifications that occurred since the snapshot. Legacy/file mode likewise requires the matching prior private configuration.
4. During an authorized maintenance window, stop only the intended resolver writer, retain its latest protected state and prior image, validate the candidate against that exact state, then start the candidate using the existing project identity and expected mounts. Keep Caddy and cert volumes intact where compatible; do not start a parallel production service on the same host ports.
5. Check authenticated version/status, portal HTTPS certificate, expected DNS/DoT/DoH transports from an authorized test device, negative controls and actual probe. Use a disposable device for tests to avoid roaming an existing device. Confirm both routing catalogs and newly saved configuration work, container health, bounded logs, and restart policy. A public HTTPS page alone does not establish DNS health.

## Rollback

If the candidate fails configuration validation, do not stop the old working service. If it fails after cutover, stop only the candidate, restore the matching pre-upgrade state and configuration with the preserved prior image, and start the old project using its original identity. If the current configuration changed after cutover, preserve it separately before rollback; restoring historical state can re-enable revoked credentials. Review and rotate as appropriate. Do not delete rollback images, snapshots, certs or the old project just to reclaim space before an independently verified recovery. Verify health again after restoring. A successful preflight is not a measured live rollback time.

## Automated rehearsal

CI checks both architecture archives, stages the native current and pinned v0.10 previous release, initializes a synthetic private device catalog using the previous version, validates the candidate using the same state, rejects intentionally invalid candidate state and verifies the previous binary against the exact preserved snapshot. It also builds both scratch images using prebuilt binaries and runs isolated `check-config` commands on `--network none` with a read-only synthetic state mount. For a non-root CI runner the isolated image entrypoints are made executable by that fixture UID, and config checks run as the owner of the synthetic bind mount with capabilities dropped. It deliberately publishes no ports and does not start either DNS service in production. This demonstrates package, image and state rollback compatibility, not real network cutover or timing.

```sh
sh scripts/test-release-rehearsal.sh --docker
# For a host with no Docker engine, the binary/state rehearsal only:
sh scripts/test-release-rehearsal.sh --without-docker
```

Run from a clean Git checkout containing the pinned prior commit and both verified candidate archives or allow the script to build them externally. No real credentials or production paths are needed. The test removes only its isolated temporary checkout, data and unique rehearsal image tags.

## Release inventory (0.11 preview)

CI now rehearses the **exact deployed v0.10 predecessor** in an isolated
worktree with its own clean static export. It also generates a bounded,
machine-readable manifest for the two server archives and six cross-compiled
client archives (Linux/macOS/Windows, amd64/arm64). The manifest records
the exact source commit, Go/Node versions, both dependency-lockfile digests,
archive sizes and SHA-256 digests. Both normal per-archive checksum verification
and the complete manifest inventory must pass. Within the matching clean
source checkout and matching artifact directories, use:

```sh
python3 scripts/release-manifest.py --verify --commit TRUSTED_FULL_COMMIT
```

Do not confuse checksum integrity with signature or independent review.
The main-only provenance job downloads exactly the tested development packages,
verifies the inventory against the source, then generates and verifies GitHub
Sigstore build attestations for all eight archives and the manifest. The ordinary
test job remains read-only. The provenance job has only contents read, OIDC and
attestation permissions; neither job receives production secrets or registry
write permissions. Verify the archive and trusted revision using GitHub CLI:

```sh
gh attestation verify smartdns-gateway-dev-linux-amd64.tar.gz --repo OWNER/REPO --signer-workflow OWNER/REPO/.github/workflows/ci.yml --source-digest TRUSTED_FULL_COMMIT
```

See [GitHub artifact attestation documentation](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).
A verified development artifact establishes build provenance, not a stable
release certification, independent security review or native-device testing.

## Development distribution (0.16)

An explicitly marked trusted main commit (`[publish-preview]` in the commit
message) can publish a prerelease after test, native transport fixtures,
archive inventory and provenance jobs pass. The publishing job verifies
the signed exact archive inventory again before staging the native server
packages. It builds scratch amd64 and arm64 resolver images from the externally
compiled binaries, not a Go/Node Docker build. The GHCR OCI index is verified
to contain both Linux architectures, attested, and verified before the
GitHub **prerelease** is created. The prerelease assets are the eight verified
archives, checksums, manifest and exact OCI digest. No live .env, managed
state, keys or active domain catalog is included. Registry visibility is
controlled separately by GitHub; use immutable digests rather than mutable tags.
The job uses signing/publishing permissions only on explicitly marked main
commits. A failed gate does not promote a release or overwrite an existing one.

For a new dedicated host, obtain a trusted previously built verifier or clone
and independently verify the **exact** source commit first. Verify artifact
provenance using its official CI run, then prepare a new managed installation:

```sh
SMARTDNS_RELEASE_VERIFIER=/trusted/smartdns-release-linux sh scripts/install-verified.sh ARCHIVE TRUSTED_SHA FULL_COMMIT NEW_DIRECTORY PUBLIC_IPV4 HOSTNAME
```

This one command verifies, stages and generates a new private admin code and
empty managed configuration without starting a service. Add `--start` only
for a fresh dedicated host after configuring DNS and firewall; the installer
refuses an existing Compose project or local runtime tag. Retrieve
credentials.txt privately and add devices in the admin panel only after real
HTTPS/DoT and access checks succeed. Never run this as an upgrade installer.

For existing installations:

```sh
SMARTDNS_RELEASE_VERIFIER=/trusted/smartdns-release-linux sh scripts/stage-upgrade.sh ARCHIVE TRUSTED_SHA FULL_COMMIT NEW_STAGE
```

This validates the archive and builds a separately tagged candidate using
the verified prebuilt binary only. It never writes to the live state, tags
the live image or restarts services. Use the exact predecessor/state
compatibility and rollback procedure before switching.

## Dashboard release discovery (0.21)

Operations → Release & upgrade status checks published stable and preview tags
from the repository's fixed official GitHub Releases API
([API documentation](https://docs.github.com/en/rest/releases/releases)).
No credentials, received URLs, executable downloads or shell commands are used.
The response is bounded, draft and malformed tags are ignored, and release links
are constructed from a fixed repository prefix. The result is public release
metadata, not a Sigstore or artifact verification. Same-version preview builds
are not silently classified as newer. Only a higher semantic version or channel
stage is marked newer. Deploy through the existing trusted verification,
staging and rollback procedure; the web process has no Docker socket or
host-execution ability. A local operator with independently verified artifacts
must perform the container switch. No automatic self-update is enabled.

## Signed release-candidate channel

A main commit marked `[publish-rc]` must have a matching
`X.Y.Z-rc.N` binary version. The CI publisher refuses mismatched markers,
stable versions and existing release tags. It runs the same exact inventory,
provenance and OCI verification gates as development previews, then creates
a GitHub prerelease with the exact `vX.Y.Z-rc.N` tag. The separately identified
OCI digest and existing development archive filenames are intentional for
compatibility with the trusted verifier. No stable release or mutable
`latest` promotion is performed. Do not treat prerelease publication as
independent certification.
