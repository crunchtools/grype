# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- ci.yml's `gate` job gains `id-token: write`, so sdlc's scott-rules check can ask the Ashigaru Desk whether Scott approved a fenced rule change (a2271).
- `fleet-images.conf` scans `quay.io/crunchtools/newsletter` and
  `quay.io/crunchtools/spanish`, the new names of `kill-the-newsletter` and
  `mundo-de-palabras` (a1401). The old Quay repositories are being deleted.
- Gatehouse triage gets `review_result` from the review job, so a pull request
  whose review died before posting anything is held instead of passing.
- The container release runs constitution v1.51.0's `container-release.yml`
  (was v1.46.0) and grants it `issues: write`, so a failed scheduled rebuild
  opens an issue instead of only warning. A `v*` promote now also refuses an image whose `version` label names a
  different release of this repo; this Containerfile sets no `version` label of
  its own, so nothing changes here.

### Fixed

- `.sdlc/bin/sdlc` is sdlc's current bootstrap again: cosign comes from Red Hat's hardened image on registry.access.redhat.com, never ghcr.io (a2130).

## [0.2.0] - 2026-11-11

### Added
- `cve-findings`: per fixable-Critical bump detail (image, CVE id, package, type,
  installed version, fix version, network flag, artifact path). `cve.status` now
  carries a `CVE finding ...` line per fixable Critical alongside the counts —
  the actionable "what to bump, from what, to what, and where it lives", which a
  same-commit rebuild cannot deliver (most fleet fixable-criticals are pinned
  runtime/module versions, so the fix is a bump, not a rebuild). The path
  distinguishes an embedded binary (bump the FROM/runtime) from a go.mod entry.


## [0.1.0] - 2026-11-11

### Added
- `cve-scan`: scans the crunchtools image fleet with grype (local podman store
  first, registry fallback) and writes a facts-only `cve.status` the
  `nagios-agent` check reads. The vulnerability DB lives on a volume and is
  refreshed every run; `db_built` records the real DB build date so a failed
  refresh never looks fresh. An unscannable image is recorded `result=error`,
  never dropped; an empty fleet list is refused rather than written as a false
  green.
- `cve-classify`: turns one grype JSON report into a single line of counts
  (severity + `fix.state` + `rce`). The v1 page tier is fixable Critical; `rce`
  is carried over all criticals with a network vector so a later check-side
  tightening needs no rescan.
- `fleet-images.conf`: the scan target list, including the oneshots (grype,
  deployer) a running-containers scan would miss; overridable by a host mount.
- Container image on ubi10-minimal with a pinned grype release; `grype.env.example`
  and a oneshot unit template for the gloval deployment.

[Unreleased]: https://github.com/crunchtools/grype/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/crunchtools/grype/releases/tag/v0.1.0
