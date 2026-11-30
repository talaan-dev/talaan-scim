# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [0.4.1] - 2026-12-01

### Changed
- talaan-core 0.4.4 from crates.io (was a git tag), like the server.
- Lists (`GET /Users`, `/Groups`) follow the server's search limits when they are on (talaan-core 0.4.4
  `SearchLimits`, `max_paged_entries`; off by default in Talaan 0.5.x; not for the admin or `[limits] exempt`). A
  list the limit would cut is refused with `400` and `scimType: tooMany` (RFC 7644 §3.12), plus
  `X-Talaan-Search-Limit: size` or `time`: provisioning clients page by `totalResults`, so a partial list would make
  them sync a partial directory. Put sync accounts in `[limits] exempt`. Group members are looked up within the
  limit (a member past it shows without its display name).

## [0.4.0] - 2026-11-30

### Changed
- Follow talaan-core 0.4.0 (subschema, computed operational attributes, nested groups, migrated password hashes).

## [0.3.0] - 2026-11-30

### Changed
- `DirError::Unavailable` (a cluster without a leader) maps to 503.
- Follow talaan-core 0.3.0; rust-version 1.90.

## [0.2.0] - 2026-11-29

### Changes
- PATCH (RFC 7644 §3.5.2) in the forms Entra ID and Okta send; ServiceProviderConfig says so.
- `active` disables and enables logins; `externalId`, `title`, `phoneNumbers` mapped.
- Changing `userName` / `displayName` renames the entry and keeps its id.
- `429` with `Retry-After`, `503` from replicas.

## [0.1.1] - 2026-11-29

### Changed
- Follow talaan-core 0.1.1.

## [0.1.0] - 2026-11-29

### Added
- First release, split out of the Talaan workspace.
