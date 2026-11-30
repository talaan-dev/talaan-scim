# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased] (0.4.1)

### Changed
- Lists (`GET /Users`, `/Groups`) follow the server's search limits when they are on (talaan-core 0.4.4
  `SearchLimits`, `max_paged_entries`; not for the admin or `[limits] exempt`): the list is built from the entries
  found up to the limit, with `X-Talaan-Search-Limit: size` or `time` when it was cut. Group members are looked up
  the same way.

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
