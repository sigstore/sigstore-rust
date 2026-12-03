# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.18.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-oidc-v0.17.0...sigstore-oidc-v0.18.0) - 2026-12-03

### Other

- [**breaking**] type verify log IDs as LogKeyId and drop unused error variants ([#390](https://github.com/sigstore/sigstore-rust/pull/390))
- *(oidc)* [**breaking**] typed transport, status and OAuth flow errors ([#359](https://github.com/sigstore/sigstore-rust/pull/359))

## [0.15.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-oidc-v0.14.0...sigstore-oidc-v0.15.0) - 2026-10-13

### Other

- Crypto agility ([#326](https://github.com/sigstore/sigstore-rust/pull/326))
- [**breaking**] consistent function and feature names before 1.0 ([#319](https://github.com/sigstore/sigstore-rust/pull/319))
- *(deps)* update rust crate rand to 0.10.0 ([#309](https://github.com/sigstore/sigstore-rust/pull/309))
- [**breaking**] document every public item, enforce missing_docs ([#271](https://github.com/sigstore/sigstore-rust/pull/271))

## [0.14.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-oidc-v0.13.0...sigstore-oidc-v0.14.0) - 2026-09-29

### Added

- unify and set default User-Agent across all HTTP clients ([#256](https://github.com/sigstore/sigstore-rust/pull/256))

### Other

- *(tsa,oidc,tuf)* [**breaking**] accept caller-configured reqwest clients ([#249](https://github.com/sigstore/sigstore-rust/pull/249))
- *(oidc)* [**breaking**] explicit identity provider configuration ([#243](https://github.com/sigstore/sigstore-rust/pull/243))
- *(oidc)* [**breaking**] keep secrets out of the public API and make types extensible ([#239](https://github.com/sigstore/sigstore-rust/pull/239))

## [0.12.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-oidc-v0.11.0...sigstore-oidc-v0.12.0) - 2026-09-23

### Fixed

- *(io)* cancellable OAuth callbacks and atomic cache records ([#200](https://github.com/sigstore/sigstore-rust/pull/200))

### Other

- *(release)* repair API examples, licensing and trust bootstrap guidance ([#206](https://github.com/sigstore/sigstore-rust/pull/206))
- *(release)* tighten dependencies, MSRV and feature checks ([#202](https://github.com/sigstore/sigstore-rust/pull/202))

## [0.9.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-oidc-v0.8.0...sigstore-oidc-v0.9.0) - 2026-06-17

### Other

- Don't advertize unreliable parsing mechanism ([#118](https://github.com/sigstore/sigstore-rust/pull/118))
- Include OIDC in signing config, use TUF in examples ([#102](https://github.com/sigstore/sigstore-rust/pull/102))

## [0.7.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-oidc-v0.6.6...sigstore-oidc-v0.7.0) - 2026-05-13

### Added

- trust root update and dependency update ([#85](https://github.com/sigstore/sigstore-rust/pull/85))

## [0.6.5](https://github.com/sigstore/sigstore-rust/compare/sigstore-oidc-v0.6.4...sigstore-oidc-v0.6.5) - 2026-04-19

### Other

- Drain request before disconnection ([#78](https://github.com/sigstore/sigstore-rust/pull/78))

## [0.6.4](https://github.com/sigstore/sigstore-rust/compare/sigstore-oidc-v0.6.3...sigstore-oidc-v0.6.4) - 2026-03-06

### Other

- update rand requirement ([#64](https://github.com/sigstore/sigstore-rust/pull/64))

## [0.6.3](https://github.com/prefix-dev/sigstore-rust/compare/sigstore-oidc-v0.6.2...sigstore-oidc-v0.6.3) - 2026-02-06

### Added

- add custom templates and automatic browser open for better interactive flow ([#48](https://github.com/prefix-dev/sigstore-rust/pull/48))

## [0.6.2](https://github.com/prefix-dev/sigstore-rust/compare/sigstore-oidc-v0.6.1...sigstore-oidc-v0.6.2) - 2026-02-04

### Other

- add native-tls feature, bump reqwest ([#51](https://github.com/prefix-dev/sigstore-rust/pull/51))
- Update README ([#45](https://github.com/prefix-dev/sigstore-rust/pull/45))

## [0.6.1](https://github.com/prefix-dev/sigstore-rust/compare/sigstore-oidc-v0.6.0...sigstore-oidc-v0.6.1) - 2026-01-26

### Added

- use `ambient-id` to detect tokens in CI pipelines ([#36](https://github.com/prefix-dev/sigstore-rust/pull/36))

## [0.2.0](https://github.com/wolfv/sigstore-rust/compare/sigstore-oidc-v0.1.1...sigstore-oidc-v0.2.0) - 2025-11-27

### Other

- remove duplicated types, add license and readme files

## [0.1.1](https://github.com/wolfv/sigstore-rust/compare/sigstore-oidc-v0.1.0...sigstore-oidc-v0.1.1) - 2025-11-27

### Fixed

- fix publishing

### Other

- some clean up
- slim down dependency tree
- initial commit
