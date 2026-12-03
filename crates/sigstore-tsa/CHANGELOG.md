# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.18.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-tsa-v0.17.0...sigstore-tsa-v0.18.0) - 2026-12-03

### Other

- *(tsa)* [**breaking**] typed HTTP, response and status errors ([#356](https://github.com/sigstore/sigstore-rust/pull/356))

## [0.15.1](https://github.com/sigstore/sigstore-rust/compare/sigstore-tsa-v0.15.0...sigstore-tsa-v0.15.1) - 2026-10-23

### Fixed

- *(tsa)* verify response messageImprint matches request ([#340](https://github.com/sigstore/sigstore-rust/pull/340))

## [0.15.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-tsa-v0.14.0...sigstore-tsa-v0.15.0) - 2026-10-13

### Fixed

- *(tsa,rekor)* no dead-code warnings without the client feature ([#265](https://github.com/sigstore/sigstore-rust/pull/265))

### Other

- [**breaking**] final API naming polish before 1.0 ([#325](https://github.com/sigstore/sigstore-rust/pull/325))
- Crypto agility ([#326](https://github.com/sigstore/sigstore-rust/pull/326))
- *(deps)* remove unused dependencies and features across workspace ([#329](https://github.com/sigstore/sigstore-rust/pull/329))
- *(tsa)* gate rand dependency behind client feature ([#328](https://github.com/sigstore/sigstore-rust/pull/328))
- *(tsa)* use sigstore-crypto for hashing instead of aws-lc-rs ([#323](https://github.com/sigstore/sigstore-rust/pull/323))
- *(deps)* update rust crate rand to 0.10.0 ([#309](https://github.com/sigstore/sigstore-rust/pull/309))
- [**breaking**] document every public item, enforce missing_docs ([#271](https://github.com/sigstore/sigstore-rust/pull/271))

## [0.14.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-tsa-v0.13.0...sigstore-tsa-v0.14.0) - 2026-09-29

### Added

- unify and set default User-Agent across all HTTP clients ([#256](https://github.com/sigstore/sigstore-rust/pull/256))

### Other

- *(tsa,oidc,tuf)* [**breaking**] accept caller-configured reqwest clients ([#249](https://github.com/sigstore/sigstore-rust/pull/249))
- *(tsa)* [**breaking**] keep the RFC 3161 ASN.1 model private ([#245](https://github.com/sigstore/sigstore-rust/pull/245))
- *(types)* [**breaking**] make wire types and enums extensible ([#236](https://github.com/sigstore/sigstore-rust/pull/236))
- *(crypto)* single OID match in key_algorithm ([#238](https://github.com/sigstore/sigstore-rust/pull/238))

## [0.13.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-tsa-v0.12.0...sigstore-tsa-v0.13.0) - 2026-09-23

### Fixed

- [**breaking**] restore fixes dropped from the pre-1.0 stack (#214–#219) ([#226](https://github.com/sigstore/sigstore-rust/pull/226))

## [0.12.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-tsa-v0.11.0...sigstore-tsa-v0.12.0) - 2026-09-23

### Fixed

- *(crypto)* validate and share algorithm resolution ([#207](https://github.com/sigstore/sigstore-rust/pull/207))
- *(verify)* bind TSA timestamps to the authority that signed them (TOB-SIGSTORE-11) ([#166](https://github.com/sigstore/sigstore-rust/pull/166))

### Other

- *(features)* [**breaking**] separate offline verification from HTTP clients ([#212](https://github.com/sigstore/sigstore-rust/pull/212))
- *(release)* repair API examples, licensing and trust bootstrap guidance ([#206](https://github.com/sigstore/sigstore-rust/pull/206))
- *(release)* tighten dependencies, MSRV and feature checks ([#202](https://github.com/sigstore/sigstore-rust/pull/202))

## [0.9.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-tsa-v0.8.0...sigstore-tsa-v0.9.0) - 2026-06-17

### Other

- fail-closed if no root certs provided ([#114](https://github.com/sigstore/sigstore-rust/pull/114))
- Verify TSA response nonce ([#113](https://github.com/sigstore/sigstore-rust/pull/113))
- Make our use of jiff more idiomatic ([#100](https://github.com/sigstore/sigstore-rust/pull/100))

## [0.8.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-tsa-v0.7.0...sigstore-tsa-v0.8.0) - 2026-05-21

### Other

- Replace direct chrono usage with jiff ([#90](https://github.com/sigstore/sigstore-rust/pull/90))

## [0.7.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-tsa-v0.6.6...sigstore-tsa-v0.7.0) - 2026-05-13

### Added

- trust root update and dependency update ([#85](https://github.com/sigstore/sigstore-rust/pull/85))

## [0.6.6](https://github.com/sigstore/sigstore-rust/compare/sigstore-tsa-v0.6.5...sigstore-tsa-v0.6.6) - 2026-04-29

### Fixed

- *(sigstore-tsa)* honor SignerInfo digest algorithm in CMS verification ([#83](https://github.com/sigstore/sigstore-rust/pull/83))

## [0.6.4](https://github.com/sigstore/sigstore-rust/compare/sigstore-tsa-v0.6.3...sigstore-tsa-v0.6.4) - 2026-03-06

### Fixed

- nonce encoding to be minimal, use u64 explicitly ([#74](https://github.com/sigstore/sigstore-rust/pull/74))

### Other

- update rand requirement ([#64](https://github.com/sigstore/sigstore-rust/pull/64))

## [0.6.2](https://github.com/prefix-dev/sigstore-rust/compare/sigstore-tsa-v0.6.1...sigstore-tsa-v0.6.2) - 2026-02-04

### Other

- add native-tls feature, bump reqwest ([#51](https://github.com/prefix-dev/sigstore-rust/pull/51))

## [0.3.0](https://github.com/wolfv/sigstore-rust/compare/sigstore-tsa-v0.2.0...sigstore-tsa-v0.3.0) - 2025-11-28

### Other

- remove more types
- remove certifactePem
- improve sign / verify flow, add conda specific test
- more cleanup of functions

## [0.2.0](https://github.com/wolfv/sigstore-rust/compare/sigstore-tsa-v0.1.1...sigstore-tsa-v0.2.0) - 2025-11-27

### Other

- require trust root in constructor, remove more unused code, update readme
- remove duplicated types, add license and readme files

## [0.1.1](https://github.com/wolfv/sigstore-rust/compare/sigstore-tsa-v0.1.0...sigstore-tsa-v0.1.1) - 2025-11-27

### Other

- update Cargo.toml dependencies
