# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.18.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-sign-v0.17.0...sigstore-sign-v0.18.0) - 2026-12-03

### Other

- [**breaking**] type verify log IDs as LogKeyId and drop unused error variants ([#390](https://github.com/sigstore/sigstore-rust/pull/390))

## [0.17.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-sign-v0.16.0...sigstore-sign-v0.17.0) - 2026-11-22

### Fixed

- *(verify,sign)* lowercase error message prefixes ([#353](https://github.com/sigstore/sigstore-rust/pull/353))

## [0.16.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-sign-v0.15.1...sigstore-sign-v0.16.0) - 2026-11-09

### Added

- *(sign)* [**breaking**] support signing without a transparency log (GitHub private instance) ([#346](https://github.com/sigstore/sigstore-rust/pull/346))

## [0.15.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-sign-v0.14.0...sigstore-sign-v0.15.0) - 2026-10-13

### Added

- *(sign)* attestation subjects with any in-toto digest ([#268](https://github.com/sigstore/sigstore-rust/pull/268))

### Other

- Crypto agility ([#326](https://github.com/sigstore/sigstore-rust/pull/326))
- *(deps)* remove unused dependencies and features across workspace ([#329](https://github.com/sigstore/sigstore-rust/pull/329))
- [**breaking**] consistent function and feature names before 1.0 ([#319](https://github.com/sigstore/sigstore-rust/pull/319))
- [**breaking**] document every public item, enforce missing_docs ([#271](https://github.com/sigstore/sigstore-rust/pull/271))
- *(rekor)* [**breaking**] opaque request types ([#266](https://github.com/sigstore/sigstore-rust/pull/266))
- *(sign)* [**breaking**] structured signing errors ([#267](https://github.com/sigstore/sigstore-rust/pull/267))

## [0.14.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-sign-v0.13.0...sigstore-sign-v0.14.0) - 2026-09-29

### Fixed

- *(sign)* reject ALL and UNDEFINED service requirements it cannot meet ([#235](https://github.com/sigstore/sigstore-rust/pull/235))

### Other

- *(sign)* [**breaking**] TUF-backed signing contexts, authenticate() and explicit services ([#257](https://github.com/sigstore/sigstore-rust/pull/257))
- *(rekor,trust-root)* [**breaking**] typed Rekor client and extensible trust material ([#251](https://github.com/sigstore/sigstore-rust/pull/251))
- *(fulcio)* [**breaking**] typed responses, private requests and a client builder ([#248](https://github.com/sigstore/sigstore-rust/pull/248))
- *(types)* [**breaking**] 1.0 naming and conversion conventions ([#247](https://github.com/sigstore/sigstore-rust/pull/247))
- *(oidc)* [**breaking**] explicit identity provider configuration ([#243](https://github.com/sigstore/sigstore-rust/pull/243))
- *(tsa)* [**breaking**] keep the RFC 3161 ASN.1 model private ([#245](https://github.com/sigstore/sigstore-rust/pull/245))
- *(types)* [**breaking**] make wire types and enums extensible ([#236](https://github.com/sigstore/sigstore-rust/pull/236))
- *(rekor)* [**breaking**] remove built-in log URLs and fix stale docs ([#240](https://github.com/sigstore/sigstore-rust/pull/240))

## [0.13.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-sign-v0.12.0...sigstore-sign-v0.13.0) - 2026-09-23

### Fixed

- *(sign)* repair tests broken by independently merged #226/#227/#231 ([#234](https://github.com/sigstore/sigstore-rust/pull/234))
- *(sign)* [**breaking**] keep the configured instance when selecting a Rekor version ([#227](https://github.com/sigstore/sigstore-rust/pull/227))
- [**breaking**] restore fixes dropped from the pre-1.0 stack (#214–#219) ([#226](https://github.com/sigstore/sigstore-rust/pull/226))

## [0.12.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-sign-v0.11.0...sigstore-sign-v0.12.0) - 2026-09-23

### Added

- *(artifact)* [**breaking**] stream artifacts from sync and async readers ([#185](https://github.com/sigstore/sigstore-rust/pull/185))
- complete and harden Rekor v2 support ([#176](https://github.com/sigstore/sigstore-rust/pull/176))
- *(trust-root)* [**breaking**] make TUF bootstrap trust explicit ([#180](https://github.com/sigstore/sigstore-rust/pull/180))

### Fixed

- *(sign)* keep unbounded hashing and signing from starving the async executor (TOB-SIGSTORE-8) ([#183](https://github.com/sigstore/sigstore-rust/pull/183))
- *(types)* [**breaking**] make multi-signature DSSE envelopes unrepresentable (TOB-SIGSTORE-9) ([#170](https://github.com/sigstore/sigstore-rust/pull/170))
- *(verify)* [**breaking**] remove clock skew, and use `jiff` Timestamp in the interfaces ([#164](https://github.com/sigstore/sigstore-rust/pull/164))

### Other

- *(features)* [**breaking**] separate offline verification from HTTP clients ([#212](https://github.com/sigstore/sigstore-rust/pull/212))
- *(release)* repair API examples, licensing and trust bootstrap guidance ([#206](https://github.com/sigstore/sigstore-rust/pull/206))
- *(release)* tighten dependencies, MSRV and feature checks ([#202](https://github.com/sigstore/sigstore-rust/pull/202))
- *(types)* [**breaking**] deserialize semantic bundle values eagerly ([#196](https://github.com/sigstore/sigstore-rust/pull/196))
- *(artifact)* [**breaking**] make artifact digests typed ([#184](https://github.com/sigstore/sigstore-rust/pull/184))

## [0.10.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-sign-v0.9.0...sigstore-sign-v0.10.0) - 2026-06-29

### Added

- *(trust-root)* [**breaking**] support trusting custom Sigstore instances over TUF ([#136](https://github.com/sigstore/sigstore-rust/pull/136))

## [0.9.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-sign-v0.8.0...sigstore-sign-v0.9.0) - 2026-06-17

### Other

- bump dependencies ([#127](https://github.com/sigstore/sigstore-rust/pull/127))
- Require complete SigningConfig from tuf ([#117](https://github.com/sigstore/sigstore-rust/pull/117))
- Don't advertize unreliable parsing mechanism ([#118](https://github.com/sigstore/sigstore-rust/pull/118))
- Support dsse as hashedrekord ([#99](https://github.com/sigstore/sigstore-rust/pull/99))
- Include OIDC in signing config, use TUF in examples ([#102](https://github.com/sigstore/sigstore-rust/pull/102))

## [0.8.0](https://github.com/sigstore/sigstore-rust/compare/sigstore-sign-v0.7.0...sigstore-sign-v0.8.0) - 2026-05-21

### Other

- Replace direct chrono usage with jiff ([#90](https://github.com/sigstore/sigstore-rust/pull/90))

## [0.6.5](https://github.com/sigstore/sigstore-rust/compare/sigstore-sign-v0.6.4...sigstore-sign-v0.6.5) - 2026-04-19

### Other

- API for fetching / using the trust root ([#69](https://github.com/sigstore/sigstore-rust/pull/69))
- Avoid hashing the payload twice

## [0.6.3](https://github.com/prefix-dev/sigstore-rust/compare/sigstore-sign-v0.6.2...sigstore-sign-v0.6.3) - 2026-02-06

### Added

- add custom templates and automatic browser open for better interactive flow ([#48](https://github.com/prefix-dev/sigstore-rust/pull/48))

### Other

- support --in-toto ([#59](https://github.com/prefix-dev/sigstore-rust/pull/59))

## [0.6.2](https://github.com/prefix-dev/sigstore-rust/compare/sigstore-sign-v0.6.1...sigstore-sign-v0.6.2) - 2026-02-04

### Other

- add native-tls feature, bump reqwest ([#51](https://github.com/prefix-dev/sigstore-rust/pull/51))

## [0.6.1](https://github.com/prefix-dev/sigstore-rust/compare/sigstore-sign-v0.6.0...sigstore-sign-v0.6.1) - 2026-01-26

### Added

- use `ambient-id` to detect tokens in CI pipelines ([#36](https://github.com/prefix-dev/sigstore-rust/pull/36))

## [0.6.0](https://github.com/wolfv/sigstore-rust/compare/sigstore-sign-v0.5.0...sigstore-sign-v0.6.0) - 2025-12-08

### Other

- improve types and add interop test workflow ([#9](https://github.com/wolfv/sigstore-rust/pull/9))

## [0.5.0](https://github.com/wolfv/sigstore-rust/compare/sigstore-sign-v0.4.0...sigstore-sign-v0.5.0) - 2025-12-01

### Added

- Add SigningConfig support and V2 bundle fixes ([#6](https://github.com/wolfv/sigstore-rust/pull/6))

## [0.4.0](https://github.com/wolfv/sigstore-rust/compare/sigstore-sign-v0.3.0...sigstore-sign-v0.4.0) - 2025-11-28

### Other

- introduce new artifact api

## [0.3.0](https://github.com/wolfv/sigstore-rust/compare/sigstore-sign-v0.2.0...sigstore-sign-v0.3.0) - 2025-11-28

### Other

- remove more types
- encode more certificates properly
- remove certifactePem
- unify certificate encoding
- simplifications by only supporting v03 bundle creation
- improve sign / verify flow, add conda specific test
- more cleanup of functions

## [0.2.0](https://github.com/wolfv/sigstore-rust/compare/sigstore-sign-v0.1.1...sigstore-sign-v0.2.0) - 2025-11-27

### Other

- remove duplicated types, add license and readme files

## [0.1.1](https://github.com/wolfv/sigstore-rust/compare/sigstore-sign-v0.1.0...sigstore-sign-v0.1.1) - 2025-11-27

### Fixed

- fix publishing

### Other

- add new crates
