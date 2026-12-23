//! Transparency log verification
//!
//! This module handles verification of transparency log entries including
//! checkpoint verification and SET (Signed Entry Timestamp) verification.

use crate::error::{Error, Result};
use serde::Serialize;
use sigstore_crypto::Keyring;
use sigstore_trust_root::TrustedRoot;
use sigstore_types::bundle::InclusionProof;
use sigstore_types::{Bundle, KindVersion, Sha256Hash, SignatureBytes, TransparencyLogEntry};
use std::collections::HashMap;

/// Verify transparency log entries (checkpoints, Merkle inclusion proofs and SETs)
///
/// For every tlog entry this cryptographically verifies (via
/// [`verify_entry_inclusion`]):
/// - the Merkle inclusion proof of the entry's canonicalized body against
///   the proof's root hash (if an inclusion proof is present),
/// - the checkpoint signature with the entry's own trusted log key,
///   and for Rekor v1 that its root hash matches the proof's root hash,
/// - the inclusion promise (SET), if present.
///
/// It also validates the entry's integrated time against the certificate
/// validity window and the current time.
///
/// # Arguments
/// * `bundle` - The bundle containing transparency log entries
/// * `rekor_keys` - Trusted root for cryptographic verification
/// * `logs` - Trusted log origins (see [`RekorLogs`])
/// * `signing_times` - Verified signing times (see [`verify_checkpoint`])
/// * `not_before` - Certificate validity start time (Unix timestamp)
/// * `not_after` - Certificate validity end time (Unix timestamp)
pub fn verify_tlog_entries(
    bundle: &Bundle,
    rekor_keys: &Keyring,
    logs: &RekorLogs,
    signing_times: &[jiff::Timestamp],
    not_before: jiff::Timestamp,
    not_after: jiff::Timestamp,
) -> Result<Option<jiff::Timestamp>> {
    let mut integrated_time_result: Option<jiff::Timestamp> = None;

    for entry in &bundle.verification_material.tlog_entries {
        // Verify Merkle inclusion proof, checkpoint signature and SET
        verify_entry_inclusion(entry, rekor_keys, logs, signing_times)?;

        // Only a Rekor v1 SET authenticates integratedTime. An inclusion proof
        // authenticates the body, not this separate timestamp field.
        let is_rekor_v2 = entry.kind_version == KindVersion::HashedRekordV002;
        if !is_rekor_v2 && entry.inclusion_promise.is_some() {
            if let Some(time) = entry.integrated_time {
                validate_integrated_time(time, jiff::Timestamp::now(), not_before, not_after)?;
                integrated_time_result = Some(earliest(integrated_time_result, time));
            }
        }
    }

    Ok(integrated_time_result)
}

/// The earlier of an optional time and `time`: the earliest log integration
/// is the strongest proof of when the signature existed.
pub(crate) fn earliest(current: Option<jiff::Timestamp>, time: jiff::Timestamp) -> jiff::Timestamp {
    current.map_or(time, |current| current.min(time))
}

/// Validate an entry's integrated time: it must not be in the future and
/// must fall within the certificate validity window.
fn validate_integrated_time(
    time: jiff::Timestamp,
    now: jiff::Timestamp,
    not_before: jiff::Timestamp,
    not_after: jiff::Timestamp,
) -> Result<()> {
    validate_integrated_time_not_in_future(time, now)?;

    // Check that integrated time is within certificate validity period
    if time < not_before || time > not_after {
        return Err(Error::integrated_time_outside_certificate(
            time, not_before, not_after,
        ));
    }

    Ok(())
}

pub(crate) fn validate_integrated_time_not_in_future(
    time: jiff::Timestamp,
    now: jiff::Timestamp,
) -> Result<()> {
    if time > now {
        return Err(
            crate::error::TransparencyLogError::IntegratedTimeInFuture { time, now }.into(),
        );
    }
    Ok(())
}

/// Cryptographically verify the log-inclusion material of a single tlog entry.
///
/// This performs all per-entry transparency log crypto checks:
/// - If an inclusion proof is present:
///   - verifies the Merkle inclusion proof, i.e. that the leaf hash of the
///     entry's canonicalized body hashes up to the authenticated root, and
///   - verifies the checkpoint signature against the entry's own trusted log
///     key (see [`verify_checkpoint`]). Rekor v1 additionally requires its
///     duplicated proof root to match the checkpoint root.
/// - If an inclusion promise (SET) is present, verifies it against the
///   Rekor key for the entry's log ID (see [`verify_set`]).
///
/// Time-related checks (integrated time vs. certificate validity) are not
/// performed here; see [`verify_tlog_entries`].
pub fn verify_entry_inclusion(
    entry: &TransparencyLogEntry,
    rekor_keys: &Keyring,
    logs: &RekorLogs,
    signing_times: &[jiff::Timestamp],
) -> Result<()> {
    if let Some(ref inclusion_proof) = entry.inclusion_proof {
        verify_merkle_inclusion(entry, inclusion_proof)?;
        verify_checkpoint(entry, inclusion_proof, rekor_keys, logs, signing_times)?;
    }

    if entry.inclusion_promise.is_some() {
        verify_set(entry, rekor_keys)?;
    }

    Ok(())
}

/// Verify the Merkle inclusion proof of a tlog entry.
///
/// Computes the leaf hash of the entry's canonicalized body and verifies
/// that, combined with the proof hashes, it reproduces the expected root
/// hash. Rekor v2 takes the index, tree size, and root from the top-level entry
/// and signed checkpoint rather than unauthenticated duplicate proof fields.
/// The checkpoint signature check authenticates the selected root.
fn verify_merkle_inclusion(entry: &TransparencyLogEntry, proof: &InclusionProof) -> Result<()> {
    let (leaf_index, tree_size, root_hash) = if is_rekor_v2(entry) {
        let checkpoint = proof
            .checkpoint
            .checkpoint()
            .ok_or_else(|| Error::from(crate::error::TransparencyLogError::MissingCheckpoint))?;
        let leaf_index = entry.log_index.get();
        (leaf_index, checkpoint.tree_size(), *checkpoint.root_hash())
    } else {
        let leaf_index = proof.log_index.get();
        let tree_size = proof.tree_size;
        (leaf_index, tree_size, proof.root_hash)
    };

    let leaf_hash = sigstore_merkle::hash_leaf(entry.canonicalized_body.as_bytes());

    sigstore_merkle::verify_inclusion_proof(
        &leaf_hash,
        leaf_index,
        tree_size,
        &proof.hashes,
        &root_hash,
    )
    .map_err(|e| Error::inclusion_proof(format!("inclusion proof verification failed: {}", e)))
}

/// The trusted Rekor logs, by log ID, with the checkpoint origin each one
/// signs under.
pub(crate) struct RekorLogs {
    origins: HashMap<Sha256Hash, Option<String>>,
}

impl RekorLogs {
    pub(crate) fn new(trusted_root: &TrustedRoot) -> Result<Self> {
        let mut origins = HashMap::new();
        for log in &trusted_root.tlogs {
            let id = Sha256Hash::try_from(log.log_id.key_id.as_bytes())?;
            origins.insert(id, log_origin(&log.base_url));
        }
        Ok(Self { origins })
    }

    /// The expected checkpoint origin for this log ID.
    fn origin(&self, log_id: &Sha256Hash) -> Option<&str> {
        self.origins
            .get(log_id)
            .and_then(|origin| origin.as_deref())
    }
}

/// The origin a Rekor v2 log signs its checkpoints under: the host of its base
/// URL, which is what sigstore-go uses.
///
/// sigstore-go takes `url.Parse(BaseURL).Hostname()`, ignoring user info and
/// scheme. This crate additionally rejects user info and non-http(s) schemes
/// to require explicit HTTP log endpoints.
///
/// The URL must parse as an absolute `http` or `https` URL with a host and no
/// user info. Its port and path are ignored. Domain names are normalized by
/// URL parsing (lower case, IDNA to ASCII), and an IPv6 address is returned
/// without brackets. Returns `None` for anything else, which makes
/// checkpoint-to-log binding fail for a Rekor v2 entry of that log.
fn log_origin(base_url: &str) -> Option<String> {
    let url = url::Url::parse(base_url).ok()?;
    if !matches!(url.scheme(), "https" | "http")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    match url.host()? {
        url::Host::Domain(domain) => Some(domain.to_string()),
        url::Host::Ipv4(address) => Some(address.to_string()),
        url::Host::Ipv6(address) => Some(address.to_string()),
    }
}

/// Verify an entry's checkpoint and require that it was signed by the log the
/// entry names.
///
/// The checkpoint must carry a valid signature from the trusted key whose log
/// ID equals the entry's log ID. Signature lines from other keys, such as
/// witness cosignatures, are ignored; they are neither verified nor required.
/// For Rekor v2 the checkpoint origin, and the name on the log's signature
/// line, must also equal the origin of that log (the host of its base URL).
/// Rekor v1 origins carry a tree ID that the trusted root does not record, so
/// only the signing key is bound for them.
///
/// The log key's validity window must cover every verified signing time in
/// `signing_times`, so a retired log key cannot vouch for later signatures.
/// Without a verified time (possible only for managed keys) the window only
/// has to have started, because the signature may predate the key's retirement.
pub fn verify_checkpoint(
    entry: &TransparencyLogEntry,
    inclusion_proof: &InclusionProof,
    rekor_keys: &Keyring,
    logs: &RekorLogs,
    signing_times: &[jiff::Timestamp],
) -> Result<()> {
    let is_v2 = is_rekor_v2(entry);
    let checkpoint = inclusion_proof
        .checkpoint
        .checkpoint()
        .ok_or(crate::error::TransparencyLogError::MissingCheckpoint)?;

    // Rekor v1 requires internal consistency with its duplicate proof root.
    // Rekor v2 explicitly treats that field as unauthenticated and ignores it.
    let checkpoint_root_hash = checkpoint.root_hash();
    let proof_root_hash = &inclusion_proof.root_hash;

    if !is_v2 && checkpoint_root_hash.as_bytes() != proof_root_hash.as_bytes() {
        return Err(crate::error::TransparencyLogError::CheckpointRootMismatch {
            checkpoint_root: *checkpoint_root_hash,
            proof_root: *proof_root_hash,
        }
        .into());
    }

    let log_id = Sha256Hash::try_from(entry.log_id.key_id.as_bytes())
        .map_err(|e| Error::malformed_entry(format!("invalid Rekor log ID: {e}")))?;
    let key = rekor_keys
        .key(&log_id)
        .ok_or_else(|| Error::unknown_log(entry.log_id.key_id.clone()))?;
    let origin = if is_v2 {
        let origin = logs.origin(&log_id).ok_or_else(|| {
            Error::checkpoint(format!(
                "trusted root has no valid base URL for the entry's log {}",
                entry.log_id.key_id
            ))
        })?;
        if checkpoint.origin() != origin {
            return Err(Error::checkpoint(format!(
                "checkpoint origin {:?} does not match the entry's log {:?}",
                checkpoint.origin(),
                origin
            )));
        }
        Some(origin)
    } else {
        None
    };

    const KEY_HINT_LEN: usize = 4;
    let hint = &log_id.as_bytes()[..KEY_HINT_LEN];
    let message = checkpoint.signed_data();
    let signed_by_log = checkpoint.signatures().iter().any(|sig| {
        sig.key_id.as_bytes() == hint
            && origin.is_none_or(|origin| sig.name == origin)
            && key.verify(message, &sig.signature).is_ok()
    });
    if !signed_by_log {
        return Err(Error::checkpoint(format!(
            "checkpoint has no valid signature from the entry's log {}",
            entry.log_id.key_id
        )));
    }

    let not_valid_at = |time| crate::error::TransparencyLogError::LogKeyNotValidAt {
        log_id: entry.log_id.key_id.clone(),
        time,
    };
    if signing_times.is_empty() {
        let now = jiff::Timestamp::now();
        if rekor_keys.key_started_by(&log_id, now).is_none() {
            return Err(not_valid_at(now).into());
        }
    }
    for &time in signing_times {
        if rekor_keys.key_at(&log_id, time).is_none() {
            return Err(not_valid_at(time).into());
        }
    }
    Ok(())
}

fn is_rekor_v2(entry: &TransparencyLogEntry) -> bool {
    entry.kind_version == KindVersion::HashedRekordV002
}

#[derive(Serialize)]
struct RekorPayload {
    body: String,
    #[serde(rename = "integratedTime")]
    integrated_time: i64,
    #[serde(rename = "logIndex")]
    log_index: i64,
    #[serde(rename = "logID")]
    log_id: String,
}

/// Verify SET (Signed Entry Timestamp)
pub fn verify_set(entry: &TransparencyLogEntry, rekor_keys: &Keyring) -> Result<()> {
    let promise = entry
        .inclusion_promise
        .as_ref()
        .ok_or(crate::error::TransparencyLogError::MissingInclusionPromise)?;

    // Find the key for the log ID. When the entry carries an integrated
    // time, require the log key's validity window to cover it: an entry must
    // have been integrated while the log key was valid.
    let decoded_key_id = entry.log_id.key_id.as_bytes();
    let key_id = Sha256Hash::try_from(decoded_key_id)
        .map_err(|e| Error::malformed_entry(format!("invalid Rekor log ID: {e}")))?;
    let log_key = if let Some(integrated_ts) = entry.integrated_time {
        rekor_keys.key_at(&key_id, integrated_ts).ok_or_else(|| {
            if rekor_keys.key(&key_id).is_some() {
                crate::error::TransparencyLogError::LogKeyNotValidAt {
                    log_id: entry.log_id.key_id.clone(),
                    time: integrated_ts,
                }
                .into()
            } else {
                Error::unknown_log(entry.log_id.key_id.clone())
            }
        })?
    } else {
        let now = jiff::Timestamp::now();
        rekor_keys.key_started_by(&key_id, now).ok_or_else(|| {
            if rekor_keys.key(&key_id).is_some() {
                crate::error::TransparencyLogError::LogKeyNotValidAt {
                    log_id: entry.log_id.key_id.clone(),
                    time: now,
                }
                .into()
            } else {
                Error::unknown_log(entry.log_id.key_id.clone())
            }
        })?
    };

    // Construct the payload (base64-encoded body)
    let body = entry.canonicalized_body.to_base64();
    let log_index = entry.log_index.as_i64();

    // Log ID for payload must be hex encoded
    let log_id_hex = hex::encode(decoded_key_id);

    let payload = RekorPayload {
        body,
        // The SET payload is wire-format Rekor V1 JSON, where "absent" is
        // the proto3 default of 0.
        integrated_time: entry.integrated_time.map_or(0, |ts| ts.as_second()),
        log_index,
        log_id: log_id_hex,
    };

    let canonical_json = serde_json_canonicalizer::to_vec(&payload)
        .map_err(|e| Error::inclusion_promise(format!("Canonicalization failed: {}", e)))?;

    // Get signature bytes from signed timestamp
    let signature = SignatureBytes::new(promise.signed_entry_timestamp.as_bytes().to_vec());

    log_key
        .verify(&canonical_json, &signature)
        .map_err(|e| Error::inclusion_promise(format!("SET verification failed: {e}")))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(seconds: i64) -> jiff::Timestamp {
        jiff::Timestamp::from_second(seconds).unwrap()
    }

    const NOW: i64 = 1_700_000_000;

    #[test]
    fn test_integrated_time_in_future_rejected() {
        // Even one second in the future must be rejected.
        let err = validate_integrated_time(ts(NOW + 1), ts(NOW), ts(NOW - 600), ts(NOW + 600))
            .unwrap_err();
        assert!(matches!(
            err,
            Error::TransparencyLog(crate::error::TransparencyLogError::IntegratedTimeInFuture {
                time,
                now
            }) if time == ts(NOW + 1) && now == ts(NOW)
        ));
    }

    #[test]
    fn test_integrated_time_outside_certificate_is_typed() {
        let err = validate_integrated_time(ts(NOW - 601), ts(NOW), ts(NOW - 600), ts(NOW + 600))
            .unwrap_err();
        assert!(matches!(
            err,
            Error::TransparencyLog(
                crate::error::TransparencyLogError::IntegratedTimeOutsideCertificate {
                    time,
                    not_before,
                    not_after,
                }
            ) if time == ts(NOW - 601) && not_before == ts(NOW - 600) && not_after == ts(NOW + 600)
        ));
    }

    #[test]
    fn test_integrated_time_at_now_accepted() {
        assert!(validate_integrated_time(ts(NOW), ts(NOW), ts(NOW - 600), ts(NOW + 600)).is_ok());
    }

    mod checkpoint_verification {
        use super::*;
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        use sigstore_crypto::{KeyPair, VerificationKey};

        const KEY_HINT_LEN: usize = 4;
        const ORIGIN_A: &str = "log-a.example.com";
        const ORIGIN_B: &str = "log-b.example.com";
        const BODY: &[u8] = br#"{"apiVersion":"0.0.2","kind":"hashedrekord","spec":{}}"#;

        struct Log {
            key: KeyPair,
            id: Sha256Hash,
            origin: &'static str,
        }

        impl Log {
            fn new(origin: &'static str) -> Self {
                Self {
                    key: KeyPair::generate_ecdsa_p256().unwrap(),
                    id: sigstore_crypto::sha256(origin.as_bytes()),
                    origin,
                }
            }

            /// A signature line for `note` under `name` with this log's key.
            fn sign(&self, name: &str, note: &str) -> String {
                let mut sig = self.id.as_bytes()[..KEY_HINT_LEN].to_vec();
                sig.extend_from_slice(self.key.sign(note.as_bytes()).unwrap().as_bytes());
                // Signed-note signature lines start with an em dash.
                format!("\u{2014} {name} {}\n", STANDARD.encode(sig))
            }
        }

        struct Fixture {
            log_a: Log,
            log_b: Log,
            keyring: Keyring,
            rekor_logs: RekorLogs,
        }

        impl Fixture {
            fn new() -> Self {
                let log_a = Log::new(ORIGIN_A);
                let log_b = Log::new(ORIGIN_B);
                let mut keyring = Keyring::new();
                let mut origins = HashMap::new();
                for log in [&log_a, &log_b] {
                    let key =
                        VerificationKey::from_spki(&log.key.public_key_der().unwrap()).unwrap();
                    keyring.add_key(log.id, key);
                    origins.insert(log.id, Some(log.origin.to_string()));
                }
                Self {
                    log_a,
                    log_b,
                    keyring,
                    rekor_logs: RekorLogs { origins },
                }
            }

            /// The checkpoint note body for a one-leaf tree holding `BODY`.
            fn note(origin: &str) -> String {
                let root = sigstore_merkle::hash_leaf(BODY);
                format!("{origin}\n1\n{}\n", STANDARD.encode(root.as_bytes()))
            }

            /// A Rekor v2 entry naming `log_id`, with `checkpoint` as its
            /// signed note.
            fn entry(log_id: &Sha256Hash, checkpoint: &str) -> TransparencyLogEntry {
                let root = sigstore_merkle::hash_leaf(BODY);
                serde_json::from_value(serde_json::json!({
                    "logIndex": "0",
                    "logId": {"keyId": STANDARD.encode(log_id.as_bytes())},
                    "kindVersion": {"kind": "hashedrekord", "version": "0.0.2"},
                    "canonicalizedBody": STANDARD.encode(BODY),
                    "inclusionProof": {
                        "logIndex": "0",
                        "rootHash": STANDARD.encode(root.as_bytes()),
                        "treeSize": "1",
                        "hashes": [],
                        "checkpoint": {"envelope": checkpoint},
                    },
                }))
                .unwrap()
            }

            fn verify(&self, entry: &TransparencyLogEntry) -> Result<()> {
                verify_entry_inclusion(entry, &self.keyring, &self.rekor_logs, &[])
            }
        }

        fn checkpoint(note: &str, lines: &[String]) -> String {
            format!("{note}\n{}", lines.concat())
        }

        fn assert_checkpoint_error(result: Result<()>, expected: &str) {
            match result {
                Err(Error::TransparencyLog(crate::error::TransparencyLogError::Checkpoint(m)))
                    if m.contains(expected) => {}
                other => panic!("expected checkpoint error containing {expected:?}, got {other:?}"),
            }
        }

        #[test]
        fn test_own_log_signature_is_accepted() {
            let fixture = Fixture::new();
            let note = Fixture::note(ORIGIN_A);
            let entry = Fixture::entry(
                &fixture.log_a.id,
                &checkpoint(&note, &[fixture.log_a.sign(ORIGIN_A, &note)]),
            );
            fixture.verify(&entry).unwrap();
        }

        #[test]
        fn test_witness_and_other_log_lines_are_ignored_when_the_log_signed() {
            let fixture = Fixture::new();
            let note = Fixture::note(ORIGIN_A);
            let witness = Log::new("witness.example.org");
            let checkpoint = checkpoint(
                &note,
                &[
                    witness.sign(witness.origin, &note),
                    fixture.log_b.sign(ORIGIN_B, &note),
                    fixture.log_a.sign(ORIGIN_A, &note),
                ],
            );
            let entry = Fixture::entry(&fixture.log_a.id, &checkpoint);
            fixture.verify(&entry).unwrap();
        }

        #[test]
        fn test_checkpoint_from_another_trusted_log_is_rejected() {
            let fixture = Fixture::new();
            let note = Fixture::note(ORIGIN_A);
            let entry = Fixture::entry(
                &fixture.log_a.id,
                &checkpoint(&note, &[fixture.log_b.sign(ORIGIN_A, &note)]),
            );
            assert_checkpoint_error(
                fixture.verify(&entry),
                "checkpoint has no valid signature from the entry's log",
            );
        }

        #[test]
        fn test_checkpoint_origin_must_be_the_entry_logs() {
            let fixture = Fixture::new();
            let note = Fixture::note(ORIGIN_B);
            let entry = Fixture::entry(
                &fixture.log_a.id,
                &checkpoint(&note, &[fixture.log_a.sign(ORIGIN_B, &note)]),
            );
            assert_checkpoint_error(
                fixture.verify(&entry),
                "checkpoint origin \"log-b.example.com\" does not match the entry's log \"log-a.example.com\"",
            );
        }

        #[test]
        fn test_log_signature_line_must_carry_the_log_origin() {
            let fixture = Fixture::new();
            let note = Fixture::note(ORIGIN_A);
            let entry = Fixture::entry(
                &fixture.log_a.id,
                &checkpoint(&note, &[fixture.log_a.sign("someone-else.example", &note)]),
            );
            assert_checkpoint_error(
                fixture.verify(&entry),
                "checkpoint has no valid signature from the entry's log",
            );
        }

        #[test]
        fn test_rekor_v1_binding_covers_the_key_but_not_the_origin() {
            // Rekor v1 origins carry a tree ID that the trusted root does not
            // record, so for v1 entries only the signing key is bound: a
            // checkpoint from A's key under another origin is accepted, while
            // B's key is still rejected.
            let fixture = Fixture::new();
            let v1 = |checkpoint: &str| {
                let mut entry = Fixture::entry(&fixture.log_a.id, checkpoint);
                entry.kind_version = sigstore_types::KindVersion::HashedRekordV001;
                entry
            };
            let note = Fixture::note("other-origin.example.com - 42");
            let entry = v1(&checkpoint(
                &note,
                &[fixture.log_a.sign("other-origin.example.com", &note)],
            ));
            fixture.verify(&entry).unwrap();
            let entry = v1(&checkpoint(&note, &[fixture.log_b.sign(ORIGIN_B, &note)]));
            assert_checkpoint_error(
                fixture.verify(&entry),
                "checkpoint has no valid signature from the entry's log",
            );
        }

        #[test]
        fn test_entry_naming_an_untrusted_log_is_rejected() {
            let fixture = Fixture::new();
            let note = Fixture::note(ORIGIN_A);
            let unknown = sigstore_crypto::sha256(b"unknown");
            let entry = Fixture::entry(
                &unknown,
                &checkpoint(&note, &[fixture.log_a.sign(ORIGIN_A, &note)]),
            );
            assert!(matches!(
                fixture.verify(&entry),
                Err(Error::TransparencyLog(
                    crate::error::TransparencyLogError::UnknownLog { .. }
                ))
            ));
        }
    }

    #[test]
    fn test_log_origin_is_the_base_url_host() {
        for (url, origin) in [
            (
                "https://log2025-1.rekor.sigstore.dev",
                Some("log2025-1.rekor.sigstore.dev"),
            ),
            (
                "https://log2025-alpha3.rekor.sigstage.dev/",
                Some("log2025-alpha3.rekor.sigstage.dev"),
            ),
            // Port, path, query and fragment are ignored; case is normalized.
            (
                "https://Example.COM:8443/path?q#fragment",
                Some("example.com"),
            ),
            ("http://log.example", Some("log.example")),
            ("https://[2001:db8::1]:443/", Some("2001:db8::1")),
            ("https://192.0.2.1", Some("192.0.2.1")),
            ("https://bücher.example", Some("xn--bcher-kva.example")),
            // Not an absolute http(s) URL with a host and without user info.
            ("https://user@host.example", None),
            ("https://user:pass@host.example", None),
            ("host.example/api", None),
            ("not a valid URL", None),
            ("https://", None),
            ("file:///etc/passwd", None),
            ("ftp://host.example", None),
            ("", None),
        ] {
            assert_eq!(log_origin(url).as_deref(), origin, "{url:?}");
        }
    }

    #[test]
    fn test_verify_set_distinguishes_unknown_log_from_invalid_key_window() {
        use sigstore_crypto::{KeyPair, SigningScheme, VerificationKey};
        use sigstore_types::{
            CanonicalizedBody, InclusionPromise, LogId, LogIndex, LogKeyId, SignedTimestamp,
            TimeRange,
        };

        let key_pair = KeyPair::generate_ecdsa_p256().unwrap();
        let pub_der = key_pair.public_key_der().unwrap();
        let vk = VerificationKey::from_der(&pub_der, SigningScheme::EcdsaP256Sha256).unwrap();

        let known_id = Sha256Hash::new([0x11; 32]);
        let future_id = Sha256Hash::new([0x12; 32]);
        let unknown_id = Sha256Hash::new([0x22; 32]);

        let mut keyring = Keyring::new();
        keyring.add_key_with_validity(
            known_id,
            vk.clone(),
            Some(TimeRange {
                start: ts(NOW - 100),
                end: Some(ts(NOW + 100)),
            }),
        );
        keyring.add_key_with_validity(
            future_id,
            vk,
            Some(TimeRange {
                start: ts(4_000_000_000),
                end: None,
            }),
        );

        let make_entry = |id: Sha256Hash, integrated_time: Option<jiff::Timestamp>| {
            let entry = TransparencyLogEntry::new(
                LogIndex::new(1).unwrap(),
                LogId::new(LogKeyId::new(id.as_bytes().to_vec())),
                KindVersion::HashedRekordV001,
                CanonicalizedBody::new(b"{}".to_vec()),
            )
            .with_inclusion_promise(InclusionPromise::new(SignedTimestamp::new(vec![0u8; 64])));
            match integrated_time {
                Some(t) => entry.with_integrated_time(t),
                None => entry,
            }
        };

        // Unknown log ID with an integrated_time must report UnknownLog, not LogKeyNotValidAt.
        let unknown_entry = make_entry(unknown_id, Some(ts(NOW)));
        let err = verify_set(&unknown_entry, &keyring).unwrap_err();
        assert!(
            matches!(
                err,
                Error::TransparencyLog(crate::error::TransparencyLogError::UnknownLog { .. })
            ),
            "expected UnknownLog, got {err:?}"
        );

        // Known log ID outside its validity window must report LogKeyNotValidAt.
        let outside_entry = make_entry(known_id, Some(ts(NOW + 200)));
        let err = verify_set(&outside_entry, &keyring).unwrap_err();
        assert!(
            matches!(
                err,
                Error::TransparencyLog(crate::error::TransparencyLogError::LogKeyNotValidAt {
                    time,
                    ..
                }) if time == ts(NOW + 200)
            ),
            "expected LogKeyNotValidAt, got {err:?}"
        );

        // Unknown log ID without an integrated_time reports UnknownLog.
        let unknown_no_time = make_entry(unknown_id, None);
        let err = verify_set(&unknown_no_time, &keyring).unwrap_err();
        assert!(
            matches!(
                err,
                Error::TransparencyLog(crate::error::TransparencyLogError::UnknownLog { .. })
            ),
            "expected UnknownLog, got {err:?}"
        );

        // Known log ID whose validity window has not started yet reports LogKeyNotValidAt.
        let future_no_time = make_entry(future_id, None);
        let err = verify_set(&future_no_time, &keyring).unwrap_err();
        assert!(
            matches!(
                err,
                Error::TransparencyLog(crate::error::TransparencyLogError::LogKeyNotValidAt { .. })
            ),
            "expected LogKeyNotValidAt, got {err:?}"
        );
    }

    #[test]
    fn test_verify_checkpoint_empty_returns_missing_checkpoint() {
        use sigstore_types::{
            bundle::CheckpointData, CanonicalizedBody, LogId, LogIndex, LogKeyId,
        };

        let proof = InclusionProof::new(
            LogIndex::new(0).unwrap(),
            Sha256Hash::new([0u8; 32]),
            1,
            Vec::new(),
            CheckpointData::new("").unwrap(),
        );
        let keyring = Keyring::new();
        let logs = RekorLogs {
            origins: HashMap::new(),
        };
        for kind_version in [KindVersion::HashedRekordV001, KindVersion::HashedRekordV002] {
            let entry = TransparencyLogEntry::new(
                LogIndex::new(0).unwrap(),
                LogId::new(LogKeyId::new(vec![0u8; 32])),
                kind_version,
                CanonicalizedBody::new(b"{}".to_vec()),
            );
            let err = verify_checkpoint(&entry, &proof, &keyring, &logs, &[])
                .expect_err("empty checkpoint must fail");
            assert!(
                matches!(
                    err,
                    Error::TransparencyLog(crate::error::TransparencyLogError::MissingCheckpoint)
                ),
                "expected MissingCheckpoint ({kind_version:?}), got {err:?}"
            );
        }
    }

    #[test]
    fn test_verify_checkpoint_root_mismatch_is_typed() {
        use sigstore_crypto::KeyPair;
        use sigstore_types::{
            bundle::CheckpointData, CanonicalizedBody, LogId, LogIndex, LogKeyId,
        };

        let kp = KeyPair::generate_ecdsa_p256().unwrap();
        let checkpoint_root = Sha256Hash::new([0xaa; 32]);
        let proof_root = Sha256Hash::new([0xbb; 32]);
        let note_body = format!(
            "rekor.sigstore.dev - 1\n1\n{}\n",
            checkpoint_root.to_base64()
        );
        let sig = kp.sign(note_body.as_bytes()).unwrap();
        let mut sig_line = vec![0u8; 4];
        sig_line.extend_from_slice(sig.as_bytes());
        use base64::Engine as _;
        let envelope = format!(
            "{note_body}\n\u{2014} rekor.sigstore.dev {}\n",
            base64::engine::general_purpose::STANDARD.encode(sig_line)
        );
        let proof = InclusionProof::new(
            LogIndex::new(0).unwrap(),
            proof_root,
            1,
            Vec::new(),
            CheckpointData::new(envelope).unwrap(),
        );
        let entry = TransparencyLogEntry::new(
            LogIndex::new(0).unwrap(),
            LogId::new(LogKeyId::new(vec![0u8; 32])),
            KindVersion::HashedRekordV001,
            CanonicalizedBody::new(b"{}".to_vec()),
        );
        let keyring = Keyring::new();
        let logs = RekorLogs {
            origins: HashMap::new(),
        };
        let err = verify_checkpoint(&entry, &proof, &keyring, &logs, &[])
            .expect_err("mismatched root must fail");
        assert!(
            matches!(
                err,
                Error::TransparencyLog(
                    crate::error::TransparencyLogError::CheckpointRootMismatch {
                        checkpoint_root: c,
                        proof_root: p,
                    }
                ) if c == checkpoint_root && p == proof_root
            ),
            "expected CheckpointRootMismatch, got {err:?}"
        );
    }
}
