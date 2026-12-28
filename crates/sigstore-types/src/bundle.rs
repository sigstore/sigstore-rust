//! Sigstore bundle format types
//!
//! The bundle is the core artifact produced by signing and consumed by verification.
//! It contains the signature, verification material (certificate or public key),
//! and transparency log entries.

use crate::checkpoint::Checkpoint;
use crate::dsse::DsseEnvelope;
use crate::encoding::{
    string_timestamp_opt, string_u64, CanonicalizedBody, DerCertificate, DigestBytes, LogIndex,
    LogKeyId, Sha256Hash, SignatureBytes, SignedTimestamp, TimestampToken,
};
use crate::error::{Error, Result};
use crate::hash::HashAlgorithm;
use serde::{Deserialize, Deserializer, Serialize};
use std::str::FromStr;

/// Deserialize a field that may be null as the default value
fn deserialize_null_as_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

/// Sigstore bundle media types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MediaType {
    /// Bundle format version 0.1
    Bundle0_1,
    /// Bundle format version 0.2
    Bundle0_2,
    /// Bundle format version 0.3
    Bundle0_3,
}

impl MediaType {
    /// Get the media type string
    pub fn as_str(&self) -> &'static str {
        match self {
            MediaType::Bundle0_1 => "application/vnd.dev.sigstore.bundle+json;version=0.1",
            MediaType::Bundle0_2 => "application/vnd.dev.sigstore.bundle+json;version=0.2",
            MediaType::Bundle0_3 => "application/vnd.dev.sigstore.bundle.v0.3+json",
        }
    }
}

impl AsRef<str> for MediaType {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl std::fmt::Display for MediaType {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Serialize for MediaType {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for MediaType {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_str(&value).map_err(serde::de::Error::custom)
    }
}

impl FromStr for MediaType {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "application/vnd.dev.sigstore.bundle+json;version=0.1" => Ok(MediaType::Bundle0_1),
            "application/vnd.dev.sigstore.bundle+json;version=0.2" => Ok(MediaType::Bundle0_2),
            "application/vnd.dev.sigstore.bundle.v0.3+json" => Ok(MediaType::Bundle0_3),
            // Also accept alternative v0.3 format
            "application/vnd.dev.sigstore.bundle+json;version=0.3" => Ok(MediaType::Bundle0_3),
            _ => Err(Error::InvalidMediaType(s.to_string())),
        }
    }
}

/// The main Sigstore bundle structure
///
/// Deserialization requires exactly one of `messageSignature` and
/// `dsseEnvelope`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Bundle {
    /// Media type identifying the bundle version
    pub media_type: MediaType,
    /// Verification material (certificate chain or public key)
    pub verification_material: VerificationMaterial,
    /// The content being signed (message signature or DSSE envelope)
    #[serde(flatten)]
    pub content: SignatureContent,
}

impl Bundle {
    /// Create a bundle from its parts.
    pub fn new(
        media_type: MediaType,
        verification_material: VerificationMaterial,
        content: SignatureContent,
    ) -> Self {
        Self {
            media_type,
            verification_material,
            content,
        }
    }

    /// Parse a bundle from JSON, preserving raw DSSE envelope for hash verification
    pub fn from_json(json: &str) -> Result<Self> {
        serde_json::from_str(json).map_err(Error::Json)
    }

    /// Serialize the bundle to canonical JSON ([RFC 8785], JCS): object keys
    /// sorted, no whitespace, and numbers and strings in one fixed form.
    ///
    /// The output does not depend on how this crate declares its types, so a
    /// bundle can be stored where its bytes must be reproducible, for example
    /// under a content hash. The signature covers the DSSE payload or the
    /// artifact, not the bundle JSON, so a re-encoded bundle verifies the
    /// same.
    ///
    /// [RFC 8785]: https://www.rfc-editor.org/rfc/rfc8785
    pub fn to_json(&self) -> Result<String> {
        serde_json_canonicalizer::to_string(self).map_err(Error::Json)
    }

    /// Serialize the bundle to pretty-printed JSON, for people to read. Keys
    /// follow the struct field order; use [`Bundle::to_json`] for stable bytes.
    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(Error::Json)
    }

    /// The bundle's media type, which identifies its format version
    pub fn media_type(&self) -> MediaType {
        self.media_type
    }

    /// Get the signing certificate if present
    pub fn signing_certificate(&self) -> Option<&DerCertificate> {
        match &self.verification_material.content {
            VerificationMaterialContent::Certificate(cert) => Some(&cert.raw_bytes),
            VerificationMaterialContent::X509CertificateChain { certificates } => {
                certificates.first().map(|c| &c.raw_bytes)
            }
            VerificationMaterialContent::PublicKey(_) => None,
        }
    }

    /// Check if the bundle has an inclusion proof
    pub fn has_inclusion_proof(&self) -> bool {
        self.verification_material
            .tlog_entries
            .iter()
            .any(|e| e.inclusion_proof.is_some())
    }

    /// Check if the bundle has an inclusion promise (SET)
    pub fn has_inclusion_promise(&self) -> bool {
        self.verification_material
            .tlog_entries
            .iter()
            .any(|e| e.inclusion_promise.is_some())
    }
}

/// The signature content (either a message signature or DSSE envelope)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum SignatureContent {
    /// A simple message signature
    MessageSignature(MessageSignature),
    /// A DSSE envelope
    DsseEnvelope(DsseEnvelope),
}

/// A simple message signature
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct MessageSignature {
    /// Message digest (optional, for detached signatures)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_digest: Option<MessageDigest>,
    /// The signature bytes
    pub signature: SignatureBytes,
}

impl MessageSignature {
    /// Create a message signature without a message digest.
    pub fn new(signature: SignatureBytes) -> Self {
        Self {
            message_digest: None,
            signature,
        }
    }

    /// Attach the digest of the signed message.
    pub fn with_message_digest(mut self, message_digest: MessageDigest) -> Self {
        self.message_digest = Some(message_digest);
        self
    }
}

/// Message digest with algorithm
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct MessageDigest {
    /// Hash algorithm
    pub algorithm: HashAlgorithm,
    /// Digest bytes
    pub digest: DigestBytes,
}

impl MessageDigest {
    /// Create a message digest.
    pub fn new(algorithm: HashAlgorithm, digest: DigestBytes) -> Self {
        Self { algorithm, digest }
    }
}

/// Verification material containing certificate/key and log entries
///
/// Deserialization requires exactly one of the certificate, certificate chain
/// and public key fields.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct VerificationMaterial {
    /// Certificate, certificate chain, or public key
    #[serde(flatten)]
    pub content: VerificationMaterialContent,
    /// Transparency log entries
    pub tlog_entries: Vec<TransparencyLogEntry>,
    /// RFC 3161 timestamp verification data
    pub timestamp_verification_data: TimestampVerificationData,
}

impl VerificationMaterial {
    /// Create verification material without log entries or timestamps.
    pub fn new(content: VerificationMaterialContent) -> Self {
        Self {
            content,
            tlog_entries: Vec::new(),
            timestamp_verification_data: TimestampVerificationData::default(),
        }
    }

    /// Set the transparency log entries.
    pub fn with_tlog_entries(mut self, tlog_entries: Vec<TransparencyLogEntry>) -> Self {
        self.tlog_entries = tlog_entries;
        self
    }

    /// Set the RFC 3161 timestamp verification data.
    pub fn with_timestamp_verification_data(
        mut self,
        timestamp_verification_data: TimestampVerificationData,
    ) -> Self {
        self.timestamp_verification_data = timestamp_verification_data;
        self
    }
}

/// The verification material content type
///
/// The field name in JSON determines which variant is used:
/// - "certificate" -> Certificate variant (v0.3 format)
/// - "x509CertificateChain" -> X509CertificateChain variant (v0.1/v0.2 format)
/// - "publicKey" -> PublicKey variant
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum VerificationMaterialContent {
    /// Single certificate (v0.3 format)
    Certificate(CertificateContent),
    /// Certificate chain (v0.1/v0.2 format)
    X509CertificateChain {
        /// Chain of certificates
        certificates: Vec<X509Certificate>,
    },
    /// Public key identified by a hint; the key itself is supplied out of band
    PublicKey(PublicKeyIdentifier),
}

/// Identifies the public key a bundle was signed with.
///
/// The hint is not authenticated: verifiers must use a key supplied out of
/// band and treat the hint only as a lookup aid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PublicKeyIdentifier {
    /// Public key hint
    #[serde(default)]
    pub hint: String,
}

impl PublicKeyIdentifier {
    /// Create a public key identifier from a hint.
    pub fn new(hint: impl Into<String>) -> Self {
        Self { hint: hint.into() }
    }
}

/// Certificate content for v0.3 bundles
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CertificateContent {
    /// DER-encoded certificate
    pub raw_bytes: DerCertificate,
}

impl CertificateContent {
    /// Wrap a DER-encoded certificate.
    pub fn new(raw_bytes: DerCertificate) -> Self {
        Self { raw_bytes }
    }
}

/// X.509 certificate in the chain
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct X509Certificate {
    /// DER-encoded certificate
    pub raw_bytes: DerCertificate,
}

impl X509Certificate {
    /// Wrap a DER-encoded certificate.
    pub fn new(raw_bytes: DerCertificate) -> Self {
        Self { raw_bytes }
    }
}

/// A transparency log entry
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct TransparencyLogEntry {
    /// Log index. May be omitted by cosign v3 (defaults to 0 per proto3 semantics).
    #[serde(default)]
    pub log_index: LogIndex,
    /// Log ID
    pub log_id: LogId,
    /// Kind and version of the entry
    pub kind_version: KindVersion,
    /// Integrated time. `None` for Rekor V2 entries, which omit the field
    /// (or set it to 0, indistinguishable from absent per proto3) and use
    /// RFC 3161 timestamps instead.
    #[serde(
        default,
        with = "string_timestamp_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub integrated_time: Option<jiff::Timestamp>,
    /// Inclusion promise (Signed Entry Timestamp)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inclusion_promise: Option<InclusionPromise>,
    /// Inclusion proof
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inclusion_proof: Option<InclusionProof>,
    /// Canonicalized body
    pub canonicalized_body: CanonicalizedBody,
}

impl TransparencyLogEntry {
    /// Create a log entry without an integrated time, promise or proof.
    pub fn new(
        log_index: LogIndex,
        log_id: LogId,
        kind_version: KindVersion,
        canonicalized_body: CanonicalizedBody,
    ) -> Self {
        Self {
            log_index,
            log_id,
            kind_version,
            integrated_time: None,
            inclusion_promise: None,
            inclusion_proof: None,
            canonicalized_body,
        }
    }

    /// Set the integrated time.
    pub fn with_integrated_time(mut self, integrated_time: jiff::Timestamp) -> Self {
        self.integrated_time = Some(integrated_time);
        self
    }

    /// Set the inclusion promise (Signed Entry Timestamp).
    pub fn with_inclusion_promise(mut self, inclusion_promise: InclusionPromise) -> Self {
        self.inclusion_promise = Some(inclusion_promise);
        self
    }

    /// Set the inclusion proof.
    pub fn with_inclusion_proof(mut self, inclusion_proof: InclusionProof) -> Self {
        self.inclusion_proof = Some(inclusion_proof);
        self
    }
}

/// Log identifier
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct LogId {
    /// Key ID (base64 encoded SHA-256 of public key)
    pub key_id: LogKeyId,
}

impl LogId {
    /// Create a log identifier from the log's key ID.
    pub fn new(key_id: LogKeyId) -> Self {
        Self { key_id }
    }
}

/// Supported Rekor entry format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KindVersion {
    /// `hashedrekord` 0.0.1 (Rekor v1)
    HashedRekordV001,
    /// `hashedrekord` 0.0.2 (Rekor v2)
    HashedRekordV002,
    /// `dsse` 0.0.1 (Rekor v1)
    DsseV001,
    /// `intoto` 0.0.2 (Rekor v1)
    IntotoV002,
}

impl KindVersion {
    /// The entry kind, as in the bundle's `kindVersion.kind`.
    pub fn kind(self) -> &'static str {
        match self {
            Self::HashedRekordV001 | Self::HashedRekordV002 => "hashedrekord",
            Self::DsseV001 => "dsse",
            Self::IntotoV002 => "intoto",
        }
    }

    /// The entry version, as in the bundle's `kindVersion.version`.
    pub fn version(self) -> &'static str {
        match self {
            Self::HashedRekordV001 | Self::DsseV001 => "0.0.1",
            Self::HashedRekordV002 | Self::IntotoV002 => "0.0.2",
        }
    }
}

impl Serialize for KindVersion {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("KindVersion", 2)?;
        state.serialize_field("kind", self.kind())?;
        state.serialize_field("version", self.version())?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for KindVersion {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct WireKindVersion {
            kind: String,
            version: String,
        }

        let value = WireKindVersion::deserialize(deserializer)?;
        match (value.kind.as_str(), value.version.as_str()) {
            ("hashedrekord", "0.0.1") => Ok(Self::HashedRekordV001),
            ("hashedrekord", "0.0.2") => Ok(Self::HashedRekordV002),
            ("dsse", "0.0.1") => Ok(Self::DsseV001),
            ("intoto", "0.0.2") => Ok(Self::IntotoV002),
            _ => Err(serde::de::Error::custom(format!(
                "unsupported Rekor entry format: {}/{}",
                value.kind, value.version
            ))),
        }
    }
}

/// Inclusion promise (Signed Entry Timestamp)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct InclusionPromise {
    /// Signed entry timestamp
    pub signed_entry_timestamp: SignedTimestamp,
}

impl InclusionPromise {
    /// Create an inclusion promise from a Signed Entry Timestamp.
    pub fn new(signed_entry_timestamp: SignedTimestamp) -> Self {
        Self {
            signed_entry_timestamp,
        }
    }
}

/// Inclusion proof in the Merkle tree
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct InclusionProof {
    /// Index of the entry in the log. May be omitted by cosign v3.
    #[serde(default)]
    pub log_index: LogIndex,
    /// Root hash of the tree
    pub root_hash: Sha256Hash,
    /// Tree size at time of proof
    #[serde(with = "string_u64")]
    pub tree_size: u64,
    /// Hashes in the inclusion proof path. May be empty for single-entry trees.
    #[serde(default, with = "sha256_hash_vec")]
    pub hashes: Vec<Sha256Hash>,
    /// Checkpoint (signed tree head) - optional
    #[serde(default, skip_serializing_if = "CheckpointData::is_empty")]
    pub checkpoint: CheckpointData,
}

impl InclusionProof {
    /// Create an inclusion proof.
    pub fn new(
        log_index: LogIndex,
        root_hash: Sha256Hash,
        tree_size: u64,
        hashes: Vec<Sha256Hash>,
        checkpoint: CheckpointData,
    ) -> Self {
        Self {
            log_index,
            root_hash,
            tree_size,
            hashes,
            checkpoint,
        }
    }
}

/// Serde helper for `Vec<Sha256Hash>`
mod sha256_hash_vec {
    use super::Sha256Hash;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(hashes: &[Sha256Hash], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        // Sha256Hash already implements Serialize (as base64)
        hashes.serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<Sha256Hash>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Vec::<Sha256Hash>::deserialize(deserializer)
    }
}

/// A checkpoint parsed at the bundle deserialization boundary.
///
/// The original envelope is retained because checkpoint signatures cover its
/// exact bytes; consumers use the parsed representation for semantic fields.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CheckpointData {
    envelope: String,
    checkpoint: Option<Checkpoint>,
}

impl CheckpointData {
    /// Parse a checkpoint note. An empty envelope means no checkpoint.
    pub fn new(envelope: impl Into<String>) -> Result<Self> {
        let envelope = envelope.into();
        let checkpoint = if envelope.is_empty() {
            None
        } else {
            Some(Checkpoint::from_text(&envelope)?)
        };
        Ok(Self {
            envelope,
            checkpoint,
        })
    }

    /// The checkpoint note as it appears in the bundle.
    pub fn envelope(&self) -> &str {
        &self.envelope
    }

    /// The parsed checkpoint, if the envelope is not empty.
    pub fn checkpoint(&self) -> Option<&Checkpoint> {
        self.checkpoint.as_ref()
    }

    /// Whether the bundle carries no checkpoint.
    pub fn is_empty(&self) -> bool {
        self.checkpoint.is_none()
    }
}

impl Serialize for CheckpointData {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("CheckpointData", 1)?;
        state.serialize_field("envelope", &self.envelope)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for CheckpointData {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct WireCheckpointData {
            #[serde(default)]
            envelope: String,
        }

        let wire = WireCheckpointData::deserialize(deserializer)?;
        Self::new(wire.envelope).map_err(serde::de::Error::custom)
    }
}

/// RFC 3161 timestamp verification data
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct TimestampVerificationData {
    /// RFC 3161 signed timestamps
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rfc3161_timestamps: Vec<Rfc3161Timestamp>,
}

impl TimestampVerificationData {
    /// Create timestamp verification data from RFC 3161 timestamps.
    pub fn new(rfc3161_timestamps: Vec<Rfc3161Timestamp>) -> Self {
        Self { rfc3161_timestamps }
    }
}

/// An RFC 3161 timestamp
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Rfc3161Timestamp {
    /// Signed timestamp data (DER-encoded)
    pub signed_timestamp: TimestampToken,
}

impl Rfc3161Timestamp {
    /// Wrap a DER-encoded RFC 3161 timestamp token.
    pub fn new(signed_timestamp: TimestampToken) -> Self {
        Self { signed_timestamp }
    }
}

/// Default media type for bundles that don't specify one (pre-v0.1 format)
fn default_media_type() -> MediaType {
    MediaType::Bundle0_1
}

/// Take the one field of a protobuf `oneof` that is set.
///
/// Flattening an externally tagged enum instead would silently use the first
/// matching field in document order, so other verifiers could interpret the
/// same bundle differently.
fn exactly_one<T, E: serde::de::Error>(
    fields: impl IntoIterator<Item = Option<T>>,
    names: &str,
) -> std::result::Result<T, E> {
    let mut set = fields.into_iter().flatten();
    match (set.next(), set.next()) {
        (Some(value), None) => Ok(value),
        (None, _) => Err(E::custom(format!("missing one of {names}"))),
        (Some(_), Some(_)) => Err(E::custom(format!("more than one of {names} is set"))),
    }
}

impl<'de> Deserialize<'de> for Bundle {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct BundleHelper {
            // Cosign V1 bundles may not have mediaType - default to v0.1
            #[serde(default = "default_media_type")]
            media_type: MediaType,
            verification_material: VerificationMaterial,
            message_signature: Option<MessageSignature>,
            dsse_envelope: Option<DsseEnvelope>,
        }

        let helper = BundleHelper::deserialize(deserializer)?;
        let content = exactly_one(
            [
                helper
                    .message_signature
                    .map(SignatureContent::MessageSignature),
                helper.dsse_envelope.map(SignatureContent::DsseEnvelope),
            ],
            "`messageSignature`, `dsseEnvelope`",
        )?;

        Ok(Bundle {
            media_type: helper.media_type,
            verification_material: helper.verification_material,
            content,
        })
    }
}

impl<'de> Deserialize<'de> for VerificationMaterial {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct ChainHelper {
            certificates: Vec<X509Certificate>,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct MaterialHelper {
            certificate: Option<CertificateContent>,
            x509_certificate_chain: Option<ChainHelper>,
            public_key: Option<PublicKeyIdentifier>,
            #[serde(default)]
            tlog_entries: Vec<TransparencyLogEntry>,
            #[serde(default, deserialize_with = "deserialize_null_as_default")]
            timestamp_verification_data: TimestampVerificationData,
        }

        let helper = MaterialHelper::deserialize(deserializer)?;
        let content = exactly_one(
            [
                helper
                    .certificate
                    .map(VerificationMaterialContent::Certificate),
                helper.x509_certificate_chain.map(|chain| {
                    VerificationMaterialContent::X509CertificateChain {
                        certificates: chain.certificates,
                    }
                }),
                helper
                    .public_key
                    .map(VerificationMaterialContent::PublicKey),
            ],
            "`certificate`, `x509CertificateChain`, `publicKey`",
        )?;

        Ok(VerificationMaterial {
            content,
            tlog_entries: helper.tlog_entries,
            timestamp_verification_data: helper.timestamp_verification_data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_media_type_parsing() {
        assert_eq!(
            MediaType::from_str("application/vnd.dev.sigstore.bundle+json;version=0.1").unwrap(),
            MediaType::Bundle0_1
        );
        assert_eq!(
            MediaType::from_str("application/vnd.dev.sigstore.bundle+json;version=0.2").unwrap(),
            MediaType::Bundle0_2
        );
        assert_eq!(
            MediaType::from_str("application/vnd.dev.sigstore.bundle.v0.3+json").unwrap(),
            MediaType::Bundle0_3
        );
    }

    #[test]
    fn exactly_one_field_of_each_oneof_must_be_set() {
        const SIGNATURE: &str = r#""messageSignature":{"signature":"AA=="}"#;
        const ENVELOPE: &str =
            r#""dsseEnvelope":{"payload":"AA==","payloadType":"t","signatures":[{"sig":"AA=="}]}"#;
        const CERTIFICATE: &str = r#""certificate":{"rawBytes":"AA=="}"#;
        const CHAIN: &str = r#""x509CertificateChain":{"certificates":[{"rawBytes":"AA=="}]}"#;
        const KEY: &str = r#""publicKey":{"hint":"h"}"#;
        let parse = |material: &[&str], content: &[&str]| {
            let mut fields = vec![format!(
                r#""verificationMaterial":{{{}}}"#,
                material.join(",")
            )];
            fields.extend(content.iter().map(|field| field.to_string()));
            Bundle::from_json(&format!("{{{}}}", fields.join(",")))
        };

        for material in [CERTIFICATE, CHAIN, KEY] {
            for content in [SIGNATURE, ENVELOPE] {
                let bundle = parse(&[material], &[content]).unwrap();
                assert_eq!(
                    Bundle::from_json(&bundle.to_json().unwrap()).unwrap(),
                    bundle
                );
            }
        }
        // In protobuf JSON a null field is unset.
        parse(
            &[CERTIFICATE, r#""publicKey":null"#],
            &[r#""messageSignature":null"#, ENVELOPE],
        )
        .unwrap();

        for (material, content, expected) in [
            (
                &[CERTIFICATE][..],
                &[SIGNATURE, ENVELOPE][..],
                "more than one of",
            ),
            (&[CERTIFICATE], &[ENVELOPE, SIGNATURE], "more than one of"),
            (&[CERTIFICATE], &[ENVELOPE, ENVELOPE], "duplicate field"),
            (&[CERTIFICATE], &[], "missing one of"),
            (&[CERTIFICATE, KEY], &[SIGNATURE], "more than one of"),
            (&[KEY, CERTIFICATE], &[SIGNATURE], "more than one of"),
            (&[CHAIN, CERTIFICATE], &[SIGNATURE], "more than one of"),
            (&[], &[SIGNATURE], "missing one of"),
        ] {
            let err = parse(material, content).unwrap_err().to_string();
            assert!(err.contains(expected), "{material:?} {content:?}: {err}");
        }
    }

    #[test]
    fn test_media_type_invalid() {
        assert!(MediaType::from_str("invalid").is_err());
    }

    #[test]
    fn test_tlog_entry_missing_log_index() {
        // cosign v3 omits logIndex from tlog entries
        let json = r#"{
            "logId": {"keyId": "dGVzdA=="},
            "kindVersion": {"kind": "dsse", "version": "0.0.1"},
            "integratedTime": 1700000000,
            "canonicalizedBody": "e30="
        }"#;
        let entry: TransparencyLogEntry = serde_json::from_str(json).unwrap();
        assert_eq!(entry.log_index.get(), 0);
        assert_eq!(entry.integrated_time.unwrap().as_second(), 1700000000);
    }

    #[test]
    fn test_inclusion_proof_missing_optional_fields() {
        // cosign v3 omits logIndex and hashes from inclusion proofs
        let json = r#"{
            "rootHash": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "treeSize": 1,
            "checkpoint": {"envelope": "test\n1\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n— test AAAAAAAA\n"}
        }"#;
        let proof: InclusionProof = serde_json::from_str(json).unwrap();
        assert_eq!(proof.log_index.get(), 0);
        assert_eq!(proof.tree_size, 1);
        assert!(proof.hashes.is_empty());
    }

    #[test]
    fn test_inclusion_proof_rejects_negative_tree_size() {
        let json = r#"{
            "rootHash": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "treeSize": "-1",
            "checkpoint": {"envelope": ""}
        }"#;
        assert!(serde_json::from_str::<InclusionProof>(json).is_err());
    }

    #[test]
    fn test_to_json_is_canonical() {
        let json = include_str!("../test_data/cosign_v3_missing_fields.json");
        let bundle = Bundle::from_json(json).unwrap();
        let canonical = bundle.to_json().unwrap();

        // Keys are sorted at every level and there is no whitespace, unlike
        // the struct order (`mediaType` first). Without `preserve_order`,
        // serde_json keeps object keys sorted, which for ASCII keys and no
        // floats is exactly the JCS form, so it gives an independent
        // expected value.
        let value = serde_json::to_value(&bundle).unwrap();
        assert_eq!(canonical, serde_json::to_string(&value).unwrap());
        assert!(canonical.starts_with(r#"{"dsseEnvelope":"#), "{canonical}");

        // Stable: parsing the canonical form gives the same bundle and the
        // same bytes again.
        let reparsed = Bundle::from_json(&canonical).unwrap();
        assert_eq!(reparsed, bundle);
        assert_eq!(reparsed.to_json().unwrap(), canonical);
    }

    #[test]
    fn test_parse_cosign_v3_bundle_with_missing_fields() {
        // Full bundle as produced by cosign v3 with private Fulcio/Rekor,
        // where logIndex, hashes, and subject name are omitted.
        let json = include_str!("../test_data/cosign_v3_missing_fields.json");
        let bundle = Bundle::from_json(json)
            .expect("should parse cosign v3 bundle with missing optional fields");

        // Verify tlog entry parsed with default logIndex
        let entry = &bundle.verification_material.tlog_entries[0];
        assert_eq!(entry.log_index.get(), 0);

        // Verify inclusion proof parsed without logIndex and hashes
        let proof = entry.inclusion_proof.as_ref().unwrap();
        assert_eq!(proof.log_index.get(), 0);
        assert!(proof.hashes.is_empty());

        // Verify DSSE envelope with subject missing name
        if let super::SignatureContent::DsseEnvelope(env) = &bundle.content {
            let payload = env.payload.as_bytes().to_vec();
            let statement: super::super::intoto::Statement =
                serde_json::from_slice(&payload).expect("should parse in-toto statement");
            assert_eq!(statement.subject[0].name, "");
            assert_eq!(
                statement.subject[0].digest.sha256,
                Some(Sha256Hash::new([0; 32]))
            );
        } else {
            panic!("expected DSSE envelope");
        }
    }

    #[test]
    fn test_public_key_material_json_shape() {
        let json = r#"{"publicKey":{"hint":"abc"}}"#;
        let content: VerificationMaterialContent = serde_json::from_str(json).unwrap();
        assert_eq!(
            content,
            VerificationMaterialContent::PublicKey(PublicKeyIdentifier::new("abc"))
        );
        assert_eq!(serde_json::to_string(&content).unwrap(), json);

        // The hint is optional in protobuf-specs.
        let content: VerificationMaterialContent =
            serde_json::from_str(r#"{"publicKey":{}}"#).unwrap();
        assert_eq!(
            content,
            VerificationMaterialContent::PublicKey(PublicKeyIdentifier::new(""))
        );
    }
}
