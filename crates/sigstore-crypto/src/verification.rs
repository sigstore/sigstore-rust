//! Signature verification

use crate::error::{Error, Result};
use crate::provider::default_provider;
use crate::signing::{KeyAlgorithm, SigningScheme};
use const_oid::db::rfc5912::{
    ID_EC_PUBLIC_KEY, RSA_ENCRYPTION, SECP_256_R_1, SECP_384_R_1, SECP_521_R_1,
};
use const_oid::ObjectIdentifier;
use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use der::Decode;
use sigstore_types::{DerPublicKey, HashAlgorithm, SignatureBytes};
use spki::SubjectPublicKeyInfoRef;

/// id-Ed25519: 1.3.101.112 (RFC 8410)
pub(crate) const ID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
/// id-ml-dsa-44: 2.16.840.1.101.3.4.3.17 (FIPS 204)
pub(crate) const ID_ML_DSA_44: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
/// id-ml-dsa-65: 2.16.840.1.101.3.4.3.18 (FIPS 204)
pub(crate) const ID_ML_DSA_65: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
/// id-ml-dsa-87: 2.16.840.1.101.3.4.3.19 (FIPS 204)
pub(crate) const ID_ML_DSA_87: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");

impl KeyAlgorithm {
    /// Resolve an SPKI algorithm with checked ASN.1 parameters.
    ///
    /// A well-formed SPKI whose algorithm OID or EC curve this crate does not
    /// support fails with [`Error::UnsupportedAlgorithm`]; a malformed one
    /// (bad DER, invalid parameters, an invalid RSA key) with
    /// [`Error::InvalidKey`].
    pub fn from_spki(key: &DerPublicKey) -> Result<Self> {
        let spki = SubjectPublicKeyInfoRef::try_from(key.as_bytes())
            .map_err(|e| Error::InvalidKey(format!("Invalid SPKI: {e}")))?;
        key_algorithm(&spki)
    }
}

fn key_algorithm(spki: &SubjectPublicKeyInfoRef<'_>) -> Result<KeyAlgorithm> {
    if spki.subject_public_key.as_bytes().is_none() {
        return Err(Error::InvalidKey(
            "public key BIT STRING has unused bits".into(),
        ));
    }
    let algorithm = &spki.algorithm;
    match algorithm.oid {
        ID_EC_PUBLIC_KEY => match algorithm.parameters_oid() {
            Ok(SECP_256_R_1) => Ok(KeyAlgorithm::EcdsaP256),
            Ok(SECP_384_R_1) => Ok(KeyAlgorithm::EcdsaP384),
            Ok(SECP_521_R_1) => Ok(KeyAlgorithm::EcdsaP521),
            Ok(curve) => Err(Error::UnsupportedAlgorithm(format!(
                "unsupported EC curve: {curve}"
            ))),
            Err(_) => Err(Error::InvalidKey(
                "EC public key parameters must be a named curve OID".into(),
            )),
        },
        RSA_ENCRYPTION => {
            if algorithm.parameters.is_some_and(|params| !params.is_null()) {
                return Err(Error::InvalidKey(
                    "RSA parameters must be NULL or absent".into(),
                ));
            }
            RsaPublicKey::from_der(spki.subject_public_key.raw_bytes())
                .map_err(|e| Error::InvalidKey(format!("invalid RSA public key: {e}")))?;
            Ok(KeyAlgorithm::Rsa)
        }
        // RFC 8410 and FIPS 204 require the parameters to be absent.
        ID_ED25519 => without_parameters(algorithm, KeyAlgorithm::Ed25519),
        ID_ML_DSA_44 => without_parameters(algorithm, KeyAlgorithm::MlDsa44),
        ID_ML_DSA_65 => without_parameters(algorithm, KeyAlgorithm::MlDsa65),
        ID_ML_DSA_87 => without_parameters(algorithm, KeyAlgorithm::MlDsa87),
        oid => Err(Error::UnsupportedAlgorithm(format!(
            "unsupported key algorithm OID: {oid}"
        ))),
    }
}

/// Accept `key_algorithm` only if the SPKI algorithm carries no parameters.
fn without_parameters(
    algorithm: &spki::AlgorithmIdentifierRef<'_>,
    key_algorithm: KeyAlgorithm,
) -> Result<KeyAlgorithm> {
    if algorithm.parameters.is_some() {
        return Err(Error::InvalidKey(format!(
            "{key_algorithm:?} public keys must not have algorithm parameters"
        )));
    }
    Ok(key_algorithm)
}

#[derive(der::Sequence)]
#[allow(dead_code)]
struct RsaPublicKey<'a> {
    modulus: der::asn1::UintRef<'a>,
    public_exponent: der::asn1::UintRef<'a>,
}

/// Validate raw `subjectPublicKey` bit-string bytes for `scheme` before passing
/// them to a [`CryptoProvider`](crate::CryptoProvider).
///
/// Enforces key-format invariants that some cryptographic backends do not check
/// by default:
/// - ECDSA P-256, P-384 and P-521 public keys must use uncompressed SEC1 point encoding (`0x04` prefix).
/// - RSA public keys must be valid DER-encoded PKCS#1 `RSAPublicKey` structures with no trailing
///   bytes and a 2048–8192 bit modulus.
/// - Ed25519 public keys must be the canonical 32-byte encoding of a curve point that is not of
///   small order.
pub fn validate_raw_public_key(scheme: SigningScheme, spki_pubkey_bytes: &[u8]) -> Result<()> {
    match scheme.key_algorithm() {
        KeyAlgorithm::EcdsaP256 | KeyAlgorithm::EcdsaP384 | KeyAlgorithm::EcdsaP521 => {
            if spki_pubkey_bytes.first() != Some(&0x04) {
                return Err(Error::InvalidKey(
                    "ECDSA public key must use uncompressed SEC1 point encoding".into(),
                ));
            }
            Ok(())
        }
        KeyAlgorithm::Rsa => {
            let rsa = RsaPublicKey::from_der(spki_pubkey_bytes)
                .map_err(|e| Error::InvalidKey(format!("invalid RSA public key: {e}")))?;
            let mod_bytes = rsa.modulus.as_bytes();
            let bits = match mod_bytes.first() {
                Some(&first) => (mod_bytes.len() - 1) * 8 + (8 - first.leading_zeros() as usize),
                None => 0,
            };
            if !(2048..=8192).contains(&bits) {
                return Err(Error::InvalidKey(format!(
                    "RSA key size {bits} bits is outside the supported 2048..=8192 bit range"
                )));
            }
            Ok(())
        }
        KeyAlgorithm::Ed25519 => validate_ed25519_public_key(spki_pubkey_bytes),
        KeyAlgorithm::MlDsa44 | KeyAlgorithm::MlDsa65 | KeyAlgorithm::MlDsa87 => Ok(()),
    }
}

/// Requires an Ed25519 public key to be a canonically encoded curve point that
/// is not of small order. aws-lc-rs and BoringSSL do not check this themselves.
fn validate_ed25519_public_key(bytes: &[u8]) -> Result<()> {
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| {
        Error::InvalidKey(format!(
            "Ed25519 public key must be 32 bytes, got {}",
            bytes.len()
        ))
    })?;
    let point = CompressedEdwardsY(bytes)
        .decompress()
        .ok_or_else(|| Error::InvalidKey("Ed25519 public key is not a curve point".into()))?;
    // decompress() reduces y modulo p and ignores the sign of x = 0, so a
    // non-canonical encoding only shows up on re-encoding.
    if point.compress().to_bytes() != bytes {
        return Err(Error::InvalidKey(
            "Ed25519 public key is not canonically encoded".into(),
        ));
    }
    if point.is_small_order() {
        return Err(Error::InvalidKey(
            "Ed25519 public key is a small-order point".into(),
        ));
    }
    Ok(())
}

/// Reject an Ed25519 signature whose `R` is a small-order point.
///
/// With a prime-order key, the backends accept such a signature only when `R`
/// is the identity, which no honest signer produces. Malformed signatures are
/// left to the backend to reject.
pub(crate) fn validate_ed25519_signature(signature: &[u8]) -> Result<()> {
    let Some(r) = signature.first_chunk::<32>() else {
        return Ok(());
    };
    if CompressedEdwardsY(*r)
        .decompress()
        .is_some_and(|point| point.is_small_order())
    {
        return Err(Error::Verification(
            "Ed25519 signature R is a small-order point".into(),
        ));
    }
    Ok(())
}

/// Domain separation prefix `dom2(1, "")` for Ed25519ph with empty context (RFC 8032 §5.1).
const ED25519PH_DOM2: [u8; 34] = *b"SigEd25519 no Ed25519 collisions\x01\x00";

/// Verify an RFC 8032 Ed25519ph signature over a 64-byte SHA-512 prehash.
///
/// Enforces strict verification (`[S]B == R + [k]A`, canonical encodings for `A`,
/// `R`, and `S`, and non-small-order `A` and `R`). Works with any
/// [`CryptoProvider`](crate::CryptoProvider) via its SHA-512 implementation.
pub(crate) fn verify_ed25519ph_prehashed(
    pubkey_bytes: &[u8],
    prehash: &[u8],
    signature: &[u8],
) -> Result<()> {
    let err = || Error::Verification("ED25519_PH signature invalid".into());
    let pubkey: [u8; 32] = pubkey_bytes.try_into().map_err(|_| err())?;
    let prehash: [u8; 64] = prehash.try_into().map_err(|_| err())?;
    if signature.len() != 64 {
        return Err(err());
    }
    let r_bytes: [u8; 32] = signature[..32].try_into().map_err(|_| err())?;
    let s_bytes: [u8; 32] = signature[32..].try_into().map_err(|_| err())?;

    let a_point = CompressedEdwardsY(pubkey).decompress().ok_or_else(err)?;
    if a_point.compress().to_bytes() != pubkey || a_point.is_small_order() {
        return Err(err());
    }
    let r_point = CompressedEdwardsY(r_bytes).decompress().ok_or_else(err)?;
    if r_point.compress().to_bytes() != r_bytes {
        return Err(err());
    }
    if r_point.is_small_order() {
        return Err(Error::Verification(
            "Ed25519 signature R is a small-order point".into(),
        ));
    }
    let s = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)).ok_or_else(err)?;

    let mut hash_input = [0u8; 34 + 32 + 32 + 64];
    hash_input[..34].copy_from_slice(&ED25519PH_DOM2);
    hash_input[34..66].copy_from_slice(&r_bytes);
    hash_input[66..98].copy_from_slice(&pubkey);
    hash_input[98..162].copy_from_slice(&prehash);

    let k_digest = default_provider().sha512(&hash_input);
    let k = Scalar::from_bytes_mod_order_wide(&k_digest);

    // RFC 8032 §5.1.7: [S]B == R + [k]A  <=>  [-k]A + [S]B == R.
    let computed_r = EdwardsPoint::vartime_double_scalar_mul_basepoint(&(-k), &a_point, &s);
    if computed_r == r_point {
        Ok(())
    } else {
        Err(err())
    }
}

/// A public key for verification
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationKey {
    /// Raw public key bytes (format depends on scheme)
    bytes: Vec<u8>,
    /// The scheme to use for verification
    scheme: SigningScheme,
}

impl VerificationKey {
    /// Create a verification key from a DER-encoded SPKI public key
    ///
    /// This parses the SubjectPublicKeyInfo structure and extracts the raw
    /// public key bytes needed for verification.
    pub fn from_spki_with_scheme(key: &DerPublicKey, scheme: SigningScheme) -> Result<Self> {
        let spki = SubjectPublicKeyInfoRef::try_from(key.as_bytes())
            .map_err(|e| Error::InvalidKey(format!("Invalid SPKI: {e}")))?;

        if key_algorithm(&spki)? != scheme.key_algorithm() {
            return Err(Error::InvalidKey(format!(
                "SPKI algorithm does not match {}",
                scheme.name()
            )));
        }
        let raw_bytes = spki.subject_public_key.raw_bytes().to_vec();

        Ok(Self {
            bytes: raw_bytes,
            scheme,
        })
    }

    /// Create a verification key from a DER-encoded SPKI public key,
    /// detecting the signing scheme from the SPKI algorithm identifier.
    pub fn from_spki(key: &DerPublicKey) -> Result<Self> {
        let spki = SubjectPublicKeyInfoRef::try_from(key.as_bytes())
            .map_err(|e| Error::InvalidKey(format!("Invalid SPKI: {e}")))?;

        let scheme = key_algorithm(&spki)?.default_signing_scheme();

        Ok(Self {
            bytes: spki.subject_public_key.raw_bytes().to_vec(),
            scheme,
        })
    }

    /// Create a verification key from DER key material.
    ///
    /// SPKI is preferred. For RSA schemes this also accepts the bare PKCS#1
    /// `RSAPublicKey` encoding used by some Sigstore trusted roots.
    pub fn from_der(key: &DerPublicKey, scheme: SigningScheme) -> Result<Self> {
        match Self::from_spki_with_scheme(key, scheme) {
            Ok(key) => Ok(key),
            Err(_) if scheme.key_algorithm() == KeyAlgorithm::Rsa => {
                // Do not reinterpret an incompatible/malformed SPKI as a bare
                // RSA key: PKCS#1 must actually decode as two INTEGER fields.
                RsaPublicKey::from_der(key.as_bytes())
                    .map_err(|e| Error::InvalidKey(format!("invalid RSA public key: {e}")))?;
                Ok(Self {
                    bytes: key.as_bytes().to_vec(),
                    scheme,
                })
            }
            Err(error) => Err(error),
        }
    }

    /// Get the raw public key bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Get the signing scheme
    pub fn scheme(&self) -> SigningScheme {
        self.scheme
    }

    /// Verify a signature over data
    pub fn verify(&self, data: impl AsRef<[u8]>, signature: &SignatureBytes) -> Result<()> {
        self.verify_inner(data.as_ref(), signature.as_bytes())
    }

    fn verify_inner(&self, data: &[u8], signature: &[u8]) -> Result<()> {
        validate_raw_public_key(self.scheme, &self.bytes).map_err(|_| {
            Error::Verification(format!("{} signature invalid", self.scheme.name()))
        })?;
        if self.scheme == SigningScheme::Ed25519 {
            validate_ed25519_signature(signature)?;
        }
        if self.scheme == SigningScheme::Ed25519Ph {
            let prehash = default_provider().sha512(data);
            return verify_ed25519ph_prehashed(&self.bytes, &prehash, signature);
        }
        default_provider().verify_raw(self.scheme, &self.bytes, data, signature)
    }

    /// Verify a signature over prehashed data
    ///
    /// This is used for hashedrekord verification where the signature is over
    /// a pre-computed hash of the artifact, not the artifact itself.
    pub fn verify_prehashed(&self, digest: &[u8], signature: &SignatureBytes) -> Result<()> {
        let expected_len: usize = match self.scheme.hash_algorithm() {
            Some(HashAlgorithm::Sha2256) => 32,
            Some(HashAlgorithm::Sha2384) => 48,
            Some(HashAlgorithm::Sha2512) => 64,
            _ => {
                return Err(Error::UnsupportedAlgorithm(format!(
                    "Scheme {:?} does not support prehashed mode",
                    self.scheme
                )));
            }
        };

        if digest.len() != expected_len {
            return Err(Error::Verification(format!(
                "Failed to import digest: len={}, algo_expected_len={}",
                digest.len(),
                expected_len
            )));
        }

        validate_raw_public_key(self.scheme, &self.bytes).map_err(|_| {
            Error::Verification(format!("{} signature invalid", self.scheme.name()))
        })?;
        if self.scheme == SigningScheme::Ed25519Ph {
            return verify_ed25519ph_prehashed(&self.bytes, digest, signature.as_bytes());
        }
        default_provider().verify_prehashed(self.scheme, &self.bytes, digest, signature.as_bytes())
    }
}

/// Verify a signature using the specified scheme
///
/// This is a convenience function that creates a temporary `VerificationKey`.
/// For repeated verifications with the same key, prefer using `VerificationKey` directly.
///
/// # Arguments
/// * `public_key` - DER-encoded SPKI public key
/// * `data` - Data that was signed
/// * `signature` - The signature to verify
/// * `scheme` - The signing scheme used
pub fn verify_signature(
    public_key: &DerPublicKey,
    data: &[u8],
    signature: &SignatureBytes,
    scheme: SigningScheme,
) -> Result<()> {
    VerificationKey::from_der(public_key, scheme)?.verify(data, signature)
}

/// Verify a signature over prehashed data using the specified scheme
///
/// This is used for hashedrekord verification where the signature is over
/// a pre-computed hash of the artifact, not the artifact itself.
///
/// # Arguments
/// * `public_key` - DER-encoded SPKI public key
/// * `digest` - Pre-computed hash of the artifact
/// * `signature` - The signature to verify
/// * `scheme` - The signing scheme used
pub fn verify_signature_prehashed(
    public_key: &DerPublicKey,
    digest: &[u8],
    signature: &SignatureBytes,
    scheme: SigningScheme,
) -> Result<()> {
    VerificationKey::from_der(public_key, scheme)?.verify_prehashed(digest, signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spki_der(
        oid: ObjectIdentifier,
        curve: Option<ObjectIdentifier>,
        key_bytes: &[u8],
    ) -> DerPublicKey {
        use der::{asn1::BitString, Encode as _};
        use spki::{AlgorithmIdentifier, SubjectPublicKeyInfo};

        let spki = SubjectPublicKeyInfo {
            algorithm: AlgorithmIdentifier {
                oid,
                parameters: curve.map(|c| der::Any::encode_from(&c).unwrap()),
            },
            subject_public_key: BitString::from_bytes(key_bytes).unwrap(),
        };
        DerPublicKey::new(spki.to_der().unwrap())
    }

    #[test]
    fn test_verify_prehashed_unsupported() {
        // Construct a VerificationKey directly with Ed25519 which doesn't support prehashed
        let vk = VerificationKey {
            bytes: vec![0u8; 32],
            scheme: SigningScheme::Ed25519,
        };
        let dummy_digest = vec![0u8; 32];
        let dummy_sig = SignatureBytes::new(vec![0u8; 64]);

        let result = vk.verify_prehashed(&dummy_digest, &dummy_sig);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            Error::UnsupportedAlgorithm(_)
        ));
    }

    #[test]
    fn test_key_algorithm_parameter_rules() {
        use der::asn1::AnyRef;

        // A DER RSAPublicKey with two INTEGER fields, sufficient for parsing.
        let key_bytes = &[0x30, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x03];
        for (oid, expected) in [
            (ID_EC_PUBLIC_KEY, KeyAlgorithm::EcdsaP256),
            (RSA_ENCRYPTION, KeyAlgorithm::Rsa),
            (ID_ED25519, KeyAlgorithm::Ed25519),
            (ID_ML_DSA_44, KeyAlgorithm::MlDsa44),
            (ID_ML_DSA_65, KeyAlgorithm::MlDsa65),
            (ID_ML_DSA_87, KeyAlgorithm::MlDsa87),
        ] {
            let key = spki_der(oid, Some(SECP_256_R_1), key_bytes);
            let mut spki = SubjectPublicKeyInfoRef::try_from(key.as_bytes()).unwrap();
            let curve = spki.algorithm.parameters;
            for (parameters, valid) in [
                (curve, oid == ID_EC_PUBLIC_KEY),
                (None, oid != ID_EC_PUBLIC_KEY),
                (Some(AnyRef::NULL), oid == RSA_ENCRYPTION),
            ] {
                spki.algorithm.parameters = parameters;
                let result = key_algorithm(&spki);
                if valid {
                    assert_eq!(result.unwrap(), expected);
                } else {
                    assert!(matches!(result, Err(Error::InvalidKey(_))), "{oid}");
                }
            }
        }
    }

    #[test]
    fn test_from_spki_rejects_malformed_key() {
        let garbage = DerPublicKey::new(vec![0x30, 0x03, 0x01, 0x01, 0xff]);
        assert!(matches!(
            VerificationKey::from_spki(&garbage),
            Err(Error::InvalidKey(_))
        ));
    }

    #[test]
    fn test_from_spki_rejects_malformed_rsa() {
        // rsaEncryption: 1.2.840.113549.1.1.1
        let rsa_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
        let key = spki_der(rsa_oid, None, &[0u8; 16]);
        assert!(matches!(
            VerificationKey::from_spki(&key),
            Err(Error::InvalidKey(_))
        ));
    }

    /// A well-formed key on a curve this crate does not support is
    /// unsupported, not malformed.
    #[test]
    fn test_from_spki_reports_unsupported_ec_curve() {
        // secp256k1 SPKI generated by `openssl ecparam -name secp256k1`.
        let secp256k1 = DerPublicKey::new(
            hex::decode(
                "3056301006072a8648ce3d020106052b8104000a034200040ffb52bf357135b7d25205c6102b\
                 c02cc7e4310e65e79d5efc4ba4052fdf0fe22a3a23baeeee6b59a64d9d21891d5a17cd877c64\
                 5ecfa71a398dcc27074dc0fd",
            )
            .unwrap(),
        );
        for key in [
            secp256k1,
            spki_der(
                ID_EC_PUBLIC_KEY,
                Some(ObjectIdentifier::new_unwrap("1.3.132.0.10")),
                &[4u8; 65],
            ),
        ] {
            assert!(matches!(
                KeyAlgorithm::from_spki(&key),
                Err(Error::UnsupportedAlgorithm(_))
            ));
            assert!(matches!(
                VerificationKey::from_spki(&key),
                Err(Error::UnsupportedAlgorithm(_))
            ));
        }
    }

    /// A well-formed key of an unknown algorithm is unsupported.
    #[test]
    fn test_from_spki_reports_unsupported_algorithm_oid() {
        // X25519 SPKI generated by `openssl genpkey -algorithm X25519`.
        let x25519 = DerPublicKey::new(
            hex::decode(
                "302a300506032b656e032100bacbed3d7ef7e9f7d86e6104a895bde4d3d1eee5dd22d8fcf956\
                 bb29dc92e34e",
            )
            .unwrap(),
        );
        assert!(matches!(
            KeyAlgorithm::from_spki(&x25519),
            Err(Error::UnsupportedAlgorithm(_))
        ));
    }

    #[test]
    fn test_validate_raw_public_key_enforces_uncompressed_ec_and_rsa_bits() {
        use der::Encode as _;

        // ECDSA: uncompressed SEC1 point prefix (0x04) required
        let mut p256 = [0u8; 65];
        p256[0] = 0x04;
        assert!(validate_raw_public_key(SigningScheme::EcdsaP256Sha256, &p256).is_ok());
        p256[0] = 0x02;
        assert!(validate_raw_public_key(SigningScheme::EcdsaP256Sha256, &p256).is_err());

        // RSA: 1024-bit and 2047-bit moduli must be rejected, 2048-bit modulus accepted
        let make_rsa_der = |mod_bytes: &[u8]| {
            let rsa = RsaPublicKey {
                modulus: der::asn1::UintRef::new(mod_bytes).unwrap(),
                public_exponent: der::asn1::UintRef::new(&[0x01, 0x00, 0x01]).unwrap(),
            };
            rsa.to_der().unwrap()
        };
        let mut mod_1024 = [0u8; 128];
        mod_1024[0] = 0x80;
        assert!(
            validate_raw_public_key(SigningScheme::RsaPkcs1Sha256, &make_rsa_der(&mod_1024))
                .is_err()
        );

        let mut mod_2047 = [0u8; 256];
        mod_2047[0] = 0x40;
        assert!(
            validate_raw_public_key(SigningScheme::RsaPkcs1Sha256, &make_rsa_der(&mod_2047))
                .is_err()
        );

        let mut mod_2048 = [0u8; 256];
        mod_2048[0] = 0x80;
        assert!(
            validate_raw_public_key(SigningScheme::RsaPkcs1Sha256, &make_rsa_der(&mod_2048))
                .is_ok()
        );
    }

    /// The canonical encodings of the eight points of order dividing 8.
    const ED25519_SMALL_ORDER_KEYS: [&str; 8] = [
        // Neutral element (order 1)
        "0100000000000000000000000000000000000000000000000000000000000000",
        // Order 2
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // Order 4
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        // Order 8
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    ];

    fn assert_ed25519_key_rejected(key: &[u8], expected: &str) {
        match validate_raw_public_key(SigningScheme::Ed25519, key) {
            Err(Error::InvalidKey(message)) => {
                assert_eq!(message, expected, "key {}", hex::encode(key))
            }
            other => panic!("key {}: got {other:?}", hex::encode(key)),
        }
    }

    #[test]
    fn ed25519_small_order_keys_rejected() {
        for key in ED25519_SMALL_ORDER_KEYS {
            assert_ed25519_key_rejected(
                &hex::decode(key).unwrap(),
                "Ed25519 public key is a small-order point",
            );
        }
    }

    #[test]
    fn ed25519_non_canonical_key_rejected() {
        // y = 3 is the y-coordinate of a point of large order.
        let canonical =
            hex::decode("0300000000000000000000000000000000000000000000000000000000000000")
                .unwrap();
        validate_raw_public_key(SigningScheme::Ed25519, &canonical).unwrap();
        // y = p + 3 decodes to the same point.
        let non_canonical =
            hex::decode("f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
                .unwrap();
        assert_ed25519_key_rejected(
            &non_canonical,
            "Ed25519 public key is not canonically encoded",
        );
    }

    #[test]
    fn ed25519_off_curve_key_rejected() {
        // (y^2 - 1) / (d y^2 + 1) is not a square for y = 2.
        let off_curve =
            hex::decode("0200000000000000000000000000000000000000000000000000000000000000")
                .unwrap();
        assert_ed25519_key_rejected(&off_curve, "Ed25519 public key is not a curve point");
    }

    #[test]
    fn ed25519_wrong_length_key_rejected() {
        for len in [0, 31, 33, 44] {
            assert_ed25519_key_rejected(
                &vec![0x03; len],
                &format!("Ed25519 public key must be 32 bytes, got {len}"),
            );
        }
    }

    #[cfg(feature = "aws-lc-rs")]
    mod aws_lc_tests {
        use super::*;
        use crate::signing::KeyPair;

        #[test]
        fn test_verify_ecdsa_p256() {
            let kp = KeyPair::generate_ecdsa_p256().unwrap();
            let data = b"test data";
            let sig = kp.sign(data).unwrap();

            let pubkey = kp.public_key_der().unwrap();
            let vk = VerificationKey::from_spki_with_scheme(&pubkey, kp.default_scheme()).unwrap();
            assert!(vk.verify(data, &sig).is_ok());
        }

        #[test]
        fn test_verify_bad_signature() {
            let kp = KeyPair::generate_ecdsa_p256().unwrap();
            let data = b"test data";
            let bad_sig = SignatureBytes::new(vec![0u8; 64]);

            let pubkey = kp.public_key_der().unwrap();
            let vk = VerificationKey::from_spki_with_scheme(&pubkey, kp.default_scheme()).unwrap();
            assert!(vk.verify(data, &bad_sig).is_err());
        }

        #[test]
        fn test_verify_wrong_data() {
            let kp = KeyPair::generate_ecdsa_p256().unwrap();
            let data = b"test data";
            let sig = kp.sign(data).unwrap();

            let pubkey = kp.public_key_der().unwrap();
            let vk = VerificationKey::from_spki_with_scheme(&pubkey, kp.default_scheme()).unwrap();
            assert!(vk.verify(b"wrong data", &sig).is_err());
        }

        #[test]
        fn test_verify_prehashed_ecdsa_p256() {
            let kp = KeyPair::generate_ecdsa_p256().unwrap();
            let data = b"test data to prehash";
            let sig = kp.sign(data).unwrap();
            let digest = crate::hash::sha256(data);

            let pubkey = kp.public_key_der().unwrap();
            let vk = VerificationKey::from_spki_with_scheme(&pubkey, kp.default_scheme()).unwrap();
            assert!(vk.verify_prehashed(digest.as_bytes(), &sig).is_ok());
        }

        #[test]
        fn test_verify_p384_sha384_roundtrip_and_mismatch_fails_closed() {
            let data = b"artifact signed with a P-384 key";
            let (raw_pubkey, sig) = crate::aws_lc::test_support::sign_p384_sha384(data);

            let public_key = spki_der(ID_EC_PUBLIC_KEY, Some(SECP_384_R_1), &raw_pubkey);
            let vk384 = VerificationKey::from_spki(&public_key).unwrap();
            assert_eq!(
                KeyAlgorithm::from_spki(&public_key).unwrap(),
                KeyAlgorithm::EcdsaP384
            );
            assert!(VerificationKey::from_spki_with_scheme(
                &public_key,
                SigningScheme::EcdsaP256Sha256
            )
            .is_err());
            assert!(vk384.verify(data, &sig).is_ok());
            let sha384 = crate::hash::sha384(data);
            assert!(vk384.verify_prehashed(sha384.as_bytes(), &sig).is_ok());

            // Mismatched hash must fail closed.
            let vk256 =
                VerificationKey::from_spki_with_scheme(&public_key, SigningScheme::EcdsaP384Sha256)
                    .unwrap();
            let sha256 = crate::hash::sha256(data);
            assert!(vk256.verify(data, &sig).is_err());
            assert!(vk256.verify_prehashed(sha256.as_bytes(), &sig).is_err());
        }

        #[test]
        fn test_from_spki_ecdsa_p256_roundtrip() {
            let kp = KeyPair::generate_ecdsa_p256().unwrap();
            let data = b"checkpoint-style message";
            let sig = kp.sign(data).unwrap();

            let pubkey = kp.public_key_der().unwrap();
            let vk = VerificationKey::from_spki(&pubkey).unwrap();
            assert_eq!(vk.scheme(), SigningScheme::EcdsaP256Sha256);
            assert!(vk.verify(data, &sig).is_ok());
        }

        #[test]
        fn test_from_spki_ed25519_roundtrip() {
            let data = b"checkpoint-style message";
            let (raw_pubkey, sig) = crate::aws_lc::test_support::sign_ed25519(data);
            let pubkey = spki_der(ID_ED25519, None, &raw_pubkey);

            let vk = VerificationKey::from_spki(&pubkey).unwrap();
            assert_eq!(vk.scheme(), SigningScheme::Ed25519);
            assert!(vk.verify(data, &sig).is_ok());
        }

        #[test]
        fn rsa_autodetection_and_explicit_schemes_share_checked_parsing() {
            let data = b"rsa verification test message";
            let digest = crate::hash::sha256(data);
            let (bare, pkcs1_sig, pss_sig) =
                crate::aws_lc::test_support::sign_rsa(data, HashAlgorithm::Sha2256);

            let spki = spki_der(RSA_ENCRYPTION, None, bare.as_bytes());
            let vk_pkcs1 = VerificationKey::from_spki(&spki).unwrap();
            assert_eq!(vk_pkcs1.scheme(), SigningScheme::RsaPkcs1Sha256);
            assert!(vk_pkcs1.verify(data, &pkcs1_sig).is_ok());
            assert!(vk_pkcs1
                .verify_prehashed(digest.as_bytes(), &pkcs1_sig)
                .is_ok());
            assert!(vk_pkcs1.verify(data, &pss_sig).is_err());

            let vk_pss = VerificationKey::from_der(&bare, SigningScheme::RsaPssSha256).unwrap();
            assert!(vk_pss.verify(data, &pss_sig).is_ok());
            assert!(vk_pss.verify_prehashed(digest.as_bytes(), &pss_sig).is_ok());
            assert!(vk_pss.verify(data, &pkcs1_sig).is_err());

            assert!(
                VerificationKey::from_spki_with_scheme(&spki, SigningScheme::RsaPssSha256).is_ok()
            );
            assert!(VerificationKey::from_der(&spki, SigningScheme::Ed25519).is_err());
            let bad_parameters = spki_der(ID_ED25519, Some(SECP_256_R_1), &[0; 32]);
            assert!(VerificationKey::from_spki(&bad_parameters).is_err());
            assert!(VerificationKey::from_spki_with_scheme(
                &bad_parameters,
                SigningScheme::Ed25519
            )
            .is_err());
            assert!(
                VerificationKey::from_der(&bad_parameters, SigningScheme::RsaPkcs1Sha256).is_err()
            );
        }

        #[test]
        fn rsa_sha384_and_sha512_streaming_and_prehashed() {
            let data = b"rsa sha384 and sha512 verification test message";
            let digest256 = crate::hash::sha256(data);
            let digest384 = crate::hash::sha384(data);
            let digest512 = crate::hash::sha512(data);

            let (bare384, pkcs1_384, pss_384) =
                crate::aws_lc::test_support::sign_rsa(data, HashAlgorithm::Sha2384);
            let spki384 = spki_der(RSA_ENCRYPTION, None, bare384.as_bytes());

            let vk_pkcs1_384 =
                VerificationKey::from_spki_with_scheme(&spki384, SigningScheme::RsaPkcs1Sha384)
                    .unwrap();
            assert!(vk_pkcs1_384.verify(data, &pkcs1_384).is_ok());
            assert!(vk_pkcs1_384
                .verify_prehashed(digest384.as_bytes(), &pkcs1_384)
                .is_ok());
            assert!(vk_pkcs1_384
                .verify_prehashed(digest256.as_bytes(), &pkcs1_384)
                .is_err());
            assert!(vk_pkcs1_384.verify(data, &pss_384).is_err());

            let vk_pkcs1_256_on_384_key =
                VerificationKey::from_spki_with_scheme(&spki384, SigningScheme::RsaPkcs1Sha256)
                    .unwrap();
            assert!(vk_pkcs1_256_on_384_key.verify(data, &pkcs1_384).is_err());
            assert!(vk_pkcs1_256_on_384_key
                .verify_prehashed(digest256.as_bytes(), &pkcs1_384)
                .is_err());

            let vk_pss_384 =
                VerificationKey::from_spki_with_scheme(&spki384, SigningScheme::RsaPssSha384)
                    .unwrap();
            assert!(vk_pss_384.verify(data, &pss_384).is_ok());
            assert!(vk_pss_384
                .verify_prehashed(digest384.as_bytes(), &pss_384)
                .is_ok());
            assert!(vk_pss_384
                .verify_prehashed(digest256.as_bytes(), &pss_384)
                .is_err());
            assert!(vk_pss_384.verify(data, &pkcs1_384).is_err());

            let (bare512, pkcs1_512, pss_512) =
                crate::aws_lc::test_support::sign_rsa(data, HashAlgorithm::Sha2512);
            let spki512 = spki_der(RSA_ENCRYPTION, None, bare512.as_bytes());

            let vk_pkcs1_512 =
                VerificationKey::from_spki_with_scheme(&spki512, SigningScheme::RsaPkcs1Sha512)
                    .unwrap();
            assert!(vk_pkcs1_512.verify(data, &pkcs1_512).is_ok());
            assert!(vk_pkcs1_512
                .verify_prehashed(digest512.as_bytes(), &pkcs1_512)
                .is_ok());
            assert!(vk_pkcs1_512
                .verify_prehashed(digest384.as_bytes(), &pkcs1_512)
                .is_err());

            let vk_pss_512 =
                VerificationKey::from_spki_with_scheme(&spki512, SigningScheme::RsaPssSha512)
                    .unwrap();
            assert!(vk_pss_512.verify(data, &pss_512).is_ok());
            assert!(vk_pss_512
                .verify_prehashed(digest512.as_bytes(), &pss_512)
                .is_ok());
            assert!(vk_pss_512
                .verify_prehashed(digest384.as_bytes(), &pss_512)
                .is_err());
        }

        #[test]
        fn mldsa_44_65_87_verify_and_cross_scheme_rejection() {
            let seed = [0x5au8; 32];
            let data = b"ml-dsa post-quantum verification test message";

            for (oid, scheme, other_scheme) in [
                (ID_ML_DSA_44, SigningScheme::MlDsa44, SigningScheme::MlDsa65),
                (ID_ML_DSA_65, SigningScheme::MlDsa65, SigningScheme::MlDsa87),
                (ID_ML_DSA_87, SigningScheme::MlDsa87, SigningScheme::MlDsa44),
            ] {
                let (raw_pk, sig) = crate::aws_lc::test_support::sign_mldsa(scheme, &seed, data);
                let spki = spki_der(oid, None, &raw_pk);

                let vk = VerificationKey::from_spki(&spki).unwrap();
                assert_eq!(vk.scheme(), scheme);
                assert!(vk.verify(data, &sig).is_ok());
                assert!(vk.verify(b"wrong message", &sig).is_err());

                let mut bad_sig_bytes = sig.as_bytes().to_vec();
                bad_sig_bytes[0] ^= 0x01;
                let bad_sig = SignatureBytes::new(bad_sig_bytes);
                assert!(vk.verify(data, &bad_sig).is_err());

                let digest = crate::hash::sha256(data);
                assert!(matches!(
                    vk.verify_prehashed(digest.as_bytes(), &sig),
                    Err(Error::UnsupportedAlgorithm(_))
                ));

                assert!(VerificationKey::from_spki_with_scheme(&spki, other_scheme).is_err());
            }
        }

        #[test]
        fn ed25519_rfc8032_static_test_vector() {
            // RFC 8032 §7.1 TEST 2 (1-byte message 0x72)
            let raw_pk: [u8; 32] = [
                0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b,
                0x7e, 0xbc, 0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1,
                0x2a, 0xf4, 0x66, 0x0c,
            ];
            let sig_bytes: [u8; 64] = [
                0x92, 0xa0, 0x09, 0xa9, 0xf0, 0xd4, 0xca, 0xb8, 0x72, 0x0e, 0x82, 0x0b, 0x5f, 0x64,
                0x25, 0x40, 0xa2, 0xb2, 0x7b, 0x54, 0x16, 0x50, 0x3f, 0x8f, 0xb3, 0x76, 0x22, 0x23,
                0xeb, 0xdb, 0x69, 0xda, 0x08, 0x5a, 0xc1, 0xe4, 0x3e, 0x15, 0x99, 0x6e, 0x45, 0x8f,
                0x36, 0x13, 0xd0, 0xf1, 0x1d, 0x8c, 0x38, 0x7b, 0x2e, 0xae, 0xb4, 0x30, 0x2a, 0xee,
                0xb0, 0x0d, 0x29, 0x16, 0x12, 0xbb, 0x0c, 0x00,
            ];
            let spki = spki_der(ID_ED25519, None, &raw_pk);
            let vk = VerificationKey::from_spki(&spki).unwrap();
            let sig = SignatureBytes::new(sig_bytes.to_vec());
            assert!(vk.verify([0x72], &sig).is_ok());
            assert!(vk.verify([0x73], &sig).is_err());
        }

        #[test]
        fn ed25519_honest_key_passes_validation_and_verifies() {
            let data = b"honest ed25519 message";
            let (raw_pubkey, sig) = crate::aws_lc::test_support::sign_ed25519(data);
            validate_raw_public_key(SigningScheme::Ed25519, &raw_pubkey).unwrap();

            let spki = spki_der(ID_ED25519, None, &raw_pubkey);
            let vk = VerificationKey::from_spki(&spki).unwrap();
            vk.verify(data, &sig).unwrap();
            verify_signature(&spki, data, &sig, SigningScheme::Ed25519).unwrap();
            crate::webpki::ED25519
                .verify_signature(&raw_pubkey, data, sig.as_bytes())
                .unwrap();
        }

        /// The identity-point key is rejected by every verification entry point.
        #[test]
        fn ed25519_identity_key_rejected() {
            // RFC 8410 SPKI prefix || 0x01 || 0x00 * 31
            let spki = DerPublicKey::from_bytes(
                &hex::decode(
                    "302a300506032b6570032100\
                     0100000000000000000000000000000000000000000000000000000000000000",
                )
                .unwrap(),
            );
            let mut sig_bytes = vec![0u8; 64];
            sig_bytes[0] = 0x01;
            let sig = SignatureBytes::new(sig_bytes);

            let vk = VerificationKey::from_spki(&spki).unwrap();
            assert_eq!(vk.scheme(), SigningScheme::Ed25519);
            assert!(matches!(
                validate_raw_public_key(SigningScheme::Ed25519, vk.as_bytes()),
                Err(Error::InvalidKey(message)) if message == "Ed25519 public key is a small-order point"
            ));

            for msg in [&b""[..], b"message one", b"message two"] {
                // The backend on its own accepts this signature; the key
                // check is what rejects it below.
                default_provider()
                    .verify_raw(SigningScheme::Ed25519, vk.as_bytes(), msg, sig.as_bytes())
                    .unwrap();

                assert!(matches!(
                    vk.verify(msg, &sig),
                    Err(Error::Verification(message)) if message == "ED25519 signature invalid"
                ));
                assert!(matches!(
                    verify_signature(&spki, msg, &sig, SigningScheme::Ed25519),
                    Err(Error::Verification(message)) if message == "ED25519 signature invalid"
                ));
                assert!(crate::webpki::ED25519
                    .verify_signature(vk.as_bytes(), msg, sig.as_bytes())
                    .is_err());
            }
        }

        /// A key holder can make a signature with `R` = identity by setting
        /// `S = h * a`; the backend accepts it, the `R` check does not.
        #[test]
        fn ed25519_small_order_r_rejected() {
            use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, Scalar};

            let a = Scalar::from_bytes_mod_order([0x07; 32]);
            let public_key = (ED25519_BASEPOINT_POINT * a).compress().to_bytes();
            validate_raw_public_key(SigningScheme::Ed25519, &public_key).unwrap();

            let data = b"message signed with an identity R";
            let mut r = [0u8; 32];
            r[0] = 0x01;
            let h = Scalar::from_bytes_mod_order_wide(
                &default_provider().sha512(&[&r[..], &public_key, data].concat()),
            );
            let sig = SignatureBytes::new([r, (h * a).to_bytes()].concat());

            default_provider()
                .verify_raw(SigningScheme::Ed25519, &public_key, data, sig.as_bytes())
                .unwrap();

            let vk = VerificationKey::from_spki(&spki_der(ID_ED25519, None, &public_key)).unwrap();
            assert!(matches!(
                vk.verify(data, &sig),
                Err(Error::Verification(message)) if message == "Ed25519 signature R is a small-order point"
            ));
            assert!(crate::webpki::ED25519
                .verify_signature(&public_key, data, sig.as_bytes())
                .is_err());
        }

        #[test]
        fn ed25519ph_rfc8032_test_vector_and_rejection_cases() {
            // RFC 8032 §7.3 TEST (message = "abc", empty context)
            let raw_pk =
                hex::decode("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf")
                    .unwrap();
            let sig_bytes = hex::decode(
                "98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae41\
                 31f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406",
            )
            .unwrap();
            let spki = spki_der(ID_ED25519, None, &raw_pk);
            let sig = SignatureBytes::new(sig_bytes.clone());

            let vk =
                VerificationKey::from_spki_with_scheme(&spki, SigningScheme::Ed25519Ph).unwrap();
            assert_eq!(vk.scheme(), SigningScheme::Ed25519Ph);
            assert!(vk.scheme().supports_prehashed());
            assert_eq!(vk.scheme().hash_algorithm(), Some(HashAlgorithm::Sha2512));

            // Raw and prehashed verification both succeed on the RFC 8032 vector.
            vk.verify(b"abc", &sig).unwrap();
            let prehash = crate::hash::sha512(b"abc");
            vk.verify_prehashed(prehash.as_slice(), &sig).unwrap();
            verify_signature(&spki, b"abc", &sig, SigningScheme::Ed25519Ph).unwrap();
            verify_signature_prehashed(&spki, prehash.as_slice(), &sig, SigningScheme::Ed25519Ph)
                .unwrap();

            // Wrong message, wrong prehash, wrong digest length fail closed.
            assert!(vk.verify(b"abd", &sig).is_err());
            let wrong_prehash = crate::hash::sha512(b"abd");
            assert!(vk.verify_prehashed(wrong_prehash.as_slice(), &sig).is_err());
            let sha256_digest = crate::hash::sha256(b"abc");
            assert!(vk.verify_prehashed(sha256_digest.as_bytes(), &sig).is_err());

            // Tampered signature and wrong length fail closed.
            let mut tampered = sig_bytes.clone();
            tampered[0] ^= 0x01;
            assert!(vk.verify(b"abc", &SignatureBytes::new(tampered)).is_err());
            assert!(vk
                .verify(b"abc", &SignatureBytes::new(sig_bytes[..63].to_vec()))
                .is_err());

            // Non-canonical S (S + L) is rejected.
            let mut non_canonical_s = sig_bytes.clone();
            // Add Ed25519 group order L (little-endian) to S.
            const L: [u8; 32] = [
                0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
                0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x10,
            ];
            let mut carry = 0u16;
            for i in 0..32 {
                let sum = non_canonical_s[32 + i] as u16 + L[i] as u16 + carry;
                non_canonical_s[32 + i] = sum as u8;
                carry = sum >> 8;
            }
            assert!(vk
                .verify(b"abc", &SignatureBytes::new(non_canonical_s))
                .is_err());

            // Pure Ed25519 does not accept an Ed25519ph signature and vice versa.
            let vk_pure =
                VerificationKey::from_spki_with_scheme(&spki, SigningScheme::Ed25519).unwrap();
            assert!(vk_pure.verify(b"abc", &sig).is_err());

            let (pure_pk, pure_sig) = crate::aws_lc::test_support::sign_ed25519(b"abc");
            let pure_spki = spki_der(ID_ED25519, None, &pure_pk);
            let vk_ph_on_pure =
                VerificationKey::from_spki_with_scheme(&pure_spki, SigningScheme::Ed25519Ph)
                    .unwrap();
            assert!(vk_ph_on_pure.verify(b"abc", &pure_sig).is_err());
        }

        #[test]
        fn ed25519ph_small_order_key_and_r_rejected() {
            use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, Scalar};

            // Small-order public key rejected.
            let identity_spki = spki_der(
                ID_ED25519,
                None,
                &hex::decode(ED25519_SMALL_ORDER_KEYS[0]).unwrap(),
            );
            let vk_id =
                VerificationKey::from_spki_with_scheme(&identity_spki, SigningScheme::Ed25519Ph)
                    .unwrap();
            let mut dummy_sig = vec![0u8; 64];
            dummy_sig[0] = 0x01;
            assert!(vk_id
                .verify(b"msg", &SignatureBytes::new(dummy_sig))
                .is_err());

            // Signature with identity R (S = k * a) rejected.
            let a = Scalar::from_bytes_mod_order([0x07; 32]);
            let public_key = (ED25519_BASEPOINT_POINT * a).compress().to_bytes();
            let prehash = default_provider().sha512(b"message signed with identity R");
            let mut r = [0u8; 32];
            r[0] = 0x01;
            let mut hash_input = [0u8; 34 + 32 + 32 + 64];
            hash_input[..34].copy_from_slice(&ED25519PH_DOM2);
            hash_input[34..66].copy_from_slice(&r);
            hash_input[66..98].copy_from_slice(&public_key);
            hash_input[98..162].copy_from_slice(&prehash);
            let k = Scalar::from_bytes_mod_order_wide(&default_provider().sha512(&hash_input));
            let sig = SignatureBytes::new([r, (k * a).to_bytes()].concat());

            let spki = spki_der(ID_ED25519, None, &public_key);
            let vk =
                VerificationKey::from_spki_with_scheme(&spki, SigningScheme::Ed25519Ph).unwrap();
            assert!(matches!(
                vk.verify_prehashed(&prehash, &sig),
                Err(Error::Verification(message)) if message == "Ed25519 signature R is a small-order point"
            ));
        }

        #[test]
        fn test_ec_compressed_point_rejected() {
            // Compressed SEC1 point prefix (0x02) must be rejected.
            let mut compressed = [0u8; 33];
            compressed[0] = 0x02;
            let spki = spki_der(ID_EC_PUBLIC_KEY, Some(SECP_256_R_1), &compressed);
            let vk = VerificationKey::from_spki(&spki).unwrap();
            let dummy_sig =
                SignatureBytes::new(vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
            assert!(vk.verify(b"msg", &dummy_sig).is_err());
            let digest = crate::hash::sha256(b"msg");
            assert!(vk.verify_prehashed(digest.as_bytes(), &dummy_sig).is_err());
        }
    }
}
