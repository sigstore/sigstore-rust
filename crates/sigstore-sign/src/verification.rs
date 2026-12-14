//! Check service responses against the signing request and the instance root.

use crate::{Error, Result};
use sigstore_crypto::parse_certificate_info;
use sigstore_oidc::IdentityToken;
use sigstore_trust_root::TrustedRoot;
use sigstore_types::{
    ArtifactDigest, Bundle, DerCertificate, DerPublicKey, HashAlgorithm, Statement,
};
use sigstore_verify::{IdentityMatcher, VerificationPolicy, Verifier};

/// Check request-specific bindings before submitting the certificate to Rekor.
/// The complete chain and signed timestamps are checked on the assembled bundle.
pub(crate) fn check_certificate(
    leaf: &DerCertificate,
    key: &DerPublicKey,
    token: &IdentityToken,
) -> Result<()> {
    let info = parse_certificate_info(leaf)?;
    if &info.public_key != key {
        return Err(Error::CertificateKeyMismatch);
    }
    if info
        .ci_claims
        .token_subject
        .as_deref()
        .is_some_and(|subject| subject != token.subject())
    {
        return Err(Error::CertificateSubjectMismatch);
    }
    Ok(())
}

/// The caller supplied the statement, not the underlying files. Select one
/// supported subject to verify the signed envelope without reopening any file.
pub(crate) fn statement_digest(statement: &Statement) -> Result<ArtifactDigest> {
    for subject in &statement.subject {
        if let Some(hash) = &subject.digest.sha256 {
            return Ok(hash.into());
        }
        if let Some(hash) = &subject.digest.sha512 {
            return Ok(ArtifactDigest::new(
                HashAlgorithm::Sha2512,
                hash.as_bytes().as_slice(),
            )?);
        }
    }
    Err(Error::UnsupportedArtifact(
        "statement requires a SHA-256 or SHA-512 subject digest".into(),
    ))
}

pub(crate) struct ResponseVerifier {
    verifier: Verifier,
    policy: VerificationPolicy,
}

impl std::fmt::Debug for ResponseVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseVerifier")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl ResponseVerifier {
    pub(crate) fn new(root: &TrustedRoot, use_rekor: bool) -> Result<Self> {
        let mut policy = VerificationPolicy::any_identity();
        if !use_rekor {
            policy = policy.skip_tlog_unsafe();
            // The private GitHub instance runs neither Rekor nor a CT log.
            if root.ctlogs.is_empty() {
                policy = policy.skip_sct();
            }
        }
        Ok(Self {
            verifier: Verifier::new(root)?,
            policy,
        })
    }

    pub(crate) fn finish(
        &self,
        bundle: Bundle,
        digest: ArtifactDigest,
        token: &IdentityToken,
    ) -> Result<Bundle> {
        // For federated identities Fulcio records the upstream issuer. The
        // raw OIDC subject is not generally the certificate's SAN.
        let issuer = token
            .claims()
            .federated_claims
            .as_ref()
            .and_then(|claims| claims.connector_id.as_deref())
            .unwrap_or_else(|| token.issuer());
        let mut policy = self.policy.clone().require_issuer(issuer);
        if token.issuer() == "https://token.actions.githubusercontent.com" {
            if let Some(workflow) = &token.claims().job_workflow_ref {
                policy = policy.require_identity(IdentityMatcher::Uri(format!(
                    "https://github.com/{workflow}"
                )));
            }
        } else if let Some(email) = token.email() {
            policy = policy.require_identity(IdentityMatcher::Email(email.to_owned()));
        }
        self.verifier.verify(digest, &bundle, &policy)?;
        Ok(bundle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use serde_json::json;
    use sigstore_trust_root::SigstoreInstance;
    use sigstore_types::SignatureContent;

    fn token(mut claims: serde_json::Value) -> IdentityToken {
        claims["exp"] = json!(9999999999_i64);
        claims["sub"] = json!("opaque-subject");
        let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
        IdentityToken::from_jwt(&format!("header.{payload}.signature")).unwrap()
    }

    fn subject(bundle: &Bundle) -> ArtifactDigest {
        let SignatureContent::DsseEnvelope(dsse) = &bundle.content else {
            panic!("expected DSSE")
        };
        statement_digest(&serde_json::from_slice(dsse.payload.as_bytes()).unwrap()).unwrap()
    }

    #[test]
    fn blob_checks_key_identity_log_and_ca() {
        let bundle = Bundle::from_json(include_str!(
            "../../sigstore-verify/test_data/bundles/cosign-v3-blob.sigstore.json"
        ))
        .unwrap();
        let digest = ArtifactDigest::sha256(sigstore_crypto::sha256(include_bytes!(
            "../../sigstore-verify/test_data/bundles/cosign-v3-blob.txt"
        )));
        let token = token(
            json!({"iss":"https://oauth2.sigstore.dev/auth", "federated_claims":{"connector_id":"https://github.com/login/oauth"}, "email":"w.vollprecht@gmail.com"}),
        );
        let leaf = bundle.signing_certificate().unwrap();
        let key = parse_certificate_info(leaf).unwrap().public_key;
        check_certificate(leaf, &key, &token).unwrap();
        let other = sigstore_crypto::KeyPair::generate_ecdsa_p256()
            .unwrap()
            .public_key_der()
            .unwrap();
        assert!(matches!(
            check_certificate(leaf, &other, &token),
            Err(Error::CertificateKeyMismatch)
        ));

        let root = SigstoreInstance::PublicGood
            .embedded_trusted_root()
            .unwrap();
        let verifier = ResponseVerifier::new(&root, true).unwrap();
        verifier
            .finish(bundle.clone(), digest.clone(), &token)
            .unwrap();
        assert!(verifier
            .finish(
                bundle.clone(),
                sigstore_crypto::sha256(b"other").into(),
                &token
            )
            .is_err());
        let mut no_ca = root.clone();
        no_ca.certificate_authorities.clear();
        let mut no_log = root;
        no_log.tlogs.clear();
        for root in [no_ca, no_log] {
            let verifier = ResponseVerifier::new(&root, true).unwrap();
            assert!(matches!(
                verifier.finish(bundle.clone(), digest.clone(), &token),
                Err(Error::Verification(_))
            ));
        }
    }

    #[test]
    fn dsse_checks_workflow_identity() {
        let bundle = Bundle::from_json(include_str!(
            "../../sigstore-verify/test_data/bundles/conda-attestation.sigstore.json"
        ))
        .unwrap();
        let root = SigstoreInstance::PublicGood
            .embedded_trusted_root()
            .unwrap();
        let verifier = ResponseVerifier::new(&root, true).unwrap();
        let verify = |workflow: &str| {
            let token = token(
                json!({"iss":"https://token.actions.githubusercontent.com","job_workflow_ref":workflow}),
            );
            verifier.finish(bundle.clone(), subject(&bundle), &token)
        };
        verify("prefix-dev/sigstore-example/.github/workflows/action.yaml@refs/heads/main")
            .unwrap();
        assert!(verify("other/repo/.github/workflows/action.yaml@refs/heads/main").is_err());
    }

    #[test]
    fn rekor_v2_requires_a_trusted_timestamp() {
        let bundle = Bundle::from_json(include_str!(
            "../../sigstore-verify/test_data/bundles/conda-attestation-rekor2.sigstore.json"
        ))
        .unwrap();
        let mut root = SigstoreInstance::Staging.embedded_trusted_root().unwrap();
        let verify = |root: &TrustedRoot, issuer: &str, email: &str| {
            let token = token(json!({"iss":issuer, "email":email}));
            ResponseVerifier::new(root, true).unwrap().finish(
                bundle.clone(),
                subject(&bundle),
                &token,
            )
        };
        let issuer = "https://github.com/login/oauth";
        verify(&root, issuer, "jku@goto.fi").unwrap();
        assert!(verify(&root, issuer, "other@example.com").is_err());
        assert!(verify(&root, "https://other.example", "jku@goto.fi").is_err());
        root.timestamp_authorities.clear();
        assert!(verify(&root, issuer, "jku@goto.fi").is_err());
    }

    #[test]
    fn logless_policy_keeps_chain_and_tsa_checks() {
        let bundle = Bundle::from_json(include_str!(
            "../../sigstore-verify/test_data/bundles/github-private-attestation.sigstore.json"
        ))
        .unwrap();
        let mut root = SigstoreInstance::GitHub.embedded_trusted_root().unwrap();
        // This historical release fixture has no OIDC issuer extension.
        // Exercise the trust-domain policy separately from token matching.
        let verify = |root: &TrustedRoot, rekor| {
            let response = ResponseVerifier::new(root, rekor).unwrap();
            response
                .verifier
                .verify(subject(&bundle), &bundle, &response.policy)
        };
        verify(&root, false).unwrap();
        assert!(verify(&root, true).is_err());
        root.timestamp_authorities.clear();
        assert!(verify(&root, false).is_err());
    }
}
