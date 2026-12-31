//! High-level signing API
//!
//! This module provides the main entry point for signing artifacts with Sigstore.

use crate::error::{ConfigError, Error, Result, Service};
use futures_io::AsyncRead;
use sigstore_bundle::BundleV03;
use sigstore_crypto::{
    hash_async_reader, hash_reader_yielding, hash_yielding, KeyPair, Sha256Hasher, SigningScheme,
};
use sigstore_fulcio::reqwest;
use sigstore_fulcio::FulcioClient;
use sigstore_oidc::{DefaultAuthCallback, IdentityToken, OAuthClient, OAuthConfig};
use sigstore_rekor::{
    DsseEntry, HashedRekord, HashedRekordV2, RekorApiVersion, RekorClient, RekorV2Client,
    RekorV2KeyDetails,
};
use sigstore_trust_root::{ServiceSelector, SigningConfig as TufSigningConfig, SigstoreInstance};
use sigstore_tsa::TimestampClient;
use sigstore_types::{
    Artifact, Bundle, DerCertificate, DsseEnvelope, DsseSignature, HashAlgorithm, KeyId,
    KindVersion, PayloadBytes, Sha256Hash, SignatureBytes, Statement, Subject, TimestampToken,
    TransparencyLogEntry,
};

/// Start hashing a DSSE PAE without materializing the PAE in memory.
fn dsse_pae_hasher(payload_type: &str, payload_len: usize) -> Sha256Hasher {
    let mut hasher = Sha256Hasher::new();
    hasher.update(b"DSSEv1 ");
    hasher.update(payload_type.len().to_string().as_bytes());
    hasher.update(b" ");
    hasher.update(payload_type.as_bytes());
    hasher.update(b" ");
    hasher.update(payload_len.to_string().as_bytes());
    hasher.update(b" ");
    hasher
}

/// Hash a DSSE PAE in chunks without first allocating a full PAE copy.
async fn sha256_pae_yielding(payload_type: &str, payload: &[u8]) -> Sha256Hasher {
    let mut hasher = dsse_pae_hasher(payload_type, payload.len());
    hash_yielding(payload, std::slice::from_mut(&mut hasher)).await;
    hasher
}

/// Copy a DSSE payload into its owned envelope representation and hash its
/// PAE cooperatively, without allocating a full PAE copy.
async fn prepare_dsse_payload_yielding(
    payload_type: &str,
    data: &[u8],
) -> (PayloadBytes, Sha256Hasher) {
    struct CopyAndHash {
        payload: Vec<u8>,
        hasher: Sha256Hasher,
    }
    impl sigstore_crypto::HashUpdate for CopyAndHash {
        fn update(&mut self, data: &[u8]) {
            self.payload.extend_from_slice(data);
            self.hasher.update(data);
        }
    }
    let mut prepared = CopyAndHash {
        payload: Vec::with_capacity(data.len()),
        hasher: dsse_pae_hasher(payload_type, data.len()),
    };
    hash_yielding(data, std::slice::from_mut(&mut prepared)).await;
    (PayloadBytes::new(prepared.payload), prepared.hasher)
}

/// A transparency log and the API version it speaks.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RekorService {
    url: String,
    version: RekorApiVersion,
}

/// The services a signer submits to: Fulcio, optionally Rekor and a TSA,
/// plus the OIDC provider used to authenticate.
///
/// Build it from an instance's signing config (fetched through TUF or
/// embedded) or from explicit URLs. There is deliberately no default: the
/// caller always chooses the instance.
///
/// Most instances record every signature in a public Rekor log. GitHub's
/// artifact attestation instance ([`SigstoreInstance::GitHub`]), which GitHub
/// uses for private repositories, has no transparency log: its signing config
/// lists none, and its bundles carry an RFC 3161 timestamp instead, so that
/// the identity of a private repository is not published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningServices {
    fulcio_url: String,
    rekor: Option<RekorService>,
    tsa_url: Option<String>,
    oidc_url: Option<String>,
    signing_scheme: SigningScheme,
}

impl SigningServices {
    /// Submit to explicitly chosen Fulcio and Rekor v1 services, without a TSA
    /// or OIDC provider. Use the `with_*` methods to change either.
    pub fn new(fulcio_url: impl Into<String>, rekor_url: impl Into<String>) -> Self {
        Self {
            fulcio_url: fulcio_url.into(),
            rekor: Some(RekorService {
                url: rekor_url.into(),
                version: RekorApiVersion::V1,
            }),
            tsa_url: None,
            oidc_url: None,
            signing_scheme: SigningScheme::EcdsaP256Sha256,
        }
    }

    /// Submit to Fulcio and a TSA only, without recording the signature in a
    /// transparency log.
    ///
    /// The bundle's RFC 3161 timestamp is then the only evidence of when the
    /// signature was made. Verifiers must trust the instance's TSA and accept
    /// bundles without a log entry (for example with
    /// `sigstore_verify::VerificationPolicy::skip_tlog_unsafe`), which is only
    /// appropriate for instances that run no log, such as GitHub's.
    pub fn without_transparency_log(
        fulcio_url: impl Into<String>,
        tsa_url: impl Into<String>,
    ) -> Self {
        Self {
            fulcio_url: fulcio_url.into(),
            rekor: None,
            tsa_url: Some(tsa_url.into()),
            oidc_url: None,
            signing_scheme: SigningScheme::EcdsaP256Sha256,
        }
    }

    /// The services from a well-known instance's embedded signing config.
    ///
    /// Embedded snapshots go stale as instances add or retire services;
    /// prefer [`SigningContext::for_instance`], which fetches the current
    /// signing config through TUF.
    ///
    /// GitHub's instance ([`SigstoreInstance::GitHub`]) runs no transparency
    /// log, so its signing config lists none and the services only timestamp
    /// signatures with GitHub's TSA. That is the instance `actions/attest`
    /// signs with for private and internal repositories on github.com, so
    /// that nothing about the repository is published; its Fulcio only
    /// accepts GitHub Actions identity tokens.
    pub fn from_embedded(instance: SigstoreInstance) -> Result<Self> {
        Self::from_signing_config(&instance.embedded_signing_config()?)
    }

    /// Submit to this Rekor log, which speaks the given API version.
    ///
    /// URL and version are set together: v1 and v2 logs are separate
    /// services, so changing only the version would point at the wrong log.
    pub fn with_rekor(mut self, rekor_url: impl Into<String>, version: RekorApiVersion) -> Self {
        self.rekor = Some(RekorService {
            url: rekor_url.into(),
            version,
        });
        self
    }

    /// Request an RFC 3161 timestamp from this TSA (required for Rekor v2 and
    /// for signing without a transparency log).
    pub fn with_tsa_url(mut self, tsa_url: impl Into<String>) -> Self {
        self.tsa_url = Some(tsa_url.into());
        self
    }

    /// Authenticate against this OIDC provider (see
    /// [`SigningContext::authenticate`]).
    pub fn with_oidc_url(mut self, oidc_url: impl Into<String>) -> Self {
        self.oidc_url = Some(oidc_url.into());
        self
    }

    /// The Fulcio URL.
    pub fn fulcio_url(&self) -> &str {
        &self.fulcio_url
    }

    /// The Rekor URL, or `None` when signatures are not recorded in a
    /// transparency log.
    pub fn rekor_url(&self) -> Option<&str> {
        self.rekor.as_ref().map(|rekor| rekor.url.as_str())
    }

    /// The Rekor API version used with [`Self::rekor_url`].
    pub fn rekor_api_version(&self) -> Option<RekorApiVersion> {
        self.rekor.as_ref().map(|rekor| rekor.version)
    }

    /// The TSA URL, if timestamps are requested.
    pub fn tsa_url(&self) -> Option<&str> {
        self.tsa_url.as_deref()
    }

    /// The OIDC provider URL, if one is configured.
    pub fn oidc_url(&self) -> Option<&str> {
        self.oidc_url.as_deref()
    }

    /// The signing scheme (currently always ECDSA P-256 with SHA-256).
    pub fn signing_scheme(&self) -> SigningScheme {
        self.signing_scheme
    }

    /// Create configuration from a Sigstore signing config, for example one
    /// fetched with [`TufSigningConfig::from_tuf`].
    ///
    /// This extracts the best available endpoints from the signing config,
    /// preferring higher API versions when available. Requires an eligible
    /// Fulcio and TSA endpoint, and supports only ANY or EXACT with count 1;
    /// other counts are rejected rather than silently reduced to a single
    /// service.
    ///
    /// A config that lists a transparency log (`rekorTlogUrls`) or says how
    /// to use one (`rekorTlogConfig`) requires an eligible Rekor endpoint, so
    /// that a damaged or outdated config never silently yields bundles
    /// without a log entry. Only a config with neither, such as GitHub's,
    /// signs without a transparency log; its bundles then rely on the TSA
    /// timestamp alone.
    ///
    /// # Arguments
    ///
    /// * `signing_config` - The signing config to select services from
    pub fn from_signing_config(signing_config: &TufSigningConfig) -> Result<Self> {
        Self::from_signing_config_with_rekor_version(signing_config, None)
    }

    /// Create configuration from a Sigstore signing config with optional forced
    /// Rekor version
    ///
    /// The Rekor endpoint is always selected from `signing_config`, so the chosen
    /// instance (production, staging, or custom) is preserved. See
    /// [`Self::from_signing_config`] for when a Rekor endpoint is required.
    ///
    /// # Arguments
    ///
    /// * `signing_config` - The signing config to select services from
    /// * `force_rekor_version` - If Some, select a Rekor endpoint with this API
    ///   version from `signing_config`; returns an error if none is available.
    pub fn from_signing_config_with_rekor_version(
        signing_config: &TufSigningConfig,
        force_rekor_version: Option<RekorApiVersion>,
    ) -> Result<Self> {
        let eligible =
            signing_config.eligible_services(force_rekor_version.map(RekorApiVersion::major));
        let requires_log = signing_config.rekor_tlog_config.is_some()
            || !signing_config.rekor_tlog_urls.is_empty()
            || force_rekor_version.is_some();
        let rekor = if requires_log {
            Some(Self::select_rekor(
                signing_config,
                &eligible.rekor,
                force_rekor_version,
            )?)
        } else {
            None
        };

        // This signer submits to one TSA.
        check_single_service_requirement(
            Service::Tsa,
            signing_config.tsa_config.as_ref(),
            &eligible.tsa,
        )?;

        let fulcio_url = eligible
            .fulcio
            .first()
            .map(|e| e.url.clone())
            .ok_or(ConfigError::MissingService(Service::Fulcio))?;
        let tsa_url = Some(
            eligible
                .tsa
                .first()
                .map(|e| e.url.clone())
                .ok_or(ConfigError::MissingService(Service::Tsa))?,
        );
        let oidc_url = eligible.oidc.first().map(|e| e.url.clone());

        let services = Self {
            fulcio_url,
            rekor,
            tsa_url,
            oidc_url,
            signing_scheme: SigningScheme::EcdsaP256Sha256,
        };
        services.validate()?;
        Ok(services)
    }

    /// The Rekor log of `signing_config` to submit to.
    fn select_rekor(
        signing_config: &TufSigningConfig,
        eligible: &[&sigstore_trust_root::ServiceEndpoint],
        force_rekor_version: Option<RekorApiVersion>,
    ) -> Result<RekorService> {
        // This signer submits to one Rekor. Reject a requirement it cannot
        // satisfy before discarding the TUF service-selection metadata.
        // ALL applies to the highest compatible API version only.
        let preferred = eligible.first();
        let same_version = eligible.partition_point(|candidate| {
            preferred.is_some_and(|first| candidate.major_api_version == first.major_api_version)
        });
        check_single_service_requirement(
            Service::Rekor,
            signing_config.rekor_tlog_config.as_ref(),
            &eligible[..same_version],
        )?;

        if let Some(rekor) = preferred {
            let version = RekorApiVersion::from_major(rekor.major_api_version).ok_or(
                ConfigError::UnsupportedRekorVersion(rekor.major_api_version),
            )?;
            Ok(RekorService {
                url: rekor.url.clone(),
                version,
            })
        } else if let Some(version) = force_rekor_version {
            Err(ConfigError::MissingRekorVersion(version).into())
        } else {
            Err(ConfigError::MissingService(Service::Rekor).into())
        }
    }

    /// Validate that the configured services can produce a verifiable bundle.
    pub fn validate(&self) -> Result<()> {
        validate_configuration(
            self.signing_scheme,
            self.rekor_api_version(),
            self.tsa_url.as_deref(),
        )
    }
}

/// Check that a TUF service requirement can be met by submitting to one service.
///
/// `eligible` are the endpoints the signer could choose from. An absent
/// requirement means ANY. ANY and EXACT
/// with count 1 are satisfiable; ALL is satisfiable only when the eligible
/// endpoints belong to a single operator. UNDEFINED and unknown selectors are
/// rejected rather than guessed.
fn check_single_service_requirement(
    service: Service,
    config: Option<&sigstore_trust_root::ServiceConfiguration>,
    eligible: &[&sigstore_trust_root::ServiceEndpoint],
) -> Result<()> {
    let Some(config) = config else {
        return Ok(());
    };
    let unsatisfiable = || {
        Error::from(ConfigError::UnsatisfiableSelector {
            service,
            selector: config.selector,
            count: config.count,
        })
    };
    match config.selector {
        ServiceSelector::Any => Ok(()),
        ServiceSelector::Exact if config.count == Some(1) => Ok(()),
        ServiceSelector::Exact => Err(unsatisfiable()),
        ServiceSelector::All => {
            // Endpoints without an operator cannot be shown to share one.
            let mut operators = eligible.iter().map(|e| e.operator.as_deref());
            let single_operator = match operators.next() {
                None => true,
                Some(None) => eligible.len() == 1,
                Some(Some(first)) => operators.all(|op| op == Some(first)),
            };
            if single_operator {
                Ok(())
            } else {
                Err(unsatisfiable())
            }
        }
        _ => Err(unsatisfiable()),
    }
}

fn validate_configuration(
    scheme: SigningScheme,
    rekor: Option<RekorApiVersion>,
    tsa: Option<&str>,
) -> Result<()> {
    if scheme != SigningScheme::EcdsaP256Sha256 {
        return Err(ConfigError::UnsupportedScheme(scheme).into());
    }
    // Only a Rekor v1 entry carries an integrated time; anything else needs a
    // TSA timestamp to establish when the certificate was used.
    if rekor != Some(RekorApiVersion::V1) && tsa.is_none() {
        return Err(ConfigError::TimestampAuthorityRequired.into());
    }
    Ok(())
}

/// Convert a Rekor v1 response into a bundle entry. A response that does
/// not convert is Rekor's fault, so it is reported as a Rekor error.
fn to_bundle_entry(
    entry: &sigstore_rekor::LogEntry,
    kind_version: KindVersion,
) -> Result<TransparencyLogEntry> {
    entry
        .to_bundle_entry(kind_version)
        .map_err(|e| sigstore_rekor::Error::InvalidResponse(e.to_string()).into())
}

/// Entry point for signing: the services to use and how to reach them.
///
/// ```no_run
/// # #[cfg(feature = "tuf")]
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// use sigstore_sign::SigningContext;
///
/// // Fetch the current public-good signing config through TUF and
/// // authenticate with its OIDC provider.
/// let signer = SigningContext::production().await?.authenticate().await?;
/// let bundle = signer.sign(b"hello world").await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct SigningContext {
    services: SigningServices,
    http_client: Option<reqwest::Client>,
}

impl SigningContext {
    /// Sign with explicitly chosen services.
    pub fn new(services: SigningServices) -> Self {
        Self {
            services,
            http_client: None,
        }
    }

    /// Sign with a well-known instance, using its current signing config
    /// fetched and verified through TUF.
    ///
    /// An instance that publishes no signing config through TUF, such as
    /// [`SigstoreInstance::GitHub`], uses its embedded signing config
    /// ([`SigningServices::from_embedded`]) without contacting TUF.
    #[cfg(feature = "tuf")]
    pub async fn for_instance(instance: SigstoreInstance) -> Result<Self> {
        if !instance.publishes_signing_config() {
            return Self::from_embedded(instance);
        }
        Self::from_tuf(instance.tuf_config()).await
    }

    /// Sign with the public-good instance (signing config fetched through TUF).
    #[cfg(feature = "tuf")]
    pub async fn production() -> Result<Self> {
        Self::for_instance(SigstoreInstance::PublicGood).await
    }

    /// Sign with the staging instance (signing config fetched through TUF).
    #[cfg(feature = "tuf")]
    pub async fn staging() -> Result<Self> {
        Self::for_instance(SigstoreInstance::Staging).await
    }

    /// Sign with the instance a TUF configuration points to, for example a
    /// custom instance or one fetched through a caller-configured HTTP client
    /// ([`TufConfig::with_http_client`](sigstore_trust_root::TufConfig::with_http_client)).
    #[cfg(feature = "tuf")]
    pub async fn from_tuf(config: sigstore_trust_root::TufConfig) -> Result<Self> {
        let signing_config = TufSigningConfig::from_tuf(config).await?;
        Ok(Self::new(SigningServices::from_signing_config(
            &signing_config,
        )?))
    }

    /// Sign with a well-known instance's embedded signing config snapshot,
    /// without network access to TUF. See [`SigningServices::from_embedded`].
    pub fn from_embedded(instance: SigstoreInstance) -> Result<Self> {
        Ok(Self::new(SigningServices::from_embedded(instance)?))
    }

    /// Talk to Fulcio, Rekor, the TSA and the OIDC provider through a
    /// caller-configured HTTP client (timeouts, proxies, TLS roots, user
    /// agent). Without one, each service client uses its own default.
    pub fn with_http_client(mut self, client: reqwest::Client) -> Self {
        self.http_client = Some(client);
        self
    }

    /// The services signatures are submitted to.
    pub fn services(&self) -> &SigningServices {
        &self.services
    }

    /// Create a signer for an identity token obtained elsewhere (for example
    /// an ambient CI token, see
    /// [`IdentityToken::detect_ambient`](sigstore_oidc::IdentityToken::detect_ambient)).
    pub fn signer(&self, identity_token: IdentityToken) -> Signer {
        Signer {
            identity_token,
            signing_scheme: self.services.signing_scheme,
            fulcio_url: self.services.fulcio_url.clone(),
            rekor: self.services.rekor.clone(),
            tsa_url: self.services.tsa_url.clone(),
            http_client: self.http_client.clone(),
        }
    }

    /// Authenticate interactively with the configured OIDC provider and
    /// create a signer for the resulting identity.
    ///
    /// Opens a browser (with the `browser` feature) or prompts for an
    /// out-of-band code, using
    /// [`DefaultAuthCallback`](sigstore_oidc::DefaultAuthCallback).
    pub async fn authenticate(&self) -> Result<Signer> {
        let oidc_url = self
            .services
            .oidc_url()
            .ok_or(ConfigError::MissingService(Service::Oidc))?;
        let config = OAuthConfig::dex(oidc_url);
        let client = match &self.http_client {
            Some(http) => OAuthClient::with_http_client(config, http.clone()),
            None => OAuthClient::new(config)?,
        };
        let token = client.authenticate(DefaultAuthCallback).await?;
        Ok(self.signer(token))
    }
}

/// A signer for creating Sigstore signatures
///
/// Its `Debug` output does not include the identity token.
#[derive(Debug, Clone)]
pub struct Signer {
    identity_token: IdentityToken,
    signing_scheme: SigningScheme,
    fulcio_url: String,
    rekor: Option<RekorService>,
    tsa_url: Option<String>,
    http_client: Option<reqwest::Client>,
}

impl Signer {
    fn fulcio_client(&self) -> Result<FulcioClient> {
        let mut builder = FulcioClient::builder(&self.fulcio_url);
        if let Some(http) = &self.http_client {
            builder = builder.with_http_client(http.clone());
        }
        Ok(builder.build()?)
    }

    fn rekor_client(rekor_url: &str, http_client: Option<&reqwest::Client>) -> Result<RekorClient> {
        let mut builder = RekorClient::builder(rekor_url);
        if let Some(http) = http_client {
            builder = builder.with_http_client(http.clone());
        }
        Ok(builder.build()?)
    }

    fn rekor_v2_client(
        rekor_url: &str,
        http_client: Option<&reqwest::Client>,
    ) -> Result<RekorV2Client> {
        let mut builder = RekorV2Client::builder(rekor_url);
        if let Some(http) = http_client {
            builder = builder.with_http_client(http.clone());
        }
        Ok(builder.build()?)
    }

    fn tsa_client(&self, tsa_url: &str) -> Result<TimestampClient> {
        let mut builder = TimestampClient::builder(tsa_url);
        if let Some(http) = &self.http_client {
            builder = builder.with_http_client(http.clone());
        }
        Ok(builder.build()?)
    }

    /// Sign an artifact and return a Sigstore bundle (hashedrekord format)
    ///
    /// This creates a hashedrekord bundle that includes a signature over the artifact.
    /// The artifact can be provided as raw bytes or as an `Artifact` enum.
    ///
    /// A pre-computed digest is trusted as the identity of the artifact and
    /// signed directly in prehashed mode; the library cannot check it against
    /// bytes it was not given.
    ///
    /// # Executor behavior
    ///
    /// Hashing the artifact is CPU-bound work that runs on the current task.
    /// To keep a large artifact from monopolizing the async executor thread,
    /// the SHA-256 digest is computed incrementally in 64 KiB chunks with a
    /// yield to the executor between chunks. The ECDSA signature is then
    /// produced over the precomputed digest and verifies identically to a
    /// signature over the raw artifact, so signing cost does not scale with
    /// the artifact size.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use sigstore_sign::{SigningContext, Signer};
    /// use sigstore_oidc::IdentityToken;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let context = SigningContext::from_embedded(sigstore_sign::SigstoreInstance::PublicGood)?;
    /// let token = IdentityToken::from_jwt("header.payload.signature")?;
    /// let signer = context.signer(token);
    /// let artifact = b"hello world";
    /// let bundle = signer.sign(artifact.as_slice()).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn sign<'a>(&self, artifact: impl Into<Artifact<'a>>) -> Result<Bundle> {
        self.validate_configuration()?;
        let artifact_hash = match artifact.into() {
            Artifact::Blob(blob) => {
                let mut hasher = Sha256Hasher::new();
                hash_yielding(blob, std::slice::from_mut(&mut hasher)).await;
                hasher.finalize()
            }
            Artifact::Digest(digest) => {
                if digest.algorithm() != HashAlgorithm::Sha2256 {
                    return Err(Error::UnsupportedArtifact(format!(
                        "hashedrekord signing requires a SHA-256 artifact digest, got {}",
                        digest.algorithm()
                    )));
                }
                Sha256Hash::try_from(digest.as_bytes())?
            }
            other => {
                return Err(Error::UnsupportedArtifact(format!(
                    "unsupported artifact input: {other:?}"
                )))
            }
        };
        self.sign_sha256(artifact_hash).await
    }

    /// Sign an artifact read synchronously to EOF in constant memory.
    ///
    /// Reads happen while this future is polled and may block its executor
    /// thread. Async applications should prefer [`Signer::sign_async_reader`].
    pub async fn sign_reader(&self, reader: impl std::io::Read) -> Result<Bundle> {
        self.validate_configuration()?;
        let mut hasher = Sha256Hasher::new();
        hash_reader_yielding(reader, std::slice::from_mut(&mut hasher))
            .await
            .map_err(Error::ArtifactRead)?;
        self.sign_sha256(hasher.finalize()).await
    }

    /// Sign an artifact read asynchronously to EOF in constant memory.
    pub async fn sign_async_reader(&self, reader: impl AsyncRead + Unpin) -> Result<Bundle> {
        self.validate_configuration()?;
        let mut hasher = Sha256Hasher::new();
        hash_async_reader(reader, std::slice::from_mut(&mut hasher))
            .await
            .map_err(Error::ArtifactRead)?;
        self.sign_sha256(hasher.finalize()).await
    }

    /// Sign an already hashed artifact.
    ///
    /// Callers validate the configuration before hashing so a misconfigured
    /// signer fails immediately rather than after streaming a large artifact.
    async fn sign_sha256(&self, artifact_hash: Sha256Hash) -> Result<Bundle> {
        // 1. Generate ephemeral key pair
        let key_pair = self.generate_ephemeral_keypair()?;

        // 2. Get signing certificate from Fulcio
        let leaf_cert_der = self.request_certificate(&key_pair).await?;

        // 3. Sign the already prepared digest.
        let signature = key_pair.sign_digest(&artifact_hash)?;

        // 4. Create Rekor entry (with certificate, not just public key), unless
        //    the instance keeps no transparency log
        let tlog_entry = match &self.rekor {
            Some(rekor) => Some(
                self.create_rekor_entry(rekor, &artifact_hash, &signature, &leaf_cert_der)
                    .await?,
            ),
            None => None,
        };

        // 5. Get timestamp from TSA (required for Rekor v2 and without a log)
        let timestamp = if let Some(tsa_url) = &self.tsa_url {
            Some(self.request_timestamp(tsa_url, &signature).await?)
        } else {
            None
        };

        // 6. Build bundle
        let mut bundle =
            BundleV03::with_certificate_and_signature(leaf_cert_der, signature, artifact_hash);
        if let Some(entry) = tlog_entry {
            bundle = bundle.with_tlog_entry(entry);
        }

        if let Some(ts) = timestamp {
            bundle = bundle.with_rfc3161_timestamp(ts);
        }

        Ok(bundle.into_bundle())
    }

    /// Generate an ephemeral key pair based on the configured signing scheme
    fn generate_ephemeral_keypair(&self) -> Result<KeyPair> {
        match self.signing_scheme {
            SigningScheme::EcdsaP256Sha256 => Ok(KeyPair::generate_ecdsa_p256()?),
            scheme => Err(ConfigError::UnsupportedScheme(scheme).into()),
        }
    }

    /// Request a signing certificate from Fulcio
    ///
    /// Returns the leaf certificate as DerCertificate.
    async fn request_certificate(&self, key_pair: &KeyPair) -> Result<DerCertificate> {
        // Create Fulcio client and request certificate
        let fulcio = self.fulcio_client()?;
        let cert_response = fulcio
            .create_signing_certificate(&self.identity_token, key_pair)
            .await?;

        // Get the leaf certificate (v0.3 bundles use single cert, not chain)
        Ok(cert_response.leaf_certificate().clone())
    }

    /// Create a Rekor entry for the signed artifact
    async fn create_rekor_entry(
        &self,
        rekor_service: &RekorService,
        artifact_hash: &Sha256Hash,
        signature: &SignatureBytes,
        certificate: &DerCertificate,
    ) -> Result<TransparencyLogEntry> {
        let http = self.http_client.as_ref();
        match rekor_service.version {
            RekorApiVersion::V1 => {
                let rekor = Self::rekor_client(&rekor_service.url, http)?;
                let request = HashedRekord::new(artifact_hash, signature, certificate);
                let entry = rekor.create_entry(request).await?;
                to_bundle_entry(&entry, KindVersion::HashedRekordV001)
            }
            RekorApiVersion::V2 => {
                let rekor = Self::rekor_v2_client(&rekor_service.url, http)?;
                let request = HashedRekordV2::new_with_certificate(
                    artifact_hash,
                    signature,
                    certificate,
                    self.rekor_v2_key_details()?,
                );
                Ok(rekor.create_entry(request).await?)
            }
            other => Err(ConfigError::UnsupportedRekorVersion(other.major()).into()),
        }
    }

    /// Request a timestamp from the Timestamp Authority
    async fn request_timestamp(
        &self,
        tsa_url: &str,
        signature: &SignatureBytes,
    ) -> Result<TimestampToken> {
        let tsa = self.tsa_client(tsa_url)?;
        tsa.timestamp_signature(signature)
            .await
            .map_err(Error::from)
    }

    /// Sign an attestation (DSSE envelope with in-toto statement)
    ///
    /// This creates a GitHub-style attestation bundle with a DSSE envelope containing
    /// an in-toto statement. Unlike `sign()`, this method doesn't need the raw artifact
    /// bytes - only the artifact name and digest.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use sigstore_sign::{SigningContext, Attestation};
    /// use sigstore_oidc::IdentityToken;
    /// use sigstore_types::Sha256Hash;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let context = SigningContext::from_embedded(sigstore_sign::SigstoreInstance::PublicGood)?;
    /// let token = IdentityToken::from_jwt("header.payload.signature")?;
    /// let signer = context.signer(token);
    ///
    /// // Create attestation with pre-computed digest (no raw bytes needed!)
    /// let digest = Sha256Hash::from_hex("54303491a8418fbed24344b51354618c29b43bf282ceb433af65e2299f9271f")?;
    /// let attestation = Attestation::new(
    ///     "https://example.com/attestation-type/v1",
    ///     serde_json::json!({"key": "value"})
    /// )
    /// .add_subject("my-package-1.0.0.tar.gz", digest);
    ///
    /// let bundle = signer.sign_attestation(attestation).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn sign_attestation(&self, attestation: Attestation) -> Result<Bundle> {
        let statement = attestation.build_statement();
        let statement_json = serde_json::to_vec(&statement).map_err(Error::InvalidStatement)?;

        self.sign_raw_statement(&statement_json).await
    }

    /// Sign a pre-existing raw in-toto statement
    ///
    /// This creates a DSSE bundle with the given statement bytes.
    /// The given bytes are used as-is as the in-toto statement: caller is responsible
    /// for the content of the statement.
    ///
    /// # Executor behavior
    ///
    /// The DSSE pre-authentication encoding (PAE) of the statement is hashed
    /// incrementally with yields to the executor between chunks, and the
    /// signature is produced over the precomputed digest, as in
    /// [`sign`](Self::sign). Validating the statement JSON still runs
    /// synchronously on the current task; statements are expected to be small
    /// (metadata, not artifact contents).
    pub async fn sign_raw_statement(&self, statement_bytes: &[u8]) -> Result<Bundle> {
        self.validate_configuration()?;
        // Reject an invalid statement before asking Fulcio for a certificate.
        serde_json::from_slice::<Statement>(statement_bytes).map_err(Error::InvalidStatement)?;

        // Generate ephemeral key, get a signing certificate for it
        let key_pair = self.generate_ephemeral_keypair()?;
        let leaf_cert_der = self.request_certificate(&key_pair).await?;

        // Copy the payload and hash its PAE in one cooperative pass, without
        // allocating a second, full-size PAE buffer.
        let payload_type = "application/vnd.in-toto+json".to_string();
        let (payload, hasher) = prepare_dsse_payload_yielding(&payload_type, statement_bytes).await;
        let (_pae_hash, signature) = key_pair.sign_prehashed(hasher)?;

        let dsse_envelope = DsseEnvelope::new(
            payload_type,
            payload,
            DsseSignature::new(signature.clone(), KeyId::default()),
        );

        // Create and submit DSSE Rekor entry, unless the instance keeps no
        // transparency log
        let tlog_entry = match &self.rekor {
            Some(rekor) => Some(
                self.create_dsse_rekor_entry(rekor, &dsse_envelope, &leaf_cert_der)
                    .await?,
            ),
            None => None,
        };

        // Get timestamp from TSA (required for Rekor v2 and without a log)
        let timestamp = if let Some(tsa_url) = &self.tsa_url {
            Some(self.request_timestamp(tsa_url, &signature).await?)
        } else {
            None
        };

        // Build bundle with DSSE envelope
        let mut bundle = BundleV03::with_certificate_and_dsse(leaf_cert_der, dsse_envelope);
        if let Some(entry) = tlog_entry {
            bundle = bundle.with_tlog_entry(entry);
        }

        if let Some(ts) = timestamp {
            bundle = bundle.with_rfc3161_timestamp(ts);
        }

        Ok(bundle.into_bundle())
    }

    /// Create a DSSE Rekor entry
    async fn create_dsse_rekor_entry(
        &self,
        rekor_service: &RekorService,
        envelope: &DsseEnvelope,
        certificate: &DerCertificate,
    ) -> Result<TransparencyLogEntry> {
        let http = self.http_client.as_ref();
        match rekor_service.version {
            RekorApiVersion::V1 => {
                let rekor = Self::rekor_client(&rekor_service.url, http)?;
                let request = DsseEntry::new(envelope, certificate)?;
                let entry = rekor.create_dsse_entry(request).await?;
                to_bundle_entry(&entry, KindVersion::DsseV001)
            }
            RekorApiVersion::V2 => {
                let rekor = Self::rekor_v2_client(&rekor_service.url, http)?;
                let hash = sha256_pae_yielding(&envelope.payload_type, envelope.payload.as_bytes())
                    .await
                    .finalize();
                let request = HashedRekordV2::new_with_certificate(
                    &hash,
                    &envelope.signature.sig,
                    certificate,
                    self.rekor_v2_key_details()?,
                );
                Ok(rekor.create_entry(request).await?)
            }
            other => Err(ConfigError::UnsupportedRekorVersion(other.major()).into()),
        }
    }

    fn validate_configuration(&self) -> Result<()> {
        validate_configuration(
            self.signing_scheme,
            self.rekor.as_ref().map(|rekor| rekor.version),
            self.tsa_url.as_deref(),
        )
    }

    fn rekor_v2_key_details(&self) -> Result<RekorV2KeyDetails> {
        match self.signing_scheme {
            SigningScheme::EcdsaP256Sha256 => Ok(RekorV2KeyDetails::PkixEcdsaP256Sha256),
            scheme => Err(ConfigError::UnsupportedScheme(scheme).into()),
        }
    }
}

/// An attestation to be signed (in-toto statement)
///
/// Attestations are used to make claims about artifacts without needing the raw
/// artifact bytes. Each attestation contains:
/// - One or more subjects (artifacts) identified by name and digest
/// - A predicate type URI identifying the attestation format
/// - The predicate content (attestation-specific data)
///
/// # Example
///
/// ```
/// use sigstore_sign::Attestation;
/// use sigstore_types::Sha256Hash;
///
/// let digest = Sha256Hash::from_hex(
///     "54303491a8418fbed24344b51354618c29b43bf282ceb433af65e2299f9271ff"
/// ).unwrap();
///
/// let attestation = Attestation::new(
///     "https://slsa.dev/provenance/v1",
///     serde_json::json!({
///         "buildType": "https://example.com/build/v1",
///         "builder": {"id": "https://github.com/actions/runner"}
///     })
/// )
/// .add_subject("my-package-1.0.0.tar.gz", digest);
/// ```
#[derive(Debug, Clone)]
pub struct Attestation {
    /// Subjects (artifacts being attested about)
    subjects: Vec<Subject>,
    /// Predicate type URI
    predicate_type: String,
    /// Predicate content
    predicate: serde_json::Value,
}

impl Attestation {
    /// Create a new attestation with the given predicate type and content
    pub fn new(predicate_type: impl Into<String>, predicate: serde_json::Value) -> Self {
        Self {
            subjects: Vec::new(),
            predicate_type: predicate_type.into(),
            predicate,
        }
    }

    /// Add a subject to the attestation.
    ///
    /// `digest` is a [`Sha256Hash`], a [`Sha512Hash`](sigstore_types::Sha512Hash),
    /// or a [`Digest`](sigstore_types::Digest) with several algorithms.
    pub fn add_subject(
        mut self,
        name: impl Into<String>,
        digest: impl Into<sigstore_types::Digest>,
    ) -> Self {
        self.subjects.push(Subject::new(name, digest.into()));
        self
    }

    /// Add multiple subjects at once
    pub fn with_subjects<N, D>(mut self, subjects: impl IntoIterator<Item = (N, D)>) -> Self
    where
        N: Into<String>,
        D: Into<sigstore_types::Digest>,
    {
        self.subjects.extend(
            subjects
                .into_iter()
                .map(|(name, digest)| Subject::new(name, digest.into())),
        );
        self
    }

    /// Build the in-toto statement
    fn build_statement(self) -> sigstore_types::Statement {
        sigstore_types::Statement::new(self.subjects, self.predicate_type, self.predicate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigstore_trust_root::{
        SIGSTORE_GITHUB_SIGNING_CONFIG, SIGSTORE_PRODUCTION_SIGNING_CONFIG,
        SIGSTORE_STAGING_SIGNING_CONFIG,
    };

    #[test]
    fn embedded_services_come_from_the_instance() {
        let production = SigningServices::from_embedded(SigstoreInstance::PublicGood).unwrap();
        assert_eq!(production.fulcio_url(), "https://fulcio.sigstore.dev");
        assert!(production.tsa_url().is_some() && production.oidc_url().is_some());
        let staging = SigningServices::from_embedded(SigstoreInstance::Staging).unwrap();
        assert!(staging.fulcio_url().contains("sigstage.dev"));
        let github = SigningServices::from_embedded(SigstoreInstance::GitHub).unwrap();
        assert_eq!(github.fulcio_url(), "https://fulcio.githubapp.com");

        let explicit = SigningServices::new("https://fulcio.example", "https://rekor.example");
        assert_eq!(explicit.rekor_api_version(), Some(RekorApiVersion::V1));
        assert_eq!(explicit.tsa_url(), None);
        assert_eq!(explicit.oidc_url(), None);
    }

    #[test]
    fn tuf_service_requirements_are_not_silently_reduced() {
        let baseline = TufSigningConfig::from_json(SIGSTORE_PRODUCTION_SIGNING_CONFIG).unwrap();
        for tsa in [false, true] {
            let expected = if tsa { Service::Tsa } else { Service::Rekor };
            for count in [None, Some(0), Some(1), Some(2), Some(u32::MAX)] {
                let mut tuf = baseline.clone();
                // Even enough distinct operators cannot be represented by this signer.
                let endpoints = if tsa {
                    &mut tuf.tsa_urls
                } else {
                    &mut tuf.rekor_tlog_urls
                };
                let mut second = endpoints[0].clone();
                second.url.push_str("/second");
                second.operator = Some("second.example".into());
                endpoints.push(second);
                let requirement = if tsa {
                    &mut tuf.tsa_config
                } else {
                    &mut tuf.rekor_tlog_config
                };
                let requirement = requirement.get_or_insert_with(Default::default);
                requirement.selector = ServiceSelector::Exact;
                requirement.count = count;
                // Neither conversion entry point may discard the requirement.
                for version in [None, Some(RekorApiVersion::V1)] {
                    let result =
                        SigningServices::from_signing_config_with_rekor_version(&tuf, version);
                    assert_eq!(
                        result.is_ok(),
                        count == Some(1),
                        "tsa={tsa}, count={count:?}"
                    );
                    if let Err(error) = result {
                        assert!(
                            matches!(
                                error,
                                Error::Config(ConfigError::UnsatisfiableSelector { service, .. })
                                    if service == expected
                            ),
                            "{error}"
                        );
                    }
                }
                assert_eq!(
                    SigningServices::from_signing_config(&tuf).is_ok(),
                    count == Some(1)
                );
            }
        }
    }

    #[test]
    fn tuf_all_and_undefined_selectors_are_not_silently_reduced() {
        let baseline = TufSigningConfig::from_json(SIGSTORE_PRODUCTION_SIGNING_CONFIG).unwrap();
        for tsa in [false, true] {
            let expected = if tsa { Service::Tsa } else { Service::Rekor };
            let with_selector = |selector, second_operator: Option<&str>| {
                let mut tuf = baseline.clone();
                let (requirement, endpoints) = if tsa {
                    (&mut tuf.tsa_config, &mut tuf.tsa_urls)
                } else {
                    (&mut tuf.rekor_tlog_config, &mut tuf.rekor_tlog_urls)
                };
                let requirement = requirement.get_or_insert_with(Default::default);
                requirement.selector = selector;
                if let Some(operator) = second_operator {
                    let mut second = endpoints[0].clone();
                    second.url.push_str("/second");
                    second.operator = Some(operator.into());
                    endpoints.push(second);
                }
                SigningServices::from_signing_config(&tuf)
            };

            // ALL is satisfiable by one submission when a single operator runs
            // every eligible service.
            with_selector(ServiceSelector::All, None).unwrap();
            with_selector(ServiceSelector::All, Some("sigstore.dev")).unwrap();

            for (selector, second) in [
                (ServiceSelector::All, Some("second.example")),
                (ServiceSelector::Undefined, None),
            ] {
                let error = with_selector(selector, second).unwrap_err();
                assert!(
                    matches!(
                        &error,
                        Error::Config(ConfigError::UnsatisfiableSelector { service, selector: s, .. })
                            if *service == expected && *s == selector
                    ),
                    "{selector:?}: {error}"
                );
            }
        }
    }

    #[test]
    fn tuf_requires_an_eligible_service_for_any_and_exact_one() {
        let baseline = TufSigningConfig::from_json(SIGSTORE_PRODUCTION_SIGNING_CONFIG).unwrap();
        for selector in [ServiceSelector::Any, ServiceSelector::Exact] {
            for tsa in [false, true] {
                for unavailable in ["missing", "expired", "future", "unsupported"] {
                    let mut tuf = baseline.clone();
                    let (requirement, endpoints) = if tsa {
                        (&mut tuf.tsa_config, &mut tuf.tsa_urls)
                    } else {
                        (&mut tuf.rekor_tlog_config, &mut tuf.rekor_tlog_urls)
                    };
                    let requirement = requirement.get_or_insert_with(Default::default);
                    requirement.selector = selector;
                    requirement.count = Some(1);
                    match unavailable {
                        "missing" => endpoints.clear(),
                        "expired" => {
                            for endpoint in endpoints {
                                endpoint.valid_for.start = "2020-01-01T00:00:00Z".parse().unwrap();
                                endpoint.valid_for.end =
                                    Some("2021-01-01T00:00:00Z".parse().unwrap());
                            }
                        }
                        "future" => {
                            for endpoint in endpoints {
                                endpoint.valid_for.start = "2099-01-01T00:00:00Z".parse().unwrap();
                            }
                        }
                        _ => {
                            for endpoint in endpoints {
                                endpoint.major_api_version = 99;
                            }
                        }
                    }
                    let error = SigningServices::from_signing_config(&tuf).unwrap_err();
                    let expected = if tsa { Service::Tsa } else { Service::Rekor };
                    assert!(
                        matches!(error, Error::Config(ConfigError::MissingService(service))
                            if service == expected),
                        "{unavailable}: {error}"
                    );
                }
            }
        }
    }

    #[test]
    fn rekor_v2_requires_a_timestamp_authority() {
        let mut config = SigningServices::new("https://fulcio.example", "https://rekor.example")
            .with_rekor("https://rekor-v2.example", RekorApiVersion::V2);
        config.tsa_url = None;
        let error = config.validate().unwrap_err();
        assert!(
            matches!(
                error,
                Error::Config(ConfigError::TimestampAuthorityRequired)
            ),
            "{error}"
        );

        config.tsa_url = Some("https://timestamp.example".to_string());
        config.validate().unwrap();
    }

    #[test]
    fn github_instance_signs_without_a_transparency_log() {
        let github = SigningServices::from_embedded(SigstoreInstance::GitHub).unwrap();
        assert_eq!(github.fulcio_url(), "https://fulcio.githubapp.com");
        assert_eq!(
            github.tsa_url(),
            Some("https://timestamp.githubapp.com/api/v1/timestamp")
        );
        assert_eq!(github.rekor_url(), None);
        assert_eq!(github.rekor_api_version(), None);
        assert_eq!(github.oidc_url(), None);
        github.validate().unwrap();
    }

    #[test]
    fn only_a_config_without_any_log_signs_without_one() {
        let baseline = TufSigningConfig::from_json(SIGSTORE_GITHUB_SIGNING_CONFIG).unwrap();
        assert!(baseline.rekor_tlog_urls.is_empty());
        assert!(baseline.rekor_tlog_config.is_none());
        let ok = SigningServices::from_signing_config(&baseline).unwrap();
        assert_eq!(ok.rekor_url(), None);

        // A config that says how to use a log but lists none is damaged or
        // self-contradictory, whatever its selector, and must not silently
        // yield log-less bundles.
        for (selector, count) in [
            (ServiceSelector::Any, None),
            (ServiceSelector::Exact, Some(1)),
            (ServiceSelector::All, None),
            (ServiceSelector::Undefined, None),
        ] {
            let mut config = baseline.clone();
            let requirement = config.rekor_tlog_config.insert(Default::default());
            requirement.selector = selector;
            requirement.count = count;
            let error = SigningServices::from_signing_config(&config).unwrap_err();
            assert!(
                matches!(
                    error,
                    Error::Config(
                        ConfigError::MissingService(Service::Rekor)
                            | ConfigError::UnsatisfiableSelector {
                                service: Service::Rekor,
                                ..
                            }
                    )
                ),
                "{selector:?}: {error}"
            );
        }
    }

    #[test]
    fn signing_configs_without_an_eligible_log_still_fail() {
        // A log-less config cannot satisfy a forced Rekor version.
        let github = TufSigningConfig::from_json(SIGSTORE_GITHUB_SIGNING_CONFIG).unwrap();
        let error = SigningServices::from_signing_config_with_rekor_version(
            &github,
            Some(RekorApiVersion::V1),
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                Error::Config(ConfigError::MissingRekorVersion(RekorApiVersion::V1))
            ),
            "{error}"
        );

        // Lists a log, but it has not started yet.
        let config = TufSigningConfig::from_json(
            r#"{
                "mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json",
                "caUrls": [{"url": "https://fulcio.example", "majorApiVersion": 1,
                    "validFor": {"start": "2020-01-01T00:00:00Z"}}],
                "rekorTlogUrls": [{"url": "https://rekor.example", "majorApiVersion": 1,
                    "validFor": {"start": "2999-01-01T00:00:00Z"}}],
                "tsaUrls": [{"url": "https://tsa.example", "majorApiVersion": 1,
                    "validFor": {"start": "2020-01-01T00:00:00Z"}}]
            }"#,
        )
        .unwrap();
        let error = SigningServices::from_signing_config(&config).unwrap_err();
        assert!(
            matches!(
                error,
                Error::Config(ConfigError::MissingService(Service::Rekor))
            ),
            "{error}"
        );
    }

    #[test]
    fn signing_without_a_transparency_log_requires_a_timestamp_authority() {
        let mut config = SigningServices::from_embedded(SigstoreInstance::GitHub).unwrap();
        config.tsa_url = None;
        let error = config.validate().unwrap_err();
        assert!(
            matches!(
                error,
                Error::Config(ConfigError::TimestampAuthorityRequired)
            ),
            "{error}"
        );
    }

    #[tokio::test]
    async fn signing_without_a_tsa_or_log_fails_before_contacting_fulcio() {
        // Nothing listens here: reaching Fulcio would fail with Error::Fulcio.
        let mut config =
            SigningServices::without_transparency_log("http://127.0.0.1:1", "http://127.0.0.1:1");
        config.tsa_url = None;
        let signer = SigningContext::new(config).signer(test_token());
        let error = signer.sign(b"artifact".as_slice()).await.unwrap_err();
        assert!(
            matches!(
                error,
                Error::Config(ConfigError::TimestampAuthorityRequired)
            ),
            "{error}"
        );
    }

    #[test]
    fn all_only_counts_operators_at_the_highest_compatible_version() {
        let mut config = TufSigningConfig::from_json(SIGSTORE_PRODUCTION_SIGNING_CONFIG).unwrap();
        config
            .rekor_tlog_config
            .get_or_insert_with(Default::default)
            .selector = ServiceSelector::All;
        let mut v2 = config.rekor_tlog_urls[0].clone();
        v2.major_api_version = 2;
        v2.operator = Some("new.example".into());
        config.rekor_tlog_urls.push(v2);
        let services = SigningServices::from_signing_config(&config).unwrap();
        assert_eq!(services.rekor_api_version(), Some(RekorApiVersion::V2));
    }

    #[test]
    fn service_rotation_is_independent_of_endpoint_order() {
        let mut config = TufSigningConfig::from_json(SIGSTORE_PRODUCTION_SIGNING_CONFIG).unwrap();
        for urls in [
            &mut config.ca_urls,
            &mut config.oidc_urls,
            &mut config.rekor_tlog_urls,
            &mut config.tsa_urls,
        ] {
            let mut current = urls[0].clone();
            current.valid_for.start = "2025-08-01T00:00:00Z".parse().unwrap();
            current.url.push_str("/current");
            urls[0].valid_for.start = "2024-01-01T00:00:00Z".parse().unwrap();
            urls.truncate(1);
            urls.push(current);
        }
        for _ in 0..2 {
            let services = SigningServices::from_signing_config(&config).unwrap();
            for url in [
                services.fulcio_url(),
                services.oidc_url().unwrap(),
                services.rekor_url().unwrap(),
                services.tsa_url().unwrap(),
            ] {
                assert!(url.ends_with("/current"), "{url}");
            }
            config.ca_urls.reverse();
            config.oidc_urls.reverse();
            config.rekor_tlog_urls.reverse();
            config.tsa_urls.reverse();
        }
    }

    #[test]
    fn forced_rekor_version_keeps_tuf_selected_instance() {
        let staging = TufSigningConfig::from_json(SIGSTORE_STAGING_SIGNING_CONFIG).unwrap();

        let v2 = SigningServices::from_signing_config_with_rekor_version(
            &staging,
            Some(RekorApiVersion::V2),
        )
        .unwrap();
        assert_eq!(v2.rekor_api_version(), Some(RekorApiVersion::V2));
        let v2_url = v2.rekor_url().unwrap();
        assert!(v2_url.contains("sigstage.dev"), "{v2_url}");
        assert_ne!(v2_url, "https://log2025-1.rekor.sigstore.dev");

        let v1 = SigningServices::from_signing_config_with_rekor_version(
            &staging,
            Some(RekorApiVersion::V1),
        )
        .unwrap();
        assert_eq!(v1.rekor_api_version(), Some(RekorApiVersion::V1));
        assert_eq!(v1.rekor_url(), Some("https://rekor.sigstage.dev"));
    }

    #[test]
    fn forced_rekor_version_uses_custom_endpoint_or_errors() {
        let custom = TufSigningConfig::from_json(
            r#"{
                "mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json",
                "caUrls": [{"url": "https://fulcio.example", "majorApiVersion": 1,
                    "validFor": {"start": "2020-01-01T00:00:00Z"}}],
                "rekorTlogUrls": [{"url": "https://rekor.example", "majorApiVersion": 1,
                    "validFor": {"start": "2020-01-01T00:00:00Z"}}],
                "tsaUrls": [{"url": "https://tsa.example", "majorApiVersion": 1,
                    "validFor": {"start": "2020-01-01T00:00:00Z"}}],
                "oidcUrls": []
            }"#,
        )
        .unwrap();

        let v1 = SigningServices::from_signing_config_with_rekor_version(
            &custom,
            Some(RekorApiVersion::V1),
        )
        .unwrap();
        assert_eq!(v1.rekor_url(), Some("https://rekor.example"));

        let error = SigningServices::from_signing_config_with_rekor_version(
            &custom,
            Some(RekorApiVersion::V2),
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                Error::Config(ConfigError::MissingRekorVersion(RekorApiVersion::V2))
            ),
            "{error}"
        );
    }

    #[test]
    fn attestation_subjects_accept_any_digest_algorithm() {
        let sha256 = sigstore_crypto::sha256(b"a");
        let sha512 = sigstore_crypto::sha512(b"b");
        let statement = Attestation::new("https://example.com/p", serde_json::json!({}))
            .add_subject("a", sha256)
            .with_subjects([("b", sha512)])
            .build_statement();
        assert!(statement.matches_sha256(&sha256));
        assert!(statement.matches_sha512(&sha512));
        assert_eq!(statement.subject[1].name, "b");
    }

    #[tokio::test]
    async fn unsupported_scheme_does_not_consume_reader() {
        use base64::Engine;
        let jwt = format!(
            "header.{}.signature",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(br#"{"iss":"test","sub":"test","exp":9999999999}"#)
        );
        let config = SigningServices {
            signing_scheme: SigningScheme::Ed25519,
            ..SigningServices::new("https://fulcio.example", "https://rekor.example")
        };
        let signer = SigningContext::new(config).signer(IdentityToken::from_jwt(&jwt).unwrap());
        let mut reader = std::io::Cursor::new(b"do not read");
        let error = signer.sign_reader(&mut reader).await.unwrap_err();
        assert!(
            matches!(
                error,
                Error::Config(ConfigError::UnsupportedScheme(SigningScheme::Ed25519))
            ),
            "{error}"
        );
        assert_eq!(reader.position(), 0);
    }

    #[tokio::test]
    async fn invalid_statement_is_rejected_before_requesting_a_certificate() {
        use base64::Engine;
        let jwt = format!(
            "header.{}.signature",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(br#"{"iss":"test","sub":"test","exp":9999999999}"#)
        );
        // Nothing listens here: reaching Fulcio would fail with Error::Fulcio.
        let config = SigningServices::new("http://127.0.0.1:1", "http://127.0.0.1:1");
        let signer = SigningContext::new(config).signer(IdentityToken::from_jwt(&jwt).unwrap());
        let error = signer.sign_raw_statement(b"not json").await.unwrap_err();
        assert!(matches!(error, Error::InvalidStatement(_)), "{error}");
    }

    #[test]
    fn test_signing_context_creation() {
        let context = SigningContext::from_embedded(SigstoreInstance::PublicGood).unwrap();
        assert!(format!("{:?}", context.signer(test_token())).contains("Signer"));
    }

    fn test_token() -> IdentityToken {
        use base64::Engine;
        let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"iss":"test","sub":"test","exp":9999999999}"#);
        IdentityToken::from_jwt(&format!("header.{claims}.signature")).unwrap()
    }

    #[tokio::test]
    async fn test_dsse_pae_yielding_matches_materialized_pae() {
        let payload_type = "application/vnd.in-toto+json";
        // Straddle the 64 KiB chunk boundary used by the yielding hasher.
        for size in [0, 1, 64 * 1024, 64 * 1024 + 1] {
            let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let (payload, hasher) = prepare_dsse_payload_yielding(payload_type, &data).await;
            assert_eq!(payload.as_bytes(), data);
            assert_eq!(
                hasher.finalize(),
                sigstore_crypto::sha256(&sigstore_types::pae(payload_type, &data))
            );
        }
    }
}
