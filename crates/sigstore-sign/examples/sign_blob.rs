//! Example: Sign a blob with Sigstore
//!
//! This example demonstrates how to sign an artifact using Sigstore's keyless signing.
//!
//! # Usage
//!
//! Sign a file (opens browser, or prompts for code if browser unavailable):
//! ```sh
//! cargo run -p sigstore-sign --example sign_blob -- artifact.txt -o artifact.sigstore.json
//! ```
//!
//! Sign with an identity token (e.g., from GitHub Actions):
//! ```sh
//! cargo run -p sigstore-sign --example sign_blob -- \
//!     --token "$OIDC_TOKEN" \
//!     artifact.txt -o artifact.sigstore.json
//! ```
//!
//! Use Rekor V2 API. The log is taken from the instance's signing config;
//! pass `--rekor-url` to choose one explicitly when the instance does not
//! publish a V2 log yet:
//! ```sh
//! cargo run -p sigstore-sign --features browser --example sign_blob -- --v2 artifact.txt
//! cargo run -p sigstore-sign --features browser --example sign_blob -- \
//!     --v2 --rekor-url https://log2025-1.rekor.sigstore.dev artifact.txt
//! ```
//!
//! # In GitHub Actions
//!
//! The example will automatically detect GitHub Actions and use ambient credentials:
//! ```yaml
//! jobs:
//!   sign:
//!     runs-on: ubuntu-latest
//!     permissions:
//!       id-token: write  # Required for OIDC token
//!     steps:
//!       - uses: actions/checkout@v4
//!       - name: Sign artifact
//!         run: cargo run -p sigstore-sign --example sign_blob -- artifact.txt -o artifact.sigstore.json
//! ```

use sigstore_oidc::{authenticate, IdentityToken};
use sigstore_rekor::RekorApiVersion;
use sigstore_sign::{SigningContext, SigningServices};

use std::env;
use std::fs;
use std::process;

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();

    // Parse arguments
    let mut token: Option<String> = None;
    let mut output: Option<String> = None;
    let mut instance: Option<String> = None;
    let mut tuf_root_path: Option<String> = None;
    let mut staging = false;
    let mut use_v2 = false;
    let mut rekor_url: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--token" | "-t" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("Error: --token requires a value");
                    process::exit(1);
                }
                token = Some(args[i].clone());
            }
            "--output" | "-o" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("Error: --output requires a value");
                    process::exit(1);
                }
                output = Some(args[i].clone());
            }
            "--instance" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("Error: --instance requires a value");
                    process::exit(1);
                }
                instance = Some(args[i].clone());
            }
            "--tuf-root" => {
                i += 1;
                tuf_root_path = Some(args.get(i).cloned().unwrap_or_else(|| {
                    eprintln!("Error: --tuf-root requires a file path");
                    process::exit(2);
                }));
            }
            "--staging" => {
                staging = true;
            }
            "--v2" => {
                use_v2 = true;
            }
            "--rekor-url" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("Error: --rekor-url requires a value");
                    process::exit(1);
                }
                rekor_url = Some(args[i].clone());
            }
            "--help" | "-h" => {
                print_usage(&args[0]);
                process::exit(0);
            }
            arg if !arg.starts_with('-') => {
                positional.push(arg.to_string());
            }
            unknown => {
                eprintln!("Error: Unknown option: {}", unknown);
                print_usage(&args[0]);
                process::exit(1);
            }
        }
        i += 1;
    }

    if positional.len() != 1 {
        eprintln!("Error: Expected exactly 1 positional argument (artifact path)");
        print_usage(&args[0]);
        process::exit(1);
    }

    if (instance.is_some() && staging) || instance.is_some() != tuf_root_path.is_some() {
        eprintln!("Error: select --staging or --instance with --tuf-root");
        process::exit(2);
    }

    let artifact_path = &positional[0];
    let output_path = output.unwrap_or_else(|| format!("{}.sigstore.json", artifact_path));

    // Stream the artifact instead of loading it into memory.
    let artifact = match fs::File::open(artifact_path) {
        Ok(file) => file,
        Err(e) => {
            eprintln!("Error opening artifact '{}': {}", artifact_path, e);
            process::exit(1);
        }
    };

    println!("Signing artifact: {}", artifact_path);
    if let Ok(metadata) = artifact.metadata() {
        println!("  Size: {} bytes", metadata.len());
    }

    // Create signing context with appropriate API version
    let (root, tuf_config) = if let Some(ref url) = instance {
        println!("  Using: custom instance ({})", url);
        let bootstrap = fs::read(tuf_root_path.as_ref().unwrap()).unwrap_or_else(|e| {
            eprintln!("Error reading trusted TUF bootstrap: {e}");
            process::exit(2);
        });
        let config = sigstore_trust_root::tuf::TufConfig::custom(
            url,
            sigstore_trust_root::tuf::TufBootstrap::trusted(bootstrap),
        );
        sigstore_trust_root::fetch_trust_material(config)
            .await
            .unwrap_or_else(|e| {
                eprintln!("Failed to fetch custom config via TUF: {}", e);
                process::exit(1);
            })
    } else if staging {
        println!("  Using: staging instance");
        sigstore_trust_root::fetch_trust_material(sigstore_trust_root::TufConfig::staging())
            .await
            .expect("Failed to fetch staging config via TUF")
    } else {
        println!("  Using: production instance");
        sigstore_trust_root::fetch_trust_material(sigstore_trust_root::TufConfig::production())
            .await
            .expect("Failed to fetch production config via TUF")
    };
    // Select the Rekor endpoint from the instance's own signing config so that
    // `--staging --v2` (or a custom instance) never falls back to production.
    // An explicit `--rekor-url` is the only way to use a log the instance does
    // not publish.
    let config = if let Some(url) = rekor_url {
        let version = if use_v2 {
            RekorApiVersion::V2
        } else {
            RekorApiVersion::V1
        };
        SigningServices::from_signing_config(&tuf_config)
            .expect("Missing required endpoints in TUF config")
            .with_rekor(url, version)
    } else {
        SigningServices::from_signing_config_with_rekor_version(
            &tuf_config,
            use_v2.then_some(RekorApiVersion::V2),
        )
        .expect("Missing required endpoints in TUF config")
    };

    println!(
        "  Rekor API: {}",
        config
            .rekor_api_version()
            .map_or("none".to_string(), |version| format!("{version:?}"))
    );
    println!("  Rekor URL: {}", config.rekor_url().unwrap_or("none"));
    if let Some(tsa_url) = config.tsa_url() {
        println!("  TSA URL: {}", tsa_url);
    } else {
        println!("  TSA URL: (none)");
    }

    // Get identity token
    let identity_token = match get_token(token, config.oidc_url()).await {
        Ok(t) => t,
        Err(e) => {
            eprintln!("Error obtaining identity token: {}", e);
            process::exit(1);
        }
    };

    // Print token info
    println!("  Identity: {}", identity_token.subject());
    if let Some(email) = identity_token.email() {
        println!("  Email: {}", email);
    }
    println!("  Issuer: {}", identity_token.issuer());

    let context = SigningContext::new(config, &root).expect("Invalid trust material");

    // Create signer and sign
    let signer = context.signer(identity_token);

    println!("\nSigning...");
    let bundle = match signer.sign_reader(artifact).await {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Error signing artifact: {}", e);
            process::exit(1);
        }
    };

    // Write bundle
    let bundle_json = match bundle.to_json_pretty() {
        Ok(j) => j,
        Err(e) => {
            eprintln!("Error serializing bundle: {}", e);
            process::exit(1);
        }
    };

    if let Err(e) = fs::write(&output_path, &bundle_json) {
        eprintln!("Error writing bundle to '{}': {}", output_path, e);
        process::exit(1);
    }

    println!("\nSignature created successfully!");
    println!("  Bundle: {}", output_path);
    println!("  Media Type: {}", bundle.media_type);

    // Print tlog entry info
    if let Some(entry) = bundle.verification_material.tlog_entries.first() {
        println!(
            "  Entry Kind: {} v{}",
            entry.kind_version.kind(),
            entry.kind_version.version()
        );
        println!("  Log Index: {}", entry.log_index);
        // For V2, integrated_time is absent - RFC3161 timestamps are used instead
        match entry.integrated_time {
            Some(dt) => println!("  Integrated Time: {}", dt),
            None => println!("  Integrated Time: (V2 uses RFC3161 timestamps)"),
        }
        // Show if we have inclusion proof (V2) vs just promise (V1)
        if entry.inclusion_proof.is_some() {
            println!("  Inclusion Proof: yes (with checkpoint)");
        } else if entry.inclusion_promise.is_some() {
            println!("  Inclusion Promise: yes (SET)");
        }
    }

    // Print RFC3161 timestamp info
    let ts_count = bundle
        .verification_material
        .timestamp_verification_data
        .rfc3161_timestamps
        .len();
    if ts_count > 0 {
        println!("  RFC3161 Timestamps: {}", ts_count);
    } else {
        println!("  RFC3161 Timestamps: none (V2 bundles require timestamps!)");
    }

    let extra_flags = if let Some(ref url) = instance {
        format!(
            "--instance {} --tuf-root {} ",
            url,
            tuf_root_path.as_ref().unwrap()
        )
    } else if staging {
        "--staging ".to_string()
    } else {
        String::new()
    };

    println!("\nVerify with:");
    println!(
        "  cargo run -p sigstore-verify --example verify_bundle -- {}{} {}",
        extra_flags, artifact_path, output_path
    );
}

async fn get_token(
    explicit_token: Option<String>,
    oidc_url: Option<&str>,
) -> Result<IdentityToken, String> {
    // 1. Use explicit token if provided
    if let Some(token_str) = explicit_token {
        return IdentityToken::from_jwt(&token_str).map_err(|e| format!("Invalid token: {}", e));
    }

    // 2. Try ambient credentials (CI/CD environments)
    if let Some(token) = IdentityToken::detect_ambient()
        .await
        .map_err(|e| e.to_string())?
    {
        println!("  Detected CI environment, using ambient credentials");
        return Ok(token);
    }

    // 3. Fall back to interactive OAuth
    // This automatically opens browser if available, or prompts for manual code entry
    println!("  Starting interactive authentication...");
    println!();

    let oidc_url = oidc_url.ok_or("the signing config lists no OIDC provider")?;
    authenticate(oidc_url)
        .await
        .map_err(|e| format!("OAuth failed: {}", e))
}

fn print_usage(program: &str) {
    eprintln!("Usage: {} [OPTIONS] <ARTIFACT>", program);
    eprintln!();
    eprintln!("Sign an artifact using Sigstore keyless signing.");
    eprintln!();
    eprintln!("Arguments:");
    eprintln!("  <ARTIFACT>           Path to the artifact file to sign");
    eprintln!();
    eprintln!("Options:");
    eprintln!("  -o, --output <FILE>  Output bundle path (default: <artifact>.sigstore.json)");
    eprintln!("  -t, --token <TOKEN>  OIDC identity token (skips interactive auth)");
    eprintln!(
        "      --instance <URL> --tuf-root <FILE>  Custom instance with trusted TUF bootstrap"
    );
    eprintln!("      --staging        Use Sigstore staging infrastructure");
    eprintln!("      --v2             Use Rekor V2 API (log from the instance's signing config)");
    eprintln!("      --rekor-url <URL>  Use this Rekor log instead of the signing config's");
    eprintln!("  -h, --help           Print this help message");
    eprintln!();
    eprintln!("By default, Rekor V1 API is used (rekor.sigstore.dev).");
    eprintln!("Use --v2 to use the new Rekor V2 API with inclusion proofs and checkpoints.");
    eprintln!();
    eprintln!("Examples:");
    eprintln!("  # Sign interactively (opens browser for OAuth)");
    eprintln!("  {} artifact.txt", program);
    eprintln!();
    eprintln!("  # Sign with explicit output path");
    eprintln!("  {} artifact.txt -o my-bundle.sigstore.json", program);
    eprintln!();
    eprintln!("  # Sign with a pre-obtained token");
    eprintln!("  {} --token \"$OIDC_TOKEN\" artifact.txt", program);
    eprintln!();
    eprintln!("  # Sign using Rekor V2 API");
    eprintln!("  {} --v2 artifact.txt", program);
    eprintln!();
    eprintln!("In GitHub Actions:");
    eprintln!("  # Add 'id-token: write' permission, then run without --token");
    eprintln!("  # The example auto-detects GitHub Actions and uses ambient OIDC");
}
