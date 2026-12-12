use std::process::Command;

#[test]
fn explicit_signing_root_is_read_before_authentication() {
    // An invalid root and token ensure this never contacts a signing service.
    let output = Command::new(env!("CARGO_BIN_EXE_conformance"))
        .args([
            "sign-bundle",
            "--staging",
            "--trusted-root",
            "Cargo.toml",
            "--identity-token",
            "invalid",
            "--bundle",
            "unused.sigstore",
            "Cargo.toml",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("expected value"), "{stderr}");
}
