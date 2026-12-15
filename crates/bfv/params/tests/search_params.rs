// SPDX-License-Identifier: LGPL-3.0-only

use std::process::Command;

#[test]
fn verbose_search_reports_headroom_above_twice_the_transport_plaintext_modulus() {
    let output = Command::new(env!("CARGO_BIN_EXE_search_params"))
        .args([
            "--lambda",
            "2",
            "--d",
            "64",
            "--insecure",
            "true",
            "--min-prime-bits",
            "12",
            "--second-plaintext-factor",
            "2",
            "--verbose",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let summary = stdout
        .lines()
        .find(|line| line.contains("Found second set:"))
        .unwrap();
    // The smallest transport prime is 536869633; the packed plaintext modulus is 268434178.
    assert!(summary.ends_with("min(qi) - 2*k = 1277"), "{summary}");
}
