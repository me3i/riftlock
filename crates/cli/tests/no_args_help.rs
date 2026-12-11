use std::process::Command;

#[test]
fn bare_invocation_prints_banner_and_full_help_without_authorization_prompt() {
    let output = Command::new(env!("CARGO_BIN_EXE_riftlock"))
        .env("NO_COLOR", "1")
        .output()
        .expect("run riftlock with no arguments");

    assert!(output.status.success(), "status: {}", output.status);
    let stdout = String::from_utf8(output.stdout).expect("stdout is UTF-8");
    let stderr = String::from_utf8(output.stderr).expect("stderr is UTF-8");
    let combined = format!("{stdout}\n{stderr}");

    for banner_text in [
        "RIFTLOCK",
        "[!] AUTHORIZED USE ONLY",
        "[!] WARNING: RIFTLOCK IS FOR AUTHORIZED SECURITY TESTING ONLY.",
        "[!] UNAUTHORIZED USE IS STRICTLY PROHIBITED.",
    ] {
        assert!(combined.contains(banner_text), "missing {banner_text:?}");
    }
    for name in ["scan", "audit", "fingerprint"] {
        assert!(stdout.contains(name), "help is missing command {name:?}");
    }
    for flag in [
        "--provider",
        "--depth",
        "--godmode",
        "--format",
        "--output",
        "--scope",
        "--bearer",
        "--cookie",
        "--quiet",
        "--config",
        "--wordlist",
        "--discovery-budget",
        "--resume",
        "--show-secrets",
    ] {
        assert!(stdout.contains(flag), "help is missing flag {flag:?}");
    }
    for provider in [
        "auto",
        "supabase",
        "firebase",
        "appwrite",
        "nextjs",
        "clerk",
        "cache",
        "path",
        "graphql",
        "ssrf",
        "race",
        "signedurl",
        "prototype",
        "smuggling",
        "websocket",
        "oauth",
        "sse",
        "clientside",
        "supplychain",
        "llm",
        "grpc",
        "generic",
        "spa",
        "openapi",
        "auth",
        "misconfig",
        "infra",
        "source",
    ] {
        assert!(
            stdout.contains(provider),
            "help is missing provider {provider:?}"
        );
    }
    assert!(
        stdout.contains("markdown"),
        "help is missing output formats"
    );
    assert!(stdout.contains("DEPTH"), "help is missing depth tiers");
    assert!(stdout.contains("EXIT CODES"), "help is missing exit codes");
    for flag in [
        "--provider",
        "--depth",
        "--godmode",
        "--format",
        "--output",
        "--scope",
        "--bearer",
        "--cookie",
        "--quiet",
        "--config",
        "--wordlist",
        "--discovery-budget",
        "--resume",
        "--show-secrets",
    ] {
        assert!(
            stdout.contains(&format!("{flag}  ")),
            "missing aligned option description for {flag}"
        );
    }
    assert!(
        !combined.contains("Type 'yes' to confirm you own this target"),
        "bare help must not request authorization confirmation: {combined}"
    );
}
