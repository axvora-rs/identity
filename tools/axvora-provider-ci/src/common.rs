//! Shared helpers for provider conformance.

use std::env;
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use clap::Parser;
use regex::Regex;
use serde_json::{Value, json};

pub static SECRETS: Mutex<Vec<String>> = Mutex::new(Vec::new());

#[derive(Parser, Debug)]
#[command(
    name = "axvora-provider-ci",
    about = "Exercise ignored provider tests against disposable GitHub Actions services"
)]
pub struct Args {
    /// Identity repository root.
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Optional cargo --config path (ecosystem patch tables).
    #[arg(long)]
    pub cargo_config: Option<PathBuf>,
    /// Rust toolchain channel/version.
    #[arg(long, default_value = "1.94.0")]
    pub toolchain: String,
}

pub fn remember_secret(value: impl Into<String>) {
    let value = value.into();
    if value.is_empty() {
        return;
    }
    if let Ok(mut secrets) = SECRETS.lock() {
        secrets.push(value);
    }
}

pub fn redact(value: &str) -> String {
    let Ok(secrets) = SECRETS.lock() else {
        return value.to_owned();
    };
    let mut items: Vec<&str> = secrets.iter().map(String::as_str).collect();
    items.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let mut out = value.to_owned();
    for secret in items {
        if !secret.is_empty() {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    out
}

pub fn port_from_env(name: &str) -> Result<u16, String> {
    let value: u16 = env::var(name)
        .map_err(|_| format!("missing env {name}"))?
        .parse()
        .map_err(|_| format!("{name} must be an integer port"))?;
    if !(1024..=65535).contains(&value) {
        return Err(format!("{name} must be an unprivileged loopback port"));
    }
    Ok(value)
}

pub fn wait_for<F>(mut check: F, description: &str, seconds: u64) -> Result<(), String>
where
    F: FnMut() -> Result<bool, String>,
{
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < deadline {
        match check() {
            Ok(true) => return Ok(()),
            Ok(false) | Err(_) => thread::sleep(Duration::from_secs(1)),
        }
    }
    Err(format!("{description} readiness timed out"))
}

pub fn http_client() -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(5))
        .no_proxy()
        .build()
        .map_err(|e| format!("http client: {e}"))
}

pub fn http_json(
    client: &reqwest::blocking::Client,
    url: &str,
    data: Option<Value>,
    bearer: Option<&str>,
    form: bool,
) -> Result<Value, String> {
    let mut builder = if let Some(data) = data {
        if form {
            let object = data
                .as_object()
                .ok_or_else(|| "form body must be a JSON object".to_owned())?;
            let mut pairs = Vec::new();
            for (key, value) in object {
                let text = value
                    .as_str()
                    .ok_or_else(|| format!("form field {key} must be a string"))?
                    .to_owned();
                pairs.push((key.clone(), text));
            }
            client.post(url).form(&pairs)
        } else {
            client
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(serde_json::to_vec(&data).map_err(|e| format!("json encode: {e}"))?)
        }
    } else {
        client.get(url)
    };
    if let Some(token) = bearer {
        builder = builder.bearer_auth(token);
    }
    let response = builder.send().map_err(|e| format!("provider HTTP: {e}"))?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("provider HTTP {}", status.as_u16()));
    }
    let body = response
        .bytes()
        .map_err(|e| format!("provider HTTP body: {e}"))?;
    if body.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(&body).map_err(|e| format!("provider JSON: {e}"))
}

pub fn test_command(args: &Args, package: &str, feature: &str, target: &str) -> Command {
    let mut command = Command::new("cargo");
    command.arg(format!("+{}", args.toolchain));
    if let Some(config) = &args.cargo_config {
        command.arg("--config").arg(config);
    }
    // Use --offline (not --locked): under the coordinator patch tables,
    // `cargo +MSRV --locked` rewrites the lockfile even when registry pins are
    // unchanged. CI still builds this driver with `cargo run --locked`.
    command.args([
        "test",
        "--offline",
        "-p",
        package,
        "--features",
        feature,
        "--test",
        target,
    ]);
    command.current_dir(&args.repo);
    command
}

pub fn run_test(
    args: &Args,
    package: &str,
    feature: &str,
    target: &str,
    test: &str,
    variables: &[(&str, String)],
) -> Result<(), String> {
    let mut command = test_command(args, package, feature, target);
    command.args(["--", "--ignored", "--exact", test, "--test-threads=1"]);
    for (key, value) in variables {
        command.env(key, value);
    }
    let output = command
        .output()
        .map_err(|e| format!("spawn cargo test: {e}"))?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let ran = Regex::new(&format!(r"(?m)^test {} \.\.\. ok\s*$", regex::escape(test)))
        .map_err(|e| e.to_string())?
        .is_match(&combined);
    let count = Regex::new(r"(?m)^test result: ok\. 1 passed; 0 failed; 0 ignored;")
        .map_err(|e| e.to_string())?
        .is_match(&combined);
    if !output.status.success() || !ran || !count {
        eprintln!("{}", redact(&combined));
        return Err(format!(
            "{target} failed or did not execute exactly one test"
        ));
    }
    println!("{target} / {test} passed");
    let _ = std::io::stdout().flush();
    Ok(())
}

pub fn random_hex(bytes: usize) -> Result<String, String> {
    let mut buf = vec![0_u8; bytes];
    getrandom::fill(&mut buf).map_err(|e| format!("getrandom: {e}"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}
