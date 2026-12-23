//! Keycloak disposable-provider conformance.

use serde_json::{Value, json};

use crate::common::{
    Args, http_client, http_json, port_from_env, random_hex, redact, remember_secret, run_test,
    test_command, wait_for,
};

pub fn run(args: &Args) -> Result<(), String> {
    let port = port_from_env("AXVORA_CI_OIDC_PORT")?;
    let admin_password = std::env::var("AXVORA_CI_OIDC_PASSWORD")
        .map_err(|_| "missing env AXVORA_CI_OIDC_PASSWORD".to_owned())?;
    let user_password = random_hex(24)?;
    remember_secret(admin_password.clone());
    remember_secret(user_password.clone());
    let base = format!("http://127.0.0.1:{port}");
    let client = http_client()?;

    wait_for(
        || match http_json(
            &client,
            &format!("{base}/realms/master/.well-known/openid-configuration"),
            None,
            None,
            false,
        ) {
            Ok(value) => Ok(!value.is_null() && value != json!({})),
            Err(_) => Ok(false),
        },
        "Keycloak",
        150,
    )?;

    // Build before issuing a short-lived access token on cold CI runners.
    let mut build = test_command(args, "axvora-auth", "oidc-http", "oidc_live");
    build.arg("--no-run");
    let build_out = build
        .output()
        .map_err(|e| format!("spawn OIDC build: {e}"))?;
    if !build_out.status.success() {
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&build_out.stdout),
            String::from_utf8_lossy(&build_out.stderr)
        );
        eprintln!("{}", redact(&combined));
        return Err("could not build OIDC conformance test".to_owned());
    }

    let admin = http_json(
        &client,
        &format!("{base}/realms/master/protocol/openid-connect/token"),
        Some(json!({
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": "axvora-admin",
            "password": admin_password,
        })),
        None,
        true,
    )?;
    let admin_token = admin
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| "admin token missing".to_owned())?
        .to_owned();
    remember_secret(admin_token.clone());

    http_json(
        &client,
        &format!("{base}/admin/realms"),
        Some(json!({
            "realm": "axvora-test",
            "enabled": true,
            "clients": [{
                "clientId": "axvora-client",
                "enabled": true,
                "publicClient": true,
                "directAccessGrantsEnabled": true,
                "protocol": "openid-connect",
                "protocolMappers": [{
                    "name": "axvora-api-audience",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-audience-mapper",
                    "config": {
                        "included.custom.audience": "axvora-api",
                        "access.token.claim": "true",
                        "id.token.claim": "false",
                    }
                }]
            }],
            "users": [{
                "username": "axvora-user",
                "enabled": true,
                "firstName": "Axvora",
                "lastName": "Test",
                "email": "axvora@example.invalid",
                "emailVerified": true,
                "credentials": [{
                    "type": "password",
                    "value": user_password,
                    "temporary": false
                }]
            }]
        })),
        Some(&admin_token),
        false,
    )?;

    let issuer = format!("{base}/realms/axvora-test");
    let token_response = http_json(
        &client,
        &format!("{issuer}/protocol/openid-connect/token"),
        Some(json!({
            "grant_type": "password",
            "client_id": "axvora-client",
            "username": "axvora-user",
            "password": user_password,
        })),
        None,
        true,
    )?;
    let token = token_response
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| "user token missing".to_owned())?
        .to_owned();
    remember_secret(token.clone());

    run_test(
        args,
        "axvora-auth",
        "oidc-http",
        "oidc_live",
        "verifies_discovery_and_provider_signed_token",
        &[
            ("AXVORA_TEST_OIDC_ISSUER", issuer),
            ("AXVORA_TEST_OIDC_AUDIENCE", "axvora-api".to_owned()),
            ("AXVORA_TEST_OIDC_TOKEN", token),
        ],
    )
}
