//! OpenLDAP disposable-provider conformance.

use std::env;
use std::io::Write;
use std::process::{Command, Stdio};

use regex::Regex;

use crate::common::{Args, port_from_env, remember_secret, run_test, wait_for};

const LDAP_FIXTURE: &str = "\
dn: ou=people,dc=example,dc=test
objectClass: organizationalUnit
ou: people

dn: uid=alice,ou=people,dc=example,dc=test
objectClass: inetOrgPerson
uid: alice
cn: Alice Example
sn: Example
displayName: Alice Example
mail: alice@example.test
userPassword: fixture-alice-password
";

pub fn run(args: &Args) -> Result<(), String> {
    let container = env::var("AXVORA_CI_LDAP_CONTAINER")
        .map_err(|_| "missing env AXVORA_CI_LDAP_CONTAINER".to_owned())?;
    if !Regex::new(r"^[0-9a-f]{12,64}$")
        .map_err(|e| e.to_string())?
        .is_match(&container)
    {
        return Err("invalid LDAP service container ID".to_owned());
    }
    let port = port_from_env("AXVORA_CI_LDAP_PORT")?;
    let password = env::var("AXVORA_CI_LDAP_PASSWORD")
        .map_err(|_| "missing env AXVORA_CI_LDAP_PASSWORD".to_owned())?;
    remember_secret(password.clone());
    remember_secret("fixture-alice-password");
    // Password is expanded inside the Actions service container.
    let common =
        " -x -H ldap://127.0.0.1:389 -D cn=admin,dc=example,dc=test -w \"$LDAP_ADMIN_PASSWORD\"";

    let ldap_command =
        |command: &str, data: Option<&str>| -> Result<std::process::Output, String> {
            let mut child = Command::new("docker")
                .args(["exec", "--interactive", &container, "sh", "-c"])
                .arg(format!("{command}{common}"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("docker exec: {e}"))?;
            if let Some(data) = data
                && let Some(mut stdin) = child.stdin.take()
            {
                stdin
                    .write_all(data.as_bytes())
                    .map_err(|e| format!("ldap stdin: {e}"))?;
            }
            child
                .wait_with_output()
                .map_err(|e| format!("ldap wait: {e}"))
        };

    wait_for(
        || Ok(ldap_command("ldapwhoami", None)?.status.success()),
        "OpenLDAP",
        150,
    )?;
    if !ldap_command("ldapadd", Some(LDAP_FIXTURE))?
        .status
        .success()
    {
        return Err("could not initialize LDAP fixture".to_owned());
    }
    run_test(
        args,
        "axvora-auth",
        "ldap",
        "ldap_live",
        "authenticates_against_disposable_ldap",
        &[
            ("AXVORA_LDAP_TEST_URL", format!("ldap://127.0.0.1:{port}")),
            (
                "AXVORA_LDAP_TEST_BIND_DN",
                "cn=admin,dc=example,dc=test".to_owned(),
            ),
            ("AXVORA_LDAP_TEST_BIND_PASSWORD", password),
        ],
    )
}
