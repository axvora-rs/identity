"""Exercise ignored provider tests against disposable GitHub Actions services."""

import argparse
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

SECRET_VALUES = []
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
LDAP_FIXTURE = """\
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
"""


def redact(value):
    for secret in sorted(SECRET_VALUES, key=len, reverse=True):
        if secret:
            value = value.replace(secret, "[REDACTED]")
    return value


def port_from_env(name):
    value = int(os.environ[name])
    if not 1024 <= value <= 65535:
        raise RuntimeError(f"{name} must be an unprivileged loopback port")
    return value


def wait_for(check, description, seconds=150):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if check():
                return
        except (OSError, ValueError):
            pass
        time.sleep(1)
    raise RuntimeError(f"{description} readiness timed out")


def http_json(url, data=None, bearer=None, form=False):
    headers = {}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    if data is not None:
        headers["Content-Type"] = (
            "application/x-www-form-urlencoded" if form else "application/json"
        )
        data = (urllib.parse.urlencode(data) if form else json.dumps(data)).encode()
    request = urllib.request.Request(url, data=data, headers=headers)
    try:
        with OPENER.open(request, timeout=5) as response:
            body = response.read()
            return json.loads(body) if body else {}
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"provider HTTP {error.code}") from None


def test_command(args, package, feature, target):
    command = ["cargo", f"+{args.toolchain}"]
    if args.cargo_config:
        command.extend(["--config", str(args.cargo_config)])
    command.extend(
        [
            "test",
            "--locked",
            "-p",
            package,
            "--features",
            feature,
            "--test",
            target,
        ]
    )
    return command


def run_test(args, package, feature, target, test, variables):
    command = test_command(args, package, feature, target)
    command.extend(["--", "--ignored", "--exact", test, "--test-threads=1"])
    result = subprocess.run(
        command,
        cwd=args.repo,
        env=os.environ | variables,
        text=True,
        capture_output=True,
        timeout=1800,
        check=False,
    )
    output = result.stdout + "\n" + result.stderr
    ran = re.search(rf"^test {re.escape(test)} \.\.\. ok\s*$", output, re.MULTILINE)
    count = re.search(
        r"^test result: ok\. 1 passed; 0 failed; 0 ignored;", output, re.MULTILINE
    )
    if result.returncode or not ran or not count:
        print(redact(output), file=sys.stderr)
        raise RuntimeError(f"{target} failed or did not execute exactly one test")
    print(f"{target} / {test} passed", flush=True)


def ldap(args):
    container = os.environ["AXVORA_CI_LDAP_CONTAINER"]
    if not re.fullmatch(r"[0-9a-f]{12,64}", container):
        raise RuntimeError("invalid LDAP service container ID")
    port = port_from_env("AXVORA_CI_LDAP_PORT")
    password = os.environ["AXVORA_CI_LDAP_PASSWORD"]
    SECRET_VALUES.extend([password, "fixture-alice-password"])
    # The password is expanded inside the Actions service container.
    common = ' -x -H ldap://127.0.0.1:389 -D cn=admin,dc=example,dc=test -w "$LDAP_ADMIN_PASSWORD"'

    def ldap_command(command, data=None):
        return subprocess.run(
            [
                "docker",
                "exec",
                "--interactive",
                container,
                "sh",
                "-c",
                command + common,
            ],
            input=data,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )

    wait_for(lambda: ldap_command("ldapwhoami").returncode == 0, "OpenLDAP")
    if ldap_command("ldapadd", LDAP_FIXTURE).returncode:
        raise RuntimeError("could not initialize LDAP fixture")
    run_test(
        args,
        "axvora-auth",
        "ldap",
        "ldap_live",
        "authenticates_against_disposable_ldap",
        {
            "AXVORA_LDAP_TEST_URL": f"ldap://127.0.0.1:{port}",
            "AXVORA_LDAP_TEST_BIND_DN": "cn=admin,dc=example,dc=test",
            "AXVORA_LDAP_TEST_BIND_PASSWORD": password,
        },
    )


def oidc(args):
    port = port_from_env("AXVORA_CI_OIDC_PORT")
    admin_password, user_password = (
        os.environ["AXVORA_CI_OIDC_PASSWORD"],
        secrets.token_hex(24),
    )
    SECRET_VALUES.extend([admin_password, user_password])
    base = f"http://127.0.0.1:{port}"

    def ready():
        try:
            return bool(
                http_json(base + "/realms/master/.well-known/openid-configuration")
            )
        except RuntimeError:
            return False

    wait_for(ready, "Keycloak")
    # Build before issuing a short-lived access token on cold CI runners.
    build = subprocess.run(
        [*test_command(args, "axvora-auth", "oidc-http", "oidc_live"), "--no-run"],
        cwd=args.repo,
        text=True,
        capture_output=True,
        timeout=1800,
        check=False,
    )
    if build.returncode:
        print(redact(build.stdout + "\n" + build.stderr), file=sys.stderr)
        raise RuntimeError("could not build OIDC conformance test")
    admin = http_json(
        base + "/realms/master/protocol/openid-connect/token",
        {
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": "axvora-admin",
            "password": admin_password,
        },
        form=True,
    )["access_token"]
    SECRET_VALUES.append(admin)
    http_json(
        base + "/admin/realms",
        {
            "realm": "axvora-test",
            "enabled": True,
            "clients": [
                {
                    "clientId": "axvora-client",
                    "enabled": True,
                    "publicClient": True,
                    "directAccessGrantsEnabled": True,
                    "protocol": "openid-connect",
                    "protocolMappers": [
                        {
                            "name": "axvora-api-audience",
                            "protocol": "openid-connect",
                            "protocolMapper": "oidc-audience-mapper",
                            "config": {
                                "included.custom.audience": "axvora-api",
                                "access.token.claim": "true",
                                "id.token.claim": "false",
                            },
                        }
                    ],
                }
            ],
            "users": [
                {
                    "username": "axvora-user",
                    "enabled": True,
                    "firstName": "Axvora",
                    "lastName": "Test",
                    "email": "axvora@example.invalid",
                    "emailVerified": True,
                    "credentials": [
                        {"type": "password", "value": user_password, "temporary": False}
                    ],
                }
            ],
        },
        bearer=admin,
    )
    issuer = base + "/realms/axvora-test"
    token = http_json(
        issuer + "/protocol/openid-connect/token",
        {
            "grant_type": "password",
            "client_id": "axvora-client",
            "username": "axvora-user",
            "password": user_password,
        },
        form=True,
    )["access_token"]
    SECRET_VALUES.append(token)
    run_test(
        args,
        "axvora-auth",
        "oidc-http",
        "oidc_live",
        "verifies_discovery_and_provider_signed_token",
        {
            "AXVORA_TEST_OIDC_ISSUER": issuer,
            "AXVORA_TEST_OIDC_AUDIENCE": "axvora-api",
            "AXVORA_TEST_OIDC_TOKEN": token,
        },
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--cargo-config", type=Path)
    parser.add_argument("--toolchain", default="1.94.0")
    args = parser.parse_args()
    args.repo = args.repo.resolve()
    if args.cargo_config:
        args.cargo_config = args.cargo_config.resolve()
    for test in (ldap, oidc):
        test(args)


if __name__ == "__main__":
    try:
        main()
    except (
        RuntimeError,
        subprocess.SubprocessError,
        OSError,
        KeyError,
        ValueError,
        ImportError,
    ) as error:
        print(redact(f"provider conformance failed: {error}"), file=sys.stderr)
        sys.exit(1)
