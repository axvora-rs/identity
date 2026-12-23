//! Live Keycloak Authorization Code Flow with PKCE, driven like a browser:
//! authorization redirect, login form with cookies, callback code, token
//! exchange, and ID-token verification.
//!
//! Requires a disposable Keycloak realm and the same settings as
//! `keycloak_live.rs`, plus a client redirect URI of
//! `http://127.0.0.1:3000/auth/callback`.

#![cfg(feature = "oidc-http")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use axvora_auth::{
    HttpTokenTransport, OAuth2Client, OidcHttpClient, OidcLogin, OidcVerifier, StaticJwks,
};
use reqwest::{
    Client, Response,
    header::{CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE},
    redirect::Policy,
};

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;
type Callback = (String, String);
type LoginForm = (String, Vec<(String, String)>);

fn setting(name: &str) -> TestResult<String> {
    Ok(std::env::var(name)?)
}

struct Browser {
    client: Client,
    cookies: BTreeMap<String, String>,
}

impl Browser {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            client: Client::builder().redirect(Policy::none()).build()?,
            cookies: BTreeMap::new(),
        })
    }

    fn cookie_header(&self) -> String {
        self.cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn absorb(&mut self, response: &Response) {
        for value in response.headers().get_all(SET_COOKIE) {
            let Ok(value) = value.to_str() else { continue };
            let Some(pair) = value.split(';').next() else {
                continue;
            };
            if let Some((name, value)) = pair.split_once('=') {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
    }

    async fn get(&mut self, url: &str) -> Result<Response, Box<dyn std::error::Error>> {
        let response = self
            .client
            .get(url)
            .header(COOKIE, self.cookie_header())
            .send()
            .await?;
        self.absorb(&response);
        Ok(response)
    }

    async fn post_form(
        &mut self,
        url: &str,
        fields: &[(String, String)],
    ) -> Result<Response, Box<dyn std::error::Error>> {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (name, value) in fields {
            serializer.append_pair(name, value);
        }
        let body = serializer.finish();
        let response = self
            .client
            .post(url)
            .header(COOKIE, self.cookie_header())
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await?;
        self.absorb(&response);
        Ok(response)
    }
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    let pattern = format!("{name}=\"");
    let start = tag.find(&pattern)? + pattern.len();
    let rest = &tag[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

fn login_form(html: &str) -> TestResult<LoginForm> {
    let form = html
        .split_once("<form")
        .map(|(_, rest)| rest)
        .ok_or("no login form")?;
    let form = form.split_once("</form>").map_or(form, |(form, _)| form);
    let action = attribute(form, "action").ok_or("login form has no action")?;
    let mut fields = Vec::new();
    for tag in form.split('<') {
        if !tag.starts_with("input") || attribute(tag, "type").as_deref() != Some("hidden") {
            continue;
        }
        let Some(name) = attribute(tag, "name") else {
            continue;
        };
        fields.push((name, attribute(tag, "value").unwrap_or_default()));
    }
    Ok((action.replace("&amp;", "&"), fields))
}

async fn authorize(
    authorization_url: &str,
    callback: &str,
    username: &str,
    password: &str,
) -> TestResult<Callback> {
    let mut browser = Browser::new()?;
    let response = browser.get(authorization_url).await?;
    let html = response.text().await?;
    let (action, mut fields) = login_form(&html)?;
    let action = url::Url::parse(authorization_url)?
        .join(&action)?
        .to_string();
    fields.push(("username".to_owned(), username.to_owned()));
    fields.push(("password".to_owned(), password.to_owned()));
    let response = browser.post_form(&action, &fields).await?;
    let mut location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .ok_or("login response has no redirect")?
        .to_owned();
    for _ in 0..5 {
        if location.starts_with(callback) {
            let url = url::Url::parse(&location)?;
            let mut code = None;
            let mut state = None;
            for (name, value) in url.query_pairs() {
                match name.as_ref() {
                    "code" => code = Some(value.into_owned()),
                    "state" => state = Some(value.into_owned()),
                    _ => {}
                }
            }
            return Ok((
                code.ok_or("callback has no code")?,
                state.ok_or("callback has no state")?,
            ));
        }
        let response = browser.get(&location).await?;
        location = response
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .ok_or("expected another redirect during login")?
            .to_owned();
    }
    Err("login did not reach the callback".into())
}

#[tokio::test]
#[ignore = "requires a disposable Keycloak realm and synthetic user"]
async fn keycloak_browser_code_flow_with_pkce() -> TestResult<()> {
    let issuer = setting("AXVORA_TEST_KEYCLOAK_ISSUER")?;
    let client_id = setting("AXVORA_TEST_KEYCLOAK_CLIENT_ID")?;
    let client_secret = setting("AXVORA_TEST_KEYCLOAK_CLIENT_SECRET")?;
    let username = setting("AXVORA_TEST_KEYCLOAK_USERNAME")?;
    let password = setting("AXVORA_TEST_KEYCLOAK_PASSWORD")?;
    let callback = "http://127.0.0.1:3000/auth/callback";

    let http = OidcHttpClient::new()?
        .with_insecure_loopback()
        .with_expected_issuer(&issuer)?;
    let discovery = http
        .discover(&format!("{issuer}/.well-known/openid-configuration"))
        .await?;
    let jwks = http.fetch_jwks(discovery.jwks_uri()).await?;
    let verifier = OidcVerifier::new(discovery.issuer(), &[client_id.as_str()], StaticJwks(jwks))?;
    let oauth = OAuth2Client::new(
        client_id,
        callback,
        discovery.authorization_endpoint.clone(),
        discovery.token_endpoint.clone(),
    )?
    .with_client_secret(client_secret)
    .with_scope("openid")
    .with_insecure_loopback();
    let login = OidcLogin::new(oauth, verifier);
    let request = login.start()?;

    let (code, state) = authorize(&request.url, callback, &username, &password).await?;
    let completion = login
        .complete(
            &HttpTokenTransport::new()?.with_insecure_loopback(),
            &code,
            Some(&state),
            &request.state,
            &request.nonce,
            &request.code_verifier,
        )
        .await?;
    assert!(!completion.principal.subject.is_empty());
    assert_eq!(
        completion
            .principal
            .attributes
            .get("preferred_username")
            .and_then(|value| value.as_str()),
        Some(username.as_str())
    );
    Ok(())
}
