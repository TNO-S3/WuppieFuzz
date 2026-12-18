use std::{borrow::Cow, path::Path, sync::Arc};

use anyhow::{Context, Result};
use reqwest::header::{AUTHORIZATION, HeaderMap, IntoHeaderName};
use reqwest_cookie_store::RawCookie;
use url::Url;

use crate::{configuration::Configuration, header, openapi::spec::Spec};

pub mod basic;
pub mod bearer;
pub mod cookie;
pub mod custom;
pub mod oauth;
pub mod raw;
pub mod verify_auth;
pub mod wfc;

/// Authentication mode and configuration. The configuration data
/// contains the information necessary to authenticate with the server
/// (e.g. password).
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(tag = "mode", content = "configuration")]
pub enum Mode {
    #[serde(rename = "none")]
    None,
    #[serde(rename = "raw")]
    Raw(raw::RawLogin),
    #[serde(rename = "basic")]
    Basic(basic::BasicLogin),
    #[serde(rename = "bearer")]
    Bearer(bearer::BearerLogin),
    #[serde(rename = "custom")]
    Custom(custom::CustomLogin),
    #[serde(rename = "cookie")]
    Cookie(cookie::CookieLogin),
    #[serde(rename = "oauth")]
    Oauth(oauth::OauthLogin),
}

/// Authentication details received after logging in. Depending on the
/// mode, this could be a header value or a cookie. It is meant to be used
/// when making requests against the API server.
#[derive(Debug, Clone)]
pub enum Authentication {
    /// No authentication at all
    None,
    /// Raw authentication; the contained value is literally inserted in the
    /// Authorization header
    Raw(String),
    /// Basic authentication; the contained value is the base64-encoded
    /// string `username:password` (with values for these loaded from config)
    Basic(String),
    /// Bearer authentication; the contained value is the access token obtained
    /// by logging in
    Bearer(String),
    /// Cookie; the contained value is an initial set of cookies
    Cookie(Vec<RawCookie<'static>>),
    /// OAuth authentication: the contained value is an access token and a
    /// refresh roken
    OAuth(oauth::Tokens),
}

/// This function uses the command line configuration to log in to the API
/// server. It produces an `Authentication` on success, which can be used
/// to configure a `reqwest::Client`.
///
/// `base_url` is the OpenAPI spec's server URL, used to resolve any WFC
/// `loginEndpointAuth.endpoint` value (a path relative to the SUT).
pub fn initialize(base_url: &Url) -> Result<Authentication> {
    let clargs = Configuration::must_get();
    initialize_from_config(clargs.authentication.as_deref(), base_url)
}

pub fn initialize_from_config(
    config_path: Option<&Path>,
    base_url: &Url,
) -> Result<Authentication> {
    let auth_mode = match config_path {
        None => Mode::None,
        Some(path) => {
            let file_contents = std::fs::read_to_string(path).with_context(|| {
                format!("Error opening file given for --authentication, which is {path:?}")
            })?;
            // Try to detect WFC format by checking for the "auth" key at the top level
            let value: serde_yaml::Value =
                serde_yaml::from_str(&file_contents).with_context(|| {
                    format!("Error parsing file given for --authentication, which is {path:?}")
                })?;
            if value.get("auth").is_some() {
                // Web Fuzzing Commons format
                let wfc_config: wfc::WfcAuth =
                    serde_yaml::from_value(value).with_context(|| {
                        format!(
                            "Error parsing WFC authentication file given for --authentication, which is {path:?}"
                        )
                    })?;
                return wfc_config
                    .into_authentication(base_url)
                    .context("Error converting WFC authentication config");
            } else {
                // Internal format
                serde_yaml::from_str(&file_contents).with_context(|| {
                    format!("Error parsing file given for --authentication, which is {path:?}")
                })?
            }
        }
    };

    Ok(match auth_mode {
        Mode::None => Authentication::None,
        Mode::Raw(config) => Authentication::Raw(config.contents),
        Mode::Basic(config) => Authentication::Basic(config.header_value()),
        Mode::Bearer(config) => Authentication::Bearer(
            config
                .login()
                .context("Error during bearer authentication with the server")?,
        ),
        Mode::Custom(config) => Authentication::OAuth(
            config
                .login()
                .context("Error during custom authentication with the server")?,
        ),

        Mode::Cookie(config) => Authentication::Cookie(
            config
                .set_cookie
                .into_iter()
                .map(|(name, value)| RawCookie::new(name, value))
                .collect(),
        ),
        Mode::Oauth(config) => Authentication::OAuth(
            config
                .login()
                .context("Error during OAuth authentication with the server")?,
        ),
    })
}

impl Authentication {
    /// Use the contained authentication data to configure a ClientBuilder.
    pub fn generate_headers(&mut self) -> HeaderMap {
        match self {
            Authentication::None => Default::default(),
            Authentication::Raw(text) => single_header_force(AUTHORIZATION, text),
            Authentication::Basic(config) => {
                single_header_force(AUTHORIZATION, &format!("Basic {config}"))
            }
            Authentication::Bearer(token) => {
                single_header_force(AUTHORIZATION, &format!("Bearer {token}"))
            }
            Authentication::OAuth(tokens) if tokens.mode == oauth::Mode::AuthorizationHeader => {
                if let Ok(token) = tokens.access_token() {
                    single_header_force(AUTHORIZATION, &token)
                } else {
                    // TODO this should do something panicky right??
                    Default::default()
                }
            }
            Authentication::OAuth(_tokens) => Default::default(),
            Authentication::Cookie(_) => Default::default(),
        }
    }

    pub fn cookie_store(
        &mut self,
        server_url: &Url,
    ) -> Result<reqwest_cookie_store::CookieStore, anyhow::Error> {
        let mut cookie_store = reqwest_cookie_store::CookieStore::default();
        self.insert_raw_cookies(&mut cookie_store, server_url)
            .context("Parsing cookie values from authentication file")?;
        Ok(cookie_store)
    }

    fn insert_raw_cookies(
        &mut self,
        cookie_store: &mut reqwest_cookie_store::CookieStore,
        server_url: &Url,
    ) -> Result<(), anyhow::Error> {
        match self {
            Authentication::Cookie(cookies) => {
                cookies
                    .iter()
                    .map(|c| cookie_store.insert_raw(c, server_url))
                    .collect::<Result<Vec<_>, _>>()?;
            }
            Authentication::OAuth(tokens) if tokens.mode == oauth::Mode::Cookie => {
                cookie_store.insert_raw(
                    &RawCookie::new("access_token", tokens.access_token()?),
                    server_url,
                )?;
                cookie_store.insert_raw(
                    &RawCookie::new("refresh_token", tokens.refresh_token()?),
                    server_url,
                )?;
            }
            _ => {}
        }
        Ok(())
    }

    pub fn update_cookie_store(
        &mut self,
        cookie_store: &mut reqwest_cookie_store::CookieStore,
        server_url: &Url,
    ) -> Result<(), anyhow::Error> {
        match self {
            Authentication::OAuth(tokens) if tokens.mode == oauth::Mode::Cookie => {
                cookie_store.insert_raw(
                    &RawCookie::new("access_token", tokens.access_token()?),
                    server_url,
                )?;
                cookie_store.insert_raw(
                    &RawCookie::new("refresh_token", tokens.refresh_token()?),
                    server_url,
                )?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Return the last Autorization header value, without refreshing it if expired.
    pub fn last_header(&self) -> Option<Cow<'_, str>> {
        match self {
            Authentication::Raw(text) => Some(Cow::from(text)),
            Authentication::Basic(config) => Some(Cow::from(format!("Basic {config}"))),
            Authentication::Bearer(token) => Some(Cow::from(format!("Bearer {token}"))),
            Authentication::OAuth(tokens) if tokens.mode == oauth::Mode::AuthorizationHeader => {
                Some(Cow::from(&tokens.access_token))
            }
            _ => None,
        }
    }
}

fn single_header_force<K>(key: K, value: &str) -> HeaderMap
where
    K: IntoHeaderName,
{
    let mut headers = HeaderMap::new();
    headers.insert(
        key,
        value.parse().expect("Could not build authorization header"),
    );
    headers
}

pub fn verify_authentication(api: Spec, verbose: u8, include_sensitive: bool) -> Result<()> {
    verify_auth::verify_auth(api, verbose, include_sensitive)
}

/// Initializes the authentication module and cookie store and builds a Reqwest HTTP client
pub fn build_http_client(
    api: &Spec,
) -> Result<
    (
        Authentication,
        Arc<reqwest_cookie_store::CookieStoreMutex>,
        reqwest::blocking::Client,
    ),
    anyhow::Error,
> {
    let server_url = reqwest::Url::parse(
        &api.servers
            .first()
            .ok_or(anyhow!("Could not extract server URL from API spec"))?
            .url,
    )?;

    // Load auth information from the configuration
    let mut authentication = initialize(&server_url)?;
    // Make a cookie jar for our client
    let cookie_store = std::sync::Arc::new(reqwest_cookie_store::CookieStoreMutex::new(
        authentication.cookie_store(&server_url)?,
    ));
    // Construct a client with the authentication and static headers
    let client_builder =
        reqwest::blocking::Client::builder().cookie_provider(std::sync::Arc::clone(&cookie_store));
    let mut default_headers = authentication.generate_headers();
    default_headers.extend(header::get_default_headers()?);
    let client = client_builder.default_headers(default_headers).build()?;

    Ok((authentication, cookie_store, client))
}
