//! Token exchange for a tenant's own Microsoft Entra application registration.

use std::fmt;

use serde::Deserialize;

const MAX_TOKEN_RESPONSE_BYTES: usize = 128 * 1024;
const MAX_ACCESS_TOKEN_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientCredentialsError {
    InvalidCredentials,
    Rejected,
    TimedOut,
    RequestFailed,
    InvalidResponse,
}

impl ClientCredentialsError {
    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::InvalidCredentials => {
                "Enter valid directory and application IDs and a client secret value."
            }
            Self::Rejected => {
                "Microsoft Entra rejected the app registration. Check the directory ID, application ID, and secret value."
            }
            Self::TimedOut => "The Microsoft Entra request timed out.",
            Self::RequestFailed => "Could not reach Microsoft Entra for app registration sign-in.",
            Self::InvalidResponse => "Microsoft Entra returned an unusable token response.",
        }
    }
}

impl fmt::Display for ClientCredentialsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message())
    }
}

pub struct GraphClientCredentialsToken {
    access_token: String,
    expires_at: u64,
}

impl GraphClientCredentialsToken {
    pub fn access_token(&self) -> &str {
        &self.access_token
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    #[cfg(target_os = "windows")]
    pub(crate) fn into_parts(self) -> (String, u64) {
        (self.access_token, self.expires_at)
    }
}

#[derive(Deserialize)]
struct ClientCredentialsResponse {
    token_type: String,
    expires_in: u64,
    access_token: String,
}

/// Microsoft Graph tokens are opaque to the client. Use the lifetime returned
/// by the OAuth endpoint and leave permission decisions to Graph.
pub fn parse_client_credentials_response(
    body: &[u8],
    now_unix: u64,
) -> Result<GraphClientCredentialsToken, ClientCredentialsError> {
    if body.len() > MAX_TOKEN_RESPONSE_BYTES {
        return Err(ClientCredentialsError::InvalidResponse);
    }
    let response: ClientCredentialsResponse =
        serde_json::from_slice(body).map_err(|_| ClientCredentialsError::InvalidResponse)?;
    if !response.token_type.eq_ignore_ascii_case("bearer")
        || response.access_token.is_empty()
        || response.access_token.len() > MAX_ACCESS_TOKEN_BYTES
        || !response
            .access_token
            .bytes()
            .all(|byte| byte.is_ascii_graphic())
        || response.expires_in == 0
    {
        return Err(ClientCredentialsError::InvalidResponse);
    }
    let expires_at = now_unix
        .checked_add(response.expires_in)
        .ok_or(ClientCredentialsError::InvalidResponse)?;
    Ok(GraphClientCredentialsToken {
        access_token: response.access_token,
        expires_at,
    })
}

#[cfg(target_os = "windows")]
pub(crate) fn acquire_client_credentials_token(
    tenant_id: uuid::Uuid,
    client_id: uuid::Uuid,
    client_secret: &str,
    now_unix: u64,
) -> Result<GraphClientCredentialsToken, ClientCredentialsError> {
    use std::time::Duration;

    if tenant_id.is_nil()
        || client_id.is_nil()
        || client_secret.trim().is_empty()
        || client_secret.len() > 4096
    {
        return Err(ClientCredentialsError::InvalidCredentials);
    }

    let agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(15)))
        .build()
        .new_agent();
    let endpoint = format!("https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token");
    let mut response = agent
        .post(endpoint)
        .send_form([
            ("client_id", client_id.to_string().as_str()),
            ("client_secret", client_secret),
            ("scope", "https://graph.microsoft.com/.default"),
            ("grant_type", "client_credentials"),
        ])
        .map_err(sanitized_transport_error)?;

    match response.status().as_u16() {
        200 => {}
        400 | 401 | 403 => return Err(ClientCredentialsError::Rejected),
        _ => return Err(ClientCredentialsError::RequestFailed),
    }
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_TOKEN_RESPONSE_BYTES as u64)
        .read_to_vec()
        .map_err(sanitized_transport_error)?;
    parse_client_credentials_response(&body, now_unix)
}

#[cfg(target_os = "windows")]
fn sanitized_transport_error(error: ureq::Error) -> ClientCredentialsError {
    match error {
        ureq::Error::Timeout(_) => ClientCredentialsError::TimedOut,
        _ => ClientCredentialsError::RequestFailed,
    }
}
