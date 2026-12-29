//! Microsoft Graph API integration.
//!
//! Portable models compile on every platform. The token cache and concrete HTTP
//! implementation are Windows-only and user-opt-in.

pub mod client;
pub mod client_credentials;
#[cfg(feature = "esp-diagnostics")]
pub mod correlation;
#[cfg(feature = "esp-diagnostics")]
pub mod esp;
pub mod models;

pub use models::{
    normalize_graph_guid, project_graph_auth_status, GraphAppInfo, GraphAuthAttemptOutcome,
    GraphAuthAttemptResult, GraphAuthCapabilities, GraphAuthStatus, GraphHostCapability,
    GraphHostCapabilityKind, GraphHttpMethod, GraphInteractiveOperationKind,
    GraphInteractiveOperationTicket, GraphResolutionResult, GraphTransportRequest,
    GraphTransportResponse, GraphWamRequestContract, GRAPH_DELEGATED_SCOPES, GRAPH_WAM_REQUEST,
    GRAPH_WAM_SCOPE_REQUEST,
};

#[cfg(any(target_os = "windows", test))]
fn is_wam_consent_denial(error_code: Option<u32>, error_message: Option<&str>) -> bool {
    const USER_DECLINED_CONSENT_CODE: u32 = 65_004;
    const DENIAL_IDENTIFIERS: [&str; 3] = ["AADSTS65004", "UserDeclinedConsent", "access_denied"];

    error_code == Some(USER_DECLINED_CONSENT_CODE)
        || error_message.is_some_and(|message| {
            message
                .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
                .any(|identifier| {
                    DENIAL_IDENTIFIERS
                        .iter()
                        .any(|expected| identifier.eq_ignore_ascii_case(expected))
                })
        })
}

#[cfg(any(target_os = "windows", test))]
#[derive(Default)]
struct VersionedGuidCache {
    generation: u64,
    apps: std::collections::HashMap<String, GraphAppInfo>,
}

#[cfg(any(target_os = "windows", test))]
impl VersionedGuidCache {
    fn get(&self, generation: u64, guid: &str) -> Option<GraphAppInfo> {
        (self.generation == generation)
            .then(|| self.apps.get(guid).cloned())
            .flatten()
    }

    fn insert_all(
        &mut self,
        generation: u64,
        apps: &std::collections::HashMap<String, GraphAppInfo>,
    ) {
        if self.generation != generation {
            return;
        }
        for (key, app) in apps {
            self.apps.insert(key.clone(), app.clone());
        }
    }

    fn replace_all(
        &mut self,
        generation: u64,
        apps: std::collections::HashMap<String, GraphAppInfo>,
    ) {
        if self.generation == generation {
            self.apps = apps;
        }
    }

    fn reset_to(&mut self, generation: u64) {
        if generation <= self.generation {
            return;
        }
        self.generation = generation;
        self.apps.clear();
    }
}

#[cfg(any(target_os = "windows", test))]
struct VersionedAuthSlot<T> {
    generation: u64,
    value: Option<T>,
}

#[cfg(any(target_os = "windows", test))]
impl<T> Default for VersionedAuthSlot<T> {
    fn default() -> Self {
        Self {
            generation: 0,
            value: None,
        }
    }
}

#[cfg(any(target_os = "windows", test))]
impl<T> VersionedAuthSlot<T> {
    fn replace(&mut self, value: Option<T>) -> u64 {
        self.generation = self
            .generation
            .checked_add(1)
            .expect("Graph auth generation exhausted");
        self.value = value;
        self.generation
    }

    fn replace_if_generation(&mut self, expected: u64, value: Option<T>) -> Option<u64> {
        if self.generation != expected {
            return None;
        }
        Some(self.replace(value))
    }
}

#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GraphAccountEnumeration {
    Accounts(usize),
    ProviderUnavailable,
    Unknown,
}

#[cfg(any(target_os = "windows", test))]
fn classify_graph_host_capability(
    organizational: GraphAccountEnumeration,
    personal: GraphAccountEnumeration,
) -> GraphHostCapabilityKind {
    match organizational {
        GraphAccountEnumeration::Accounts(count) if count > 0 => GraphHostCapabilityKind::Available,
        GraphAccountEnumeration::ProviderUnavailable => {
            GraphHostCapabilityKind::ProviderUnavailable
        }
        GraphAccountEnumeration::Unknown => GraphHostCapabilityKind::Unknown,
        GraphAccountEnumeration::Accounts(_) => match personal {
            GraphAccountEnumeration::Accounts(count) if count > 0 => {
                GraphHostCapabilityKind::PersonalAccountOnly
            }
            GraphAccountEnumeration::Unknown => GraphHostCapabilityKind::Unknown,
            GraphAccountEnumeration::Accounts(_) | GraphAccountEnumeration::ProviderUnavailable => {
                GraphHostCapabilityKind::NoOrganizationalAccount
            }
        },
    }
}

#[cfg(any(target_os = "windows", test))]
struct GraphInteractiveOperationEntry {
    attempt_id: uuid::Uuid,
    kind: GraphInteractiveOperationKind,
    claimed: bool,
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    accepts_cancellation: bool,
}

#[cfg(any(target_os = "windows", test))]
#[derive(Default)]
struct GraphInteractiveOperationRegistry {
    active: std::sync::Mutex<Option<GraphInteractiveOperationEntry>>,
}

#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GraphInteractiveOperationError {
    Busy,
    InvalidTicket,
}

#[cfg(any(target_os = "windows", test))]
pub(crate) struct GraphInteractiveOperationLease {
    registry: std::sync::Arc<GraphInteractiveOperationRegistry>,
    attempt_id: uuid::Uuid,
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(any(target_os = "windows", test))]
impl GraphInteractiveOperationRegistry {
    fn reserve(
        &self,
        kind: GraphInteractiveOperationKind,
    ) -> Result<GraphInteractiveOperationTicket, GraphInteractiveOperationError> {
        let mut active = self.active.lock().unwrap();
        if active.is_some() {
            return Err(GraphInteractiveOperationError::Busy);
        }
        let attempt_id = uuid::Uuid::new_v4();
        let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        *active = Some(GraphInteractiveOperationEntry {
            attempt_id,
            kind,
            claimed: false,
            cancelled,
            accepts_cancellation: true,
        });
        Ok(GraphInteractiveOperationTicket {
            attempt_id: attempt_id.hyphenated().to_string(),
        })
    }

    fn claim(
        self: &std::sync::Arc<Self>,
        attempt_id: &str,
        kind: GraphInteractiveOperationKind,
    ) -> Result<GraphInteractiveOperationLease, GraphInteractiveOperationError> {
        let attempt_id = uuid::Uuid::parse_str(attempt_id)
            .map_err(|_| GraphInteractiveOperationError::InvalidTicket)?;
        let mut active = self.active.lock().unwrap();
        let entry = active
            .as_mut()
            .filter(|entry| entry.attempt_id == attempt_id && entry.kind == kind && !entry.claimed)
            .ok_or(GraphInteractiveOperationError::InvalidTicket)?;
        entry.claimed = true;
        Ok(GraphInteractiveOperationLease {
            registry: self.clone(),
            attempt_id,
            cancelled: entry.cancelled.clone(),
        })
    }

    fn cancel(&self, attempt_id: &str) -> bool {
        let Ok(attempt_id) = uuid::Uuid::parse_str(attempt_id) else {
            return false;
        };
        let mut active = self.active.lock().unwrap();
        let Some(entry) = active
            .as_ref()
            .filter(|active| active.attempt_id == attempt_id && active.accepts_cancellation)
        else {
            return false;
        };
        if !entry.claimed {
            *active = None;
            return true;
        }
        !entry
            .cancelled
            .swap(true, std::sync::atomic::Ordering::AcqRel)
    }
}

#[cfg(any(target_os = "windows", test))]
impl GraphInteractiveOperationLease {
    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(std::sync::atomic::Ordering::Acquire)
    }

    #[cfg(target_os = "windows")]
    fn cancellation_flag(&self) -> &std::sync::atomic::AtomicBool {
        self.cancelled.as_ref()
    }

    fn publish_if_active<T>(&self, publish: impl FnOnce() -> T) -> Option<T> {
        let mut active = self.registry.active.lock().unwrap();
        let entry = active
            .as_mut()
            .filter(|active| active.attempt_id == self.attempt_id)?;
        if entry.cancelled.load(std::sync::atomic::Ordering::Acquire) {
            return None;
        }
        entry.accepts_cancellation = false;
        Some(publish())
    }
}

#[cfg(any(target_os = "windows", test))]
impl Drop for GraphInteractiveOperationLease {
    fn drop(&mut self) {
        let mut active = self.registry.active.lock().unwrap();
        if active
            .as_ref()
            .is_some_and(|active| active.attempt_id == self.attempt_id)
        {
            *active = None;
        }
    }
}

#[cfg(any(target_os = "windows", test))]
fn invalid_graph_app_response(required_scope: &str) -> client::GraphClientError {
    client::GraphClientError::new(
        client::GraphClientErrorKind::InvalidResponse,
        required_scope,
    )
}

#[cfg(any(target_os = "windows", test))]
fn optional_graph_string(
    item: &serde_json::Value,
    key: &str,
    required_scope: &str,
) -> Result<Option<String>, client::GraphClientError> {
    match item.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(invalid_graph_app_response(required_scope)),
    }
}

#[cfg(any(target_os = "windows", test))]
fn parse_graph_app_json(
    item: &serde_json::Value,
    default_type: Option<&str>,
    expected_id: Option<&str>,
    required_scope: &str,
) -> Result<GraphAppInfo, client::GraphClientError> {
    let id = item
        .get("id")
        .and_then(serde_json::Value::as_str)
        .and_then(normalize_graph_guid)
        .ok_or_else(|| invalid_graph_app_response(required_scope))?;
    if expected_id.is_some_and(|expected| id != expected) {
        return Err(invalid_graph_app_response(required_scope));
    }
    let display_name = item
        .get("displayName")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid_graph_app_response(required_scope))?
        .to_string();
    let publisher = optional_graph_string(item, "publisher", required_scope)?;
    let odata_type = optional_graph_string(item, "@odata.type", required_scope)?
        .or_else(|| default_type.map(String::from));

    Ok(GraphAppInfo {
        id,
        display_name,
        publisher,
        odata_type,
    })
}

#[cfg(any(target_os = "windows", test))]
fn parse_graph_app_values(
    values: &[serde_json::Value],
    default_type: Option<&str>,
    required_scope: &str,
) -> Result<Vec<GraphAppInfo>, client::GraphClientError> {
    values
        .iter()
        .map(|item| parse_graph_app_json(item, default_type, None, required_scope))
        .collect()
}

#[cfg(target_os = "windows")]
mod windows_impl {
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::io::Read;
    use std::sync::{Arc, Mutex};

    use super::client::{
        resolve_app_chunk_with_fallback, GraphBatchItem, GraphCancellation, GraphClient,
        GraphClientError, GraphClientErrorKind, GraphTransport, GraphTransportFailure,
        MAX_GRAPH_RESPONSE_BYTES,
    };
    use super::client_credentials::{acquire_client_credentials_token, ClientCredentialsError};
    #[cfg(feature = "esp-diagnostics")]
    use super::esp::{
        EspGraphClientProvider, EspGraphEndpoint, EspGraphOperation, EspGraphOperationError,
        EspGraphOperationRegistry, EspGraphProvider, EspGraphRequest,
    };
    use super::models::{
        classify_graph_permission_candidate, GraphPermissionCandidateDecision,
        GraphPermissionUpgradeOutcome, GraphPermissionUpgradeResult,
    };
    use super::{
        classify_graph_host_capability, normalize_graph_guid, parse_graph_app_json,
        parse_graph_app_values, project_graph_auth_status, GraphAccountEnumeration, GraphAppInfo,
        GraphAuthAttemptOutcome, GraphAuthAttemptResult, GraphAuthStatus, GraphHostCapability,
        GraphHostCapabilityKind, GraphHttpMethod, GraphInteractiveOperationKind,
        GraphInteractiveOperationLease, GraphInteractiveOperationRegistry,
        GraphInteractiveOperationTicket, GraphResolutionResult, GraphTransportRequest,
        GraphTransportResponse, VersionedAuthSlot, VersionedGuidCache, GRAPH_WAM_REQUEST,
    };
    use crate::error::AppError;

    // ── Public types ────────────────────────────────────────────────────────────

    // ── Token cache ─────────────────────────────────────────────────────────────

    #[derive(Default)]
    struct GraphAuthStateInner {
        access_token: Mutex<VersionedAuthSlot<CachedToken>>,
        guid_cache: Mutex<VersionedGuidCache>,
        interactive_operations: Arc<GraphInteractiveOperationRegistry>,
        #[cfg(feature = "esp-diagnostics")]
        esp_operations: EspGraphOperationRegistry,
        #[cfg(test)]
        dependent_generation_advances: std::sync::atomic::AtomicUsize,
    }

    #[derive(Clone, Default)]
    pub struct GraphAuthState {
        inner: Arc<GraphAuthStateInner>,
    }

    #[derive(Clone)]
    struct CachedToken {
        token: String,
        status: GraphAuthStatus,
    }

    #[derive(Debug)]
    enum WamAcquisitionFailure {
        Cancelled,
        TimedOut,
        Denied,
        Failed,
    }

    impl From<AppError> for WamAcquisitionFailure {
        fn from(_error: AppError) -> Self {
            Self::Failed
        }
    }

    fn wam_provider_status_failure(
        error_code: Option<u32>,
        error_message: Option<String>,
    ) -> WamAcquisitionFailure {
        let denied = super::is_wam_consent_denial(error_code, error_message.as_deref());
        if denied {
            WamAcquisitionFailure::Denied
        } else {
            WamAcquisitionFailure::Failed
        }
    }

    fn unix_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    impl GraphAuthState {
        pub fn new() -> Self {
            Self::default()
        }

        pub(crate) fn reserve_interactive_operation(
            &self,
            kind: GraphInteractiveOperationKind,
        ) -> Result<GraphInteractiveOperationTicket, AppError> {
            self.inner
                .interactive_operations
                .reserve(kind)
                .map_err(|_| {
                    AppError::InvalidInput(
                        "Another Microsoft Graph sign-in action is already in progress."
                            .to_string(),
                    )
                })
        }

        pub(crate) fn claim_interactive_operation(
            &self,
            attempt_id: &str,
            kind: GraphInteractiveOperationKind,
        ) -> Result<GraphInteractiveOperationLease, AppError> {
            self.inner
                .interactive_operations
                .claim(attempt_id, kind)
                .map_err(|_| {
                    AppError::InvalidInput("Invalid Microsoft Graph operation ticket.".to_string())
                })
        }

        pub(crate) fn cancel_interactive_operation(&self, attempt_id: &str) -> bool {
            self.inner.interactive_operations.cancel(attempt_id)
        }

        fn get_valid_token_snapshot(&self) -> (Option<CachedToken>, u64) {
            let mut guard = self.inner.access_token.lock().unwrap();
            let is_valid = guard
                .value
                .as_ref()
                .and_then(|token| token.status.expires_at)
                .is_some_and(|expires_at| expires_at > unix_now());
            if is_valid {
                return (guard.value.clone(), guard.generation);
            }

            if guard.value.is_none() {
                return (None, guard.generation);
            }

            let generation = guard.replace(None);
            self.advance_dependent_generation(generation);
            drop(guard);
            (None, generation)
        }

        fn get_valid_token(&self) -> Option<(CachedToken, u64)> {
            let (token, generation) = self.get_valid_token_snapshot();
            token.map(|token| (token, generation))
        }

        fn claim_authentication(&self) -> Result<CachedToken, u64> {
            let mut guard = self.inner.access_token.lock().unwrap();
            let is_valid = guard
                .value
                .as_ref()
                .and_then(|token| token.status.expires_at)
                .is_some_and(|expires_at| expires_at > unix_now());
            if is_valid {
                return Ok(guard
                    .value
                    .clone()
                    .expect("validated Graph token must remain present"));
            }

            let generation = guard.replace(None);
            self.advance_dependent_generation(generation);
            drop(guard);
            Err(generation)
        }

        fn set_token_if_generation(&self, expected: u64, token: CachedToken) -> bool {
            let mut guard = self.inner.access_token.lock().unwrap();
            let Some(generation) = guard.replace_if_generation(expected, Some(token)) else {
                return false;
            };
            self.advance_dependent_generation(generation);
            drop(guard);
            true
        }

        fn clear_token_if_generation(&self, expected: u64) -> bool {
            let mut guard = self.inner.access_token.lock().unwrap();
            let Some(generation) = guard.replace_if_generation(expected, None) else {
                return false;
            };
            self.advance_dependent_generation(generation);
            drop(guard);
            true
        }

        fn clear_token(&self) {
            let mut guard = self.inner.access_token.lock().unwrap();
            let generation = guard.replace(None);
            self.advance_dependent_generation(generation);
            drop(guard);
        }

        /// Advance dependent in-memory state while the auth slot remains
        /// locked. The global lock order is auth -> ESP registry -> GUID cache,
        /// so a new token generation cannot become observable before operation
        /// ownership is ready for that same generation.
        fn advance_dependent_generation(&self, generation: u64) {
            #[cfg(test)]
            self.inner
                .dependent_generation_advances
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            #[cfg(feature = "esp-diagnostics")]
            self.inner.esp_operations.advance_generation(generation);
            self.inner.guid_cache.lock().unwrap().reset_to(generation);
        }

        fn get_cached_app(&self, generation: u64, guid: &str) -> Option<GraphAppInfo> {
            self.inner.guid_cache.lock().unwrap().get(generation, guid)
        }

        fn cache_apps(&self, generation: u64, apps: &HashMap<String, GraphAppInfo>) {
            self.inner
                .guid_cache
                .lock()
                .unwrap()
                .insert_all(generation, apps);
        }

        fn replace_apps(&self, generation: u64, apps: HashMap<String, GraphAppInfo>) {
            self.inner
                .guid_cache
                .lock()
                .unwrap()
                .replace_all(generation, apps);
        }

        #[cfg(feature = "esp-diagnostics")]
        fn acquire_esp_operation(
            &self,
            request_id: &str,
        ) -> Result<Option<(CachedToken, u64, EspGraphOperation)>, EspGraphOperationError> {
            let mut guard = self.inner.access_token.lock().unwrap();
            let is_valid = guard
                .value
                .as_ref()
                .and_then(|token| token.status.expires_at)
                .is_some_and(|expires_at| expires_at > unix_now());
            if !is_valid && guard.value.is_some() {
                let generation = guard.replace(None);
                self.advance_dependent_generation(generation);
            }

            let generation = guard.generation;
            self.inner.esp_operations.advance_generation(generation);
            let operation = self.inner.esp_operations.begin(request_id, generation)?;
            let token = guard.value.clone();
            drop(guard);

            Ok(token.map(|token| (token, generation, operation)))
        }

        #[cfg(feature = "esp-diagnostics")]
        pub(crate) fn cancel_esp_operation(&self, request_id: &str) -> bool {
            self.inner.esp_operations.cancel(request_id)
        }
    }

    // ── WAM token acquisition (Windows only) ────────────────────────────────────

    /// Well-known Microsoft Graph PowerShell client ID (public client, no app reg needed).
    const GRAPH_POWERSHELL_CLIENT_ID: &str = "14d82eec-204b-4c2f-b7e8-296a70dab67e";

    mod wam {
        use super::*;

        use windows::core::{factory, RuntimeType, HSTRING};
        use windows::Security::Authentication::Web::Core::{
            FindAllWebAccountsStatus, WebAuthenticationCoreManager, WebTokenRequest,
            WebTokenRequestPromptType, WebTokenRequestResult, WebTokenRequestStatus,
        };
        use windows::Win32::Foundation::HWND;
        use windows::Win32::System::WinRT::{
            IWebAuthenticationCoreManagerInterop, RoInitialize, RoUninitialize,
            RO_INIT_MULTITHREADED,
        };
        use windows_future::{AsyncOperationCompletedHandler, IAsyncOperation};

        const GRAPH_WAM_ACQUISITION_TIMEOUT: std::time::Duration =
            std::time::Duration::from_secs(120);
        const GRAPH_WAM_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

        struct WinRtApartment;

        impl WinRtApartment {
            fn initialize() -> Result<Self, AppError> {
                unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.map_err(|error| {
                    AppError::Internal(format!("WAM worker WinRT initialization failed: {error}"))
                })?;
                Ok(Self)
            }
        }

        impl Drop for WinRtApartment {
            fn drop(&mut self) {
                unsafe { RoUninitialize() };
            }
        }

        fn wait_for_operation<T>(
            operation: &IAsyncOperation<T>,
            deadline: std::time::Instant,
            cancelled: Option<&std::sync::atomic::AtomicBool>,
        ) -> Result<T, WamAcquisitionFailure>
        where
            T: RuntimeType + Send + 'static,
        {
            let (sender, receiver) = std::sync::mpsc::sync_channel(1);
            operation
                .SetCompleted(&AsyncOperationCompletedHandler::new(move |completed, _| {
                    let result = completed.ok().and_then(IAsyncOperation::GetResults);
                    let _ = sender.send(result);
                    Ok(())
                }))
                .map_err(|_| WamAcquisitionFailure::Failed)?;

            loop {
                if cancelled.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire)) {
                    let _ = operation.Cancel();
                    return Err(WamAcquisitionFailure::Cancelled);
                }

                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    let _ = operation.Cancel();
                    return Err(WamAcquisitionFailure::TimedOut);
                }

                match receiver.recv_timeout(remaining.min(GRAPH_WAM_POLL_INTERVAL)) {
                    Ok(result) => {
                        return result.map_err(|_| WamAcquisitionFailure::Failed);
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        return Err(WamAcquisitionFailure::Failed);
                    }
                }
            }
        }

        fn enumerate_accounts(
            authority: &str,
            deadline: std::time::Instant,
            cancelled: Option<&std::sync::atomic::AtomicBool>,
        ) -> Result<GraphAccountEnumeration, WamAcquisitionFailure> {
            let provider_operation =
                match WebAuthenticationCoreManager::FindAccountProviderWithAuthorityAsync(
                    &HSTRING::from("https://login.microsoft.com"),
                    &HSTRING::from(authority),
                ) {
                    Ok(operation) => operation,
                    Err(error) => {
                        log::debug!(
                            "event=graph_capability_provider_lookup_failed authority={authority} error={error}"
                        );
                        return Ok(GraphAccountEnumeration::ProviderUnavailable);
                    }
                };
            let provider = match wait_for_operation(&provider_operation, deadline, cancelled) {
                Ok(provider) => provider,
                Err(WamAcquisitionFailure::Cancelled) => {
                    return Err(WamAcquisitionFailure::Cancelled)
                }
                Err(WamAcquisitionFailure::TimedOut) => {
                    return Err(WamAcquisitionFailure::TimedOut)
                }
                Err(failure @ (WamAcquisitionFailure::Denied | WamAcquisitionFailure::Failed)) => {
                    log::debug!(
                        "event=graph_capability_provider_lookup_wait_failed authority={authority} failure={failure:?}"
                    );
                    return Ok(GraphAccountEnumeration::ProviderUnavailable);
                }
            };

            let accounts_operation = match WebAuthenticationCoreManager::FindAllAccountsAsync(
                &provider,
            ) {
                Ok(operation) => operation,
                Err(error) => {
                    log::debug!(
                            "event=graph_capability_account_discovery_failed authority={authority} error={error}"
                        );
                    return Ok(GraphAccountEnumeration::Unknown);
                }
            };
            let result = match wait_for_operation(&accounts_operation, deadline, cancelled) {
                Ok(result) => result,
                Err(WamAcquisitionFailure::Cancelled) => {
                    return Err(WamAcquisitionFailure::Cancelled)
                }
                Err(WamAcquisitionFailure::TimedOut) => {
                    return Err(WamAcquisitionFailure::TimedOut)
                }
                Err(failure @ (WamAcquisitionFailure::Denied | WamAcquisitionFailure::Failed)) => {
                    log::debug!(
                        "event=graph_capability_account_discovery_wait_failed authority={authority} failure={failure:?}"
                    );
                    return Ok(GraphAccountEnumeration::Unknown);
                }
            };

            let Ok(status) = result.Status() else {
                return Ok(GraphAccountEnumeration::Unknown);
            };
            if status != FindAllWebAccountsStatus::Success {
                return Ok(GraphAccountEnumeration::Unknown);
            }
            let count = result
                .Accounts()
                .ok()
                .and_then(|accounts| accounts.Size().ok())
                .map(|count| count as usize);
            Ok(count
                .map(GraphAccountEnumeration::Accounts)
                .unwrap_or(GraphAccountEnumeration::Unknown))
        }

        fn probe_host_capability_with_deadline(
            deadline: std::time::Instant,
            cancelled: Option<&std::sync::atomic::AtomicBool>,
        ) -> Result<GraphHostCapability, WamAcquisitionFailure> {
            let organizational = enumerate_accounts("organizations", deadline, cancelled)?;
            let personal = if organizational == GraphAccountEnumeration::Accounts(0) {
                enumerate_accounts("consumers", deadline, cancelled)?
            } else {
                GraphAccountEnumeration::Accounts(0)
            };
            Ok(GraphHostCapability::new(classify_graph_host_capability(
                organizational,
                personal,
            )))
        }

        pub fn authentication_deadline() -> std::time::Instant {
            std::time::Instant::now() + GRAPH_WAM_ACQUISITION_TIMEOUT
        }

        pub fn probe_host_capability_for_authentication(
            deadline: std::time::Instant,
            lease: &GraphInteractiveOperationLease,
        ) -> Result<GraphHostCapability, WamAcquisitionFailure> {
            let _apartment = WinRtApartment::initialize()?;
            probe_host_capability_with_deadline(deadline, Some(lease.cancellation_flag()))
        }

        /// Acquire a token via WAM using the Win32 interop path.
        ///
        /// Desktop (Win32) apps don't have a CoreWindow, so we must use
        /// `IWebAuthenticationCoreManagerInterop::RequestTokenForWindowAsync`
        /// with an explicit HWND instead of the UWP `RequestTokenAsync`.
        pub fn acquire_token(
            hwnd_raw: isize,
            deadline: std::time::Instant,
            lease: &GraphInteractiveOperationLease,
        ) -> Result<CachedToken, WamAcquisitionFailure> {
            let _apartment = WinRtApartment::initialize()?;
            let hwnd = HWND(hwnd_raw as *mut _);

            // Provider lookup doesn't need a window
            let authority = HSTRING::from("organizations");
            let provider_operation =
                WebAuthenticationCoreManager::FindAccountProviderWithAuthorityAsync(
                    &HSTRING::from("https://login.microsoft.com"),
                    &authority,
                )
                .map_err(|e| AppError::Internal(format!("WAM provider lookup failed: {e}")))?;
            let provider = wait_for_operation(
                &provider_operation,
                deadline,
                Some(lease.cancellation_flag()),
            )?;

            let client_id = HSTRING::from(GRAPH_POWERSHELL_CLIENT_ID);
            let scope = HSTRING::from(GRAPH_WAM_REQUEST.scope);
            let request = WebTokenRequest::CreateWithPromptType(
                &provider,
                &scope,
                &client_id,
                WebTokenRequestPromptType::ForceAuthentication,
            )
            .map_err(|e| AppError::Internal(format!("WAM request creation failed: {e}")))?;

            // Use the COM interop interface to pass our HWND
            let interop: IWebAuthenticationCoreManagerInterop =
                factory::<WebAuthenticationCoreManager, IWebAuthenticationCoreManagerInterop>()
                    .map_err(|e| AppError::Internal(format!("WAM interop factory failed: {e}")))?;

            let operation: IAsyncOperation<WebTokenRequestResult> =
                unsafe { interop.RequestTokenForWindowAsync(hwnd, &request) }
                    .map_err(|e| AppError::Internal(format!("WAM token request failed: {e}")))?;

            let result = wait_for_operation(&operation, deadline, Some(lease.cancellation_flag()))?;

            let status = result
                .ResponseStatus()
                .map_err(|e| AppError::Internal(format!("WAM status check failed: {e}")))?;

            match status {
                WebTokenRequestStatus::Success => {
                    let responses = result
                        .ResponseData()
                        .map_err(|e| AppError::Internal(format!("WAM response data: {e}")))?;
                    let response = responses
                        .GetAt(0)
                        .map_err(|e| AppError::Internal(format!("WAM response index: {e}")))?;

                    let token = response
                        .Token()
                        .map_err(|e| AppError::Internal(format!("WAM token extract: {e}")))?;
                    let token =
                        String::try_from(token).map_err(|_| WamAcquisitionFailure::Failed)?;

                    if token.is_empty() {
                        return Err(AppError::Internal(
                            "WAM returned Success but the access token is empty. \
                             The delegated scope request did not return usable credentials."
                                .into(),
                        )
                        .into());
                    }

                    let upn = response
                        .WebAccount()
                        .ok()
                        .and_then(|acct| acct.UserName().ok())
                        .map(|s| s.to_string_lossy());

                    let tenant = response
                        .Properties()
                        .ok()
                        .and_then(|props| props.Lookup(&HSTRING::from("TenantId")).ok())
                        .map(|s| s.to_string_lossy());

                    let status = project_graph_auth_status(
                        &token,
                        upn.as_deref(),
                        tenant.as_deref(),
                        unix_now(),
                    )
                    .map_err(|error| AppError::Internal(error.to_string()))?;

                    if lease.is_cancelled() {
                        return Err(WamAcquisitionFailure::Cancelled);
                    }

                    Ok(CachedToken { token, status })
                }
                WebTokenRequestStatus::UserCancel => Err(WamAcquisitionFailure::Cancelled),
                WebTokenRequestStatus::UserInteractionRequired => {
                    Err(WamAcquisitionFailure::Denied)
                }
                WebTokenRequestStatus::ProviderError => {
                    let provider_error = result.ResponseError().ok();
                    let error_code = provider_error
                        .as_ref()
                        .and_then(|error| error.ErrorCode().ok());
                    let error_message = provider_error
                        .and_then(|error| error.ErrorMessage().ok())
                        .and_then(|message| String::try_from(message).ok());
                    Err(wam_provider_status_failure(error_code, error_message))
                }
                _ => Err(WamAcquisitionFailure::Failed),
            }
        }
    }

    // ── Graph API calls ─────────────────────────────────────────────────────────

    const GRAPH_BETA_BASE: &str = "https://graph.microsoft.com/beta";
    const MAX_GRAPH_RESOLUTION_IDS: usize = 5_000;

    struct UreqGraphTransport<'a> {
        access_token: &'a str,
        deadline: Option<std::time::Instant>,
    }

    impl GraphTransport for UreqGraphTransport<'_> {
        fn execute(
            &self,
            request: &GraphTransportRequest,
            timeout: std::time::Duration,
        ) -> Result<GraphTransportResponse, GraphTransportFailure> {
            let timeout = self
                .deadline
                .map(|deadline| deadline.saturating_duration_since(std::time::Instant::now()))
                .unwrap_or(timeout)
                .min(timeout);
            if timeout.is_zero() {
                return Err(GraphTransportFailure::Timeout);
            }
            let agent = ureq::Agent::config_builder()
                .https_only(true)
                .http_status_as_error(false)
                .max_redirects(0)
                .timeout_global(Some(timeout))
                .timeout_connect(Some(timeout.min(std::time::Duration::from_secs(10))))
                .timeout_recv_response(Some(timeout))
                .timeout_recv_body(Some(timeout))
                .build()
                .new_agent();
            let authorization = format!("Bearer {}", self.access_token);

            let response = match request.method {
                GraphHttpMethod::Get => {
                    let mut builder = agent
                        .get(&request.url)
                        .header("Authorization", &authorization);
                    if let Some(consistency) = &request.consistency_level {
                        builder = builder.header("ConsistencyLevel", consistency);
                    }
                    builder.call()
                }
                GraphHttpMethod::Post => {
                    let mut builder = agent
                        .post(&request.url)
                        .header("Authorization", &authorization);
                    if let Some(consistency) = &request.consistency_level {
                        builder = builder.header("ConsistencyLevel", consistency);
                    }
                    if let Some(content_type) = &request.content_type {
                        builder = builder.header("Content-Type", content_type);
                    }
                    match &request.body {
                        Some(body) => builder.send(body.as_slice()),
                        None => builder.send_empty(),
                    }
                }
            }
            .map_err(map_ureq_transport_error)?;

            bounded_transport_response(response)
        }
    }

    struct NoGraphCancellation;

    impl GraphCancellation for NoGraphCancellation {
        fn is_cancelled(&self) -> bool {
            false
        }

        fn wait_for_retry(&self, duration: std::time::Duration) -> bool {
            std::thread::sleep(duration);
            true
        }
    }

    #[cfg(feature = "esp-diagnostics")]
    struct WindowsEspGraphProvider {
        state: GraphAuthState,
        token: CachedToken,
        generation: u64,
        deadline: std::time::Instant,
    }

    #[cfg(feature = "esp-diagnostics")]
    impl WindowsEspGraphProvider {
        fn execute_endpoint(
            &self,
            endpoint: &EspGraphEndpoint,
            cancellation: &dyn GraphCancellation,
            collection: bool,
        ) -> Result<serde_json::Value, GraphClientError> {
            let transport = UreqGraphTransport {
                access_token: &self.token.token,
                deadline: Some(self.deadline),
            };
            let provider = EspGraphClientProvider::new(&transport);
            let result = if collection {
                provider.get_collection(endpoint, cancellation)
            } else {
                provider.get(endpoint, cancellation)
            };
            if let Err(error) = &result {
                if error.invalidates_auth() {
                    self.state.clear_token_if_generation(self.generation);
                }
            }
            result
        }
    }

    #[cfg(feature = "esp-diagnostics")]
    impl EspGraphProvider for WindowsEspGraphProvider {
        fn get(
            &self,
            endpoint: &EspGraphEndpoint,
            cancellation: &dyn GraphCancellation,
        ) -> Result<serde_json::Value, GraphClientError> {
            self.execute_endpoint(endpoint, cancellation, false)
        }

        fn get_collection(
            &self,
            endpoint: &EspGraphEndpoint,
            cancellation: &dyn GraphCancellation,
        ) -> Result<serde_json::Value, GraphClientError> {
            self.execute_endpoint(endpoint, cancellation, true)
        }
    }

    #[cfg(feature = "esp-diagnostics")]
    pub struct PreparedEspGraphRequest {
        provider: WindowsEspGraphProvider,
        request: EspGraphRequest,
        operation: EspGraphOperation,
    }

    #[cfg(feature = "esp-diagnostics")]
    impl PreparedEspGraphRequest {
        pub fn execute(
            self,
        ) -> cmtraceopen_parser::intune::enrollment::windows::esp::EspGraphOverlay {
            let requested_at = format!("{:.3}", jiff::Timestamp::now());
            super::esp::fetch_esp_graph_overlay(
                &self.provider,
                &self.request,
                &self.operation,
                &requested_at,
            )
        }
    }

    #[cfg(feature = "esp-diagnostics")]
    pub fn prepare_esp_diagnostics(
        state: &GraphAuthState,
        request: EspGraphRequest,
    ) -> Result<PreparedEspGraphRequest, AppError> {
        let (token, generation, operation) = state
            .acquire_esp_operation(&request.request_id)
            .map_err(|error| AppError::InvalidInput(error.to_string()))?
            .ok_or_else(|| AppError::Internal("GraphNotConnected".to_string()))?;
        let deadline = std::time::Instant::now() + operation.remaining();
        Ok(PreparedEspGraphRequest {
            provider: WindowsEspGraphProvider {
                state: state.clone(),
                token,
                generation,
                deadline,
            },
            request,
            operation,
        })
    }

    #[cfg(feature = "esp-diagnostics")]
    pub fn cancel_esp_diagnostics(state: &GraphAuthState, request_id: &str) -> bool {
        state.cancel_esp_operation(request_id)
    }

    fn map_ureq_transport_error(error: ureq::Error) -> GraphTransportFailure {
        match error {
            ureq::Error::Timeout(_) => GraphTransportFailure::Timeout,
            _ => GraphTransportFailure::Network,
        }
    }

    fn bounded_transport_response(
        response: ureq::http::Response<ureq::Body>,
    ) -> Result<GraphTransportResponse, GraphTransportFailure> {
        let (parts, body) = response.into_parts();
        let headers: BTreeMap<String, String> = parts
            .headers
            .iter()
            .filter_map(|(name, value)| {
                value
                    .to_str()
                    .ok()
                    .map(|value| (name.as_str().to_string(), value.to_string()))
            })
            .collect();
        let mut bytes = Vec::new();
        body.into_reader()
            .take((MAX_GRAPH_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) {
                    GraphTransportFailure::Timeout
                } else {
                    GraphTransportFailure::Network
                }
            })?;

        Ok(GraphTransportResponse {
            status: parts.status.as_u16(),
            headers,
            body: bytes,
        })
    }

    fn graph_request_error(
        state: &GraphAuthState,
        generation: u64,
        error: GraphClientError,
    ) -> AppError {
        if error.invalidates_auth() {
            state.clear_token_if_generation(generation);
        }
        AppError::Internal(error.to_string())
    }

    fn current_auth_status(state: &GraphAuthState) -> GraphAuthStatus {
        state
            .get_valid_token()
            .map(|(cached, _)| cached.status)
            .unwrap_or_else(GraphAuthStatus::disconnected)
    }

    const GRAPH_PERMISSION_DENIED_MESSAGE: &str =
        "Consent was not granted. Your existing Graph permissions remain available. A tenant administrator may need to approve the missing permissions.";
    const GRAPH_PERMISSION_FAILED_MESSAGE: &str =
        "Windows could not complete the permission request. Your existing Graph permissions remain available.";
    const GRAPH_PERMISSION_TIMED_OUT_MESSAGE: &str =
        "The Windows permission request timed out. Your existing Graph permissions remain available.";
    const GRAPH_PERMISSION_STALE_MESSAGE: &str =
        "The permission request was superseded by a newer Graph connection change.";

    fn retained_permission_upgrade_result(
        state: &GraphAuthState,
        expected_generation: u64,
        outcome: GraphPermissionUpgradeOutcome,
        message: Option<&'static str>,
    ) -> GraphPermissionUpgradeResult {
        let (token, generation) = state.get_valid_token_snapshot();
        let status = token
            .map(|cached| cached.status)
            .unwrap_or_else(GraphAuthStatus::disconnected);
        if generation == expected_generation {
            GraphPermissionUpgradeResult {
                outcome,
                status,
                message: message.map(str::to_string),
            }
        } else {
            GraphPermissionUpgradeResult {
                outcome: GraphPermissionUpgradeOutcome::Stale,
                status,
                message: Some(GRAPH_PERMISSION_STALE_MESSAGE.to_string()),
            }
        }
    }

    fn request_missing_permissions_with<F>(
        state: &GraphAuthState,
        lease: &GraphInteractiveOperationLease,
        acquire: F,
    ) -> Result<GraphPermissionUpgradeResult, AppError>
    where
        F: FnOnce() -> Result<CachedToken, WamAcquisitionFailure>,
    {
        let (current, generation) = state.get_valid_token().ok_or_else(|| {
            AppError::InvalidInput("Microsoft Graph is not connected.".to_string())
        })?;
        if current.status.missing_scopes.is_empty() {
            return Err(AppError::InvalidInput(
                "No Microsoft Graph permissions are missing.".to_string(),
            ));
        }

        let candidate = match acquire() {
            Ok(candidate) => candidate,
            Err(WamAcquisitionFailure::Cancelled) => {
                return Ok(retained_permission_upgrade_result(
                    state,
                    generation,
                    GraphPermissionUpgradeOutcome::Cancelled,
                    None,
                ));
            }
            Err(WamAcquisitionFailure::TimedOut) => {
                return Ok(retained_permission_upgrade_result(
                    state,
                    generation,
                    GraphPermissionUpgradeOutcome::TimedOut,
                    Some(GRAPH_PERMISSION_TIMED_OUT_MESSAGE),
                ));
            }
            Err(WamAcquisitionFailure::Denied) => {
                return Ok(retained_permission_upgrade_result(
                    state,
                    generation,
                    GraphPermissionUpgradeOutcome::Denied,
                    Some(GRAPH_PERMISSION_DENIED_MESSAGE),
                ));
            }
            Err(WamAcquisitionFailure::Failed) => {
                return Ok(retained_permission_upgrade_result(
                    state,
                    generation,
                    GraphPermissionUpgradeOutcome::Failed,
                    Some(GRAPH_PERMISSION_FAILED_MESSAGE),
                ));
            }
        };

        match classify_graph_permission_candidate(&current.status, &candidate.status) {
            GraphPermissionCandidateDecision::Upgrade => {
                let status = candidate.status.clone();
                let published = lease
                    .publish_if_active(|| state.set_token_if_generation(generation, candidate));
                if published == Some(true) {
                    Ok(GraphPermissionUpgradeResult {
                        outcome: GraphPermissionUpgradeOutcome::Upgraded,
                        status,
                        message: None,
                    })
                } else if published.is_none() {
                    Ok(retained_permission_upgrade_result(
                        state,
                        generation,
                        GraphPermissionUpgradeOutcome::Cancelled,
                        None,
                    ))
                } else {
                    Ok(retained_permission_upgrade_result(
                        state,
                        generation,
                        GraphPermissionUpgradeOutcome::Stale,
                        Some(GRAPH_PERMISSION_STALE_MESSAGE),
                    ))
                }
            }
            GraphPermissionCandidateDecision::Unchanged => Ok(retained_permission_upgrade_result(
                state,
                generation,
                GraphPermissionUpgradeOutcome::Unchanged,
                None,
            )),
            GraphPermissionCandidateDecision::InvalidCandidate
            | GraphPermissionCandidateDecision::AccountMismatch
            | GraphPermissionCandidateDecision::TenantMismatch
            | GraphPermissionCandidateDecision::ScopeRegression => {
                Ok(retained_permission_upgrade_result(
                    state,
                    generation,
                    GraphPermissionUpgradeOutcome::Failed,
                    Some(GRAPH_PERMISSION_FAILED_MESSAGE),
                ))
            }
        }
    }

    const GRAPH_AUTH_CANCELLED_MESSAGE: &str = "Microsoft Graph sign-in was cancelled.";
    const GRAPH_AUTH_TIMED_OUT_MESSAGE: &str =
        "Microsoft Graph sign-in timed out after 120 seconds.";
    const GRAPH_AUTH_FAILED_MESSAGE: &str = "Windows could not complete Microsoft Graph sign-in.";
    const GRAPH_AUTH_STALE_MESSAGE: &str =
        "The sign-in result was superseded by a newer Graph connection change.";

    fn retained_auth_attempt(
        state: &GraphAuthState,
        expected_generation: u64,
        outcome: GraphAuthAttemptOutcome,
        capability: GraphHostCapability,
        message: Option<&'static str>,
    ) -> GraphAuthAttemptResult {
        let (token, generation) = state.get_valid_token_snapshot();
        let status = token
            .map(|cached| cached.status)
            .unwrap_or_else(GraphAuthStatus::disconnected);
        if generation == expected_generation {
            GraphAuthAttemptResult {
                outcome,
                status,
                capability,
                message: message.map(str::to_string),
            }
        } else {
            GraphAuthAttemptResult {
                outcome: GraphAuthAttemptOutcome::Stale,
                status,
                capability,
                message: Some(GRAPH_AUTH_STALE_MESSAGE.to_string()),
            }
        }
    }

    fn publish_authentication(
        state: &GraphAuthState,
        lease: &GraphInteractiveOperationLease,
        expected_generation: u64,
        token: CachedToken,
        capability: GraphHostCapability,
    ) -> GraphAuthAttemptResult {
        let status = token.status.clone();
        match lease.publish_if_active(|| state.set_token_if_generation(expected_generation, token))
        {
            Some(true) => GraphAuthAttemptResult {
                outcome: GraphAuthAttemptOutcome::Connected,
                status,
                capability,
                message: None,
            },
            None => retained_auth_attempt(
                state,
                expected_generation,
                GraphAuthAttemptOutcome::Cancelled,
                capability,
                Some(GRAPH_AUTH_CANCELLED_MESSAGE),
            ),
            Some(false) => retained_auth_attempt(
                state,
                expected_generation,
                GraphAuthAttemptOutcome::Stale,
                capability,
                Some(GRAPH_AUTH_STALE_MESSAGE),
            ),
        }
    }

    pub(crate) fn authenticate_app_registration(
        state: &GraphAuthState,
        lease: &GraphInteractiveOperationLease,
        expected_generation: u64,
        tenant_id: &str,
        client_id: &str,
        client_secret: &str,
    ) -> GraphAuthAttemptResult {
        authenticate_app_registration_with(state, lease, expected_generation, || {
            let tenant_id = uuid::Uuid::parse_str(tenant_id.trim())
                .map_err(|_| ClientCredentialsError::InvalidCredentials)?;
            let client_id = uuid::Uuid::parse_str(client_id.trim())
                .map_err(|_| ClientCredentialsError::InvalidCredentials)?;
            let token =
                acquire_client_credentials_token(tenant_id, client_id, client_secret, unix_now())?;
            let (token, expires_at) = token.into_parts();
            Ok(CachedToken {
                token,
                status: GraphAuthStatus {
                    is_authenticated: true,
                    user_principal_name: None,
                    object_id: None,
                    tenant_id: Some(tenant_id.to_string()),
                    app_registration_client_id: Some(client_id.to_string()),
                    granted_scopes: Vec::new(),
                    missing_scopes: Vec::new(),
                    expires_at: Some(expires_at),
                    capabilities: Default::default(),
                },
            })
        })
    }

    pub(crate) fn prepare_app_registration_authentication(
        state: &GraphAuthState,
    ) -> Result<u64, Box<GraphAuthAttemptResult>> {
        match state.claim_authentication() {
            Err(generation) => Ok(generation),
            Ok(cached) => Err(Box::new(GraphAuthAttemptResult {
                outcome: GraphAuthAttemptOutcome::Failed,
                status: cached.status,
                capability: GraphHostCapability::new(GraphHostCapabilityKind::Unknown),
                message: Some("Sign out of the current Microsoft Graph connection first.".into()),
            })),
        }
    }

    fn authenticate_app_registration_with(
        state: &GraphAuthState,
        lease: &GraphInteractiveOperationLease,
        expected_generation: u64,
        acquire: impl FnOnce() -> Result<CachedToken, ClientCredentialsError>,
    ) -> GraphAuthAttemptResult {
        let capability = GraphHostCapability::new(GraphHostCapabilityKind::Unknown);
        if state.get_valid_token_snapshot().1 != expected_generation {
            return retained_auth_attempt(
                state,
                expected_generation,
                GraphAuthAttemptOutcome::Stale,
                capability,
                Some(GRAPH_AUTH_STALE_MESSAGE),
            );
        }
        let cancelled = || {
            lease
                .cancellation_flag()
                .load(std::sync::atomic::Ordering::Acquire)
        };
        if cancelled() {
            return retained_auth_attempt(
                state,
                expected_generation,
                GraphAuthAttemptOutcome::Cancelled,
                capability,
                Some(GRAPH_AUTH_CANCELLED_MESSAGE),
            );
        }
        match acquire() {
            Ok(token) => {
                publish_authentication(state, lease, expected_generation, token, capability)
            }
            Err(error) => {
                let (outcome, message) = if cancelled() {
                    (
                        GraphAuthAttemptOutcome::Cancelled,
                        GRAPH_AUTH_CANCELLED_MESSAGE,
                    )
                } else if error == ClientCredentialsError::TimedOut {
                    (GraphAuthAttemptOutcome::TimedOut, error.message())
                } else {
                    (GraphAuthAttemptOutcome::Failed, error.message())
                };
                retained_auth_attempt(
                    state,
                    expected_generation,
                    outcome,
                    capability,
                    Some(message),
                )
            }
        }
    }

    fn unavailable_message(kind: GraphHostCapabilityKind) -> Option<&'static str> {
        match kind {
            GraphHostCapabilityKind::PersonalAccountOnly => Some(
                "Only a personal Microsoft account is available. Connect a Windows work or school account to use Microsoft Graph.",
            ),
            GraphHostCapabilityKind::NoOrganizationalAccount => Some(
                "No Windows work or school account is available for Microsoft Graph.",
            ),
            GraphHostCapabilityKind::ProviderUnavailable => Some(
                "Windows Web Account Manager is unavailable on this host.",
            ),
            GraphHostCapabilityKind::Available | GraphHostCapabilityKind::Unknown => None,
        }
    }

    /// Authenticate with Graph API via WAM on an off-thread worker.
    pub(crate) fn authenticate(
        state: &GraphAuthState,
        hwnd_raw: isize,
        lease: &GraphInteractiveOperationLease,
    ) -> GraphAuthAttemptResult {
        let expected_generation = match state.claim_authentication() {
            Ok(cached) => {
                return GraphAuthAttemptResult {
                    outcome: GraphAuthAttemptOutcome::Connected,
                    status: cached.status,
                    capability: GraphHostCapability::new(GraphHostCapabilityKind::Available),
                    message: None,
                }
            }
            Err(generation) => generation,
        };
        let deadline = wam::authentication_deadline();
        let capability = match wam::probe_host_capability_for_authentication(deadline, lease) {
            Ok(capability) => capability,
            Err(WamAcquisitionFailure::Cancelled) => {
                return retained_auth_attempt(
                    state,
                    expected_generation,
                    GraphAuthAttemptOutcome::Cancelled,
                    GraphHostCapability::new(GraphHostCapabilityKind::Unknown),
                    Some(GRAPH_AUTH_CANCELLED_MESSAGE),
                )
            }
            Err(WamAcquisitionFailure::TimedOut) => {
                return retained_auth_attempt(
                    state,
                    expected_generation,
                    GraphAuthAttemptOutcome::TimedOut,
                    GraphHostCapability::new(GraphHostCapabilityKind::Unknown),
                    Some(GRAPH_AUTH_TIMED_OUT_MESSAGE),
                )
            }
            Err(WamAcquisitionFailure::Denied | WamAcquisitionFailure::Failed) => {
                GraphHostCapability::new(GraphHostCapabilityKind::Unknown)
            }
        };
        if let Some(message) = unavailable_message(capability.kind) {
            return retained_auth_attempt(
                state,
                expected_generation,
                GraphAuthAttemptOutcome::Unavailable,
                capability,
                Some(message),
            );
        }

        match wam::acquire_token(hwnd_raw, deadline, lease) {
            Ok(token) => {
                publish_authentication(state, lease, expected_generation, token, capability)
            }
            Err(WamAcquisitionFailure::Cancelled) => retained_auth_attempt(
                state,
                expected_generation,
                GraphAuthAttemptOutcome::Cancelled,
                capability,
                Some(GRAPH_AUTH_CANCELLED_MESSAGE),
            ),
            Err(WamAcquisitionFailure::TimedOut) => retained_auth_attempt(
                state,
                expected_generation,
                GraphAuthAttemptOutcome::TimedOut,
                capability,
                Some(GRAPH_AUTH_TIMED_OUT_MESSAGE),
            ),
            Err(WamAcquisitionFailure::Denied | WamAcquisitionFailure::Failed) => {
                retained_auth_attempt(
                    state,
                    expected_generation,
                    GraphAuthAttemptOutcome::Failed,
                    capability,
                    Some(GRAPH_AUTH_FAILED_MESSAGE),
                )
            }
        }
    }

    pub(crate) fn request_missing_permissions(
        state: &GraphAuthState,
        hwnd_raw: isize,
        lease: &GraphInteractiveOperationLease,
    ) -> Result<GraphPermissionUpgradeResult, AppError> {
        let deadline = wam::authentication_deadline();
        request_missing_permissions_with(state, lease, || {
            wam::acquire_token(hwnd_raw, deadline, lease)
        })
    }

    /// Get current auth status without triggering a new auth flow.
    pub fn get_auth_status(state: &GraphAuthState) -> GraphAuthStatus {
        current_auth_status(state)
    }

    /// Sign out — clear cached token and GUID cache.
    pub fn sign_out(state: &GraphAuthState) {
        state.clear_token();
    }

    /// Resolve a batch of GUIDs to app display names via Graph API.
    pub fn resolve_guids(
        state: &GraphAuthState,
        guids: &[String],
    ) -> Result<GraphResolutionResult, AppError> {
        if guids.len() > MAX_GRAPH_RESOLUTION_IDS {
            return Err(AppError::Internal(format!(
                "Graph app resolution is limited to {MAX_GRAPH_RESOLUTION_IDS} identifiers."
            )));
        }
        let (token, generation) = state
            .get_valid_token()
            .ok_or_else(|| AppError::Internal("Not authenticated. Please sign in first.".into()))?;

        let mut resolved: HashMap<String, GraphAppInfo> = HashMap::new();
        let mut to_fetch: Vec<String> = Vec::new();
        let mut queued = HashSet::new();
        let mut invalid_identifiers = 0_usize;

        for guid in guids {
            let Some(normalized) = normalize_graph_guid(guid) else {
                invalid_identifiers += 1;
                continue;
            };
            if let Some(cached) = state.get_cached_app(generation, &normalized) {
                resolved.insert(normalized, cached);
            } else if queued.insert(normalized.clone()) {
                to_fetch.push(normalized);
            }
        }

        let mut errors = Vec::new();
        if invalid_identifiers > 0 {
            errors.push(format!(
                "Skipped {invalid_identifiers} invalid app identifier(s)."
            ));
        }

        if to_fetch.is_empty() {
            return Ok(GraphResolutionResult {
                resolved,
                not_found: vec![],
                errors,
            });
        }

        let mut not_found = Vec::new();

        // Graph $batch supports max 20 requests per batch
        for chunk in to_fetch.chunks(20) {
            let chunk_result = resolve_app_chunk_with_fallback(
                chunk,
                |guids| fetch_apps_batch(&token.token, guids),
                |guid| fetch_single_app(&token.token, guid),
            )
            .map_err(|error| graph_request_error(state, generation, error))?;

            for (guid, info) in chunk_result.resolved {
                resolved.insert(guid, info);
            }
            not_found.extend(chunk_result.not_found);
            errors.extend(chunk_result.errors);
        }

        state.cache_apps(generation, &resolved);

        Ok(GraphResolutionResult {
            resolved,
            not_found,
            errors,
        })
    }

    /// Fetch all Intune apps, scripts, and remediations for pre-populating the cache.
    pub fn fetch_all_apps(state: &GraphAuthState) -> Result<Vec<GraphAppInfo>, AppError> {
        let (token, generation) = state
            .get_valid_token()
            .ok_or_else(|| AppError::Internal("Not authenticated. Please sign in first.".into()))?;

        let mut all: Vec<GraphAppInfo> = Vec::new();

        // Win32/LOB/Store apps
        all.extend(
            fetch_paginated(
                &token.token,
                &format!(
                    "{GRAPH_BETA_BASE}/deviceAppManagement/mobileApps?$select=id,displayName,publisher"
                ),
                None,
                "DeviceManagementApps.Read.All",
            )
            .map_err(|error| graph_request_error(state, generation, error))?,
        );

        // Proactive Remediations (Health Scripts)
        match fetch_paginated(
        &token.token,
        &format!("{GRAPH_BETA_BASE}/deviceManagement/deviceHealthScripts?$select=id,displayName,publisher"),
        Some("#microsoft.graph.deviceHealthScript"),
        "DeviceManagementScripts.Read.All",
    ) {
        Ok(items) => all.extend(items),
        Err(error) if error.invalidates_auth() => {
            return Err(graph_request_error(state, generation, error));
        }
        Err(error) => log::warn!("event=graph_skip_health_scripts error=\"{error}\""),
    }

        // Platform scripts (PowerShell scripts deployed via Intune)
        match fetch_paginated(
            &token.token,
            &format!(
                "{GRAPH_BETA_BASE}/deviceManagement/deviceManagementScripts?$select=id,displayName"
            ),
            Some("#microsoft.graph.deviceManagementScript"),
            "DeviceManagementScripts.Read.All",
        ) {
            Ok(items) => all.extend(items),
            Err(error) if error.invalidates_auth() => {
                return Err(graph_request_error(state, generation, error));
            }
            Err(error) => {
                log::warn!("event=graph_skip_device_scripts error=\"{error}\"");
            }
        }

        // Shell scripts (macOS)
        match fetch_paginated(
            &token.token,
            &format!(
                "{GRAPH_BETA_BASE}/deviceManagement/deviceShellScripts?$select=id,displayName"
            ),
            Some("#microsoft.graph.deviceShellScript"),
            "DeviceManagementScripts.Read.All",
        ) {
            Ok(items) => all.extend(items),
            Err(error) if error.invalidates_auth() => {
                return Err(graph_request_error(state, generation, error));
            }
            Err(error) => log::warn!("event=graph_skip_shell_scripts error=\"{error}\""),
        }

        let cache_map: HashMap<String, GraphAppInfo> =
            all.iter().map(|a| (a.id.clone(), a.clone())).collect();
        state.replace_apps(generation, cache_map);

        Ok(all)
    }

    /// Fetch all items from a paginated Graph API endpoint.
    /// `default_type` is used when the response items don't include `@odata.type`.
    fn fetch_paginated(
        token: &str,
        initial_url: &str,
        default_type: Option<&str>,
        required_scope: &str,
    ) -> Result<Vec<GraphAppInfo>, GraphClientError> {
        let transport = UreqGraphTransport {
            access_token: token,
            deadline: None,
        };
        let cancellation = NoGraphCancellation;
        let client = GraphClient::new("graph.microsoft.com", &transport, &cancellation);
        let values = client.get_paginated::<serde_json::Value>(initial_url, required_scope)?;
        parse_graph_app_values(&values, default_type, required_scope)
    }

    // ── Internal helpers ────────────────────────────────────────────────────────

    fn fetch_apps_batch(
        token: &str,
        guids: &[String],
    ) -> Result<GraphResolutionResult, GraphClientError> {
        let requests: Vec<serde_json::Value> = guids
        .iter()
        .enumerate()
        .map(|(i, guid)| {
            serde_json::json!({
                "id": i.to_string(),
                "method": "GET",
                "url": format!("/deviceAppManagement/mobileApps/{guid}?$select=id,displayName,publisher")
            })
        })
        .collect();

        let batch_body = serde_json::json!({ "requests": requests });
        let body_bytes = serde_json::to_vec(&batch_body).map_err(|_| {
            GraphClientError::new(
                GraphClientErrorKind::InvalidResponse,
                "DeviceManagementApps.Read.All",
            )
        })?;
        let transport = UreqGraphTransport {
            access_token: token,
            deadline: None,
        };
        let cancellation = NoGraphCancellation;
        let client = GraphClient::new("graph.microsoft.com", &transport, &cancellation);
        let outcomes = client.request_batch_json::<serde_json::Value>(GraphTransportRequest {
            method: GraphHttpMethod::Post,
            url: format!("{GRAPH_BETA_BASE}/$batch"),
            consistency_level: None,
            content_type: Some("application/json".to_string()),
            body: Some(body_bytes),
            required_scope: "DeviceManagementApps.Read.All".to_string(),
        })?;

        let mut resolved = HashMap::new();
        let mut not_found = Vec::new();

        for (guid, outcome) in guids.iter().zip(outcomes) {
            match outcome {
                GraphBatchItem::Success(body) => {
                    let app = parse_graph_app_json(
                        &body,
                        None,
                        Some(guid),
                        "DeviceManagementApps.Read.All",
                    )?;
                    resolved.insert(app.id.clone(), app);
                }
                GraphBatchItem::NotFound => not_found.push(guid.clone()),
            }
        }

        Ok(GraphResolutionResult {
            resolved,
            not_found,
            errors: Vec::new(),
        })
    }

    fn fetch_single_app(token: &str, guid: &str) -> Result<Option<GraphAppInfo>, GraphClientError> {
        let url = format!(
        "{GRAPH_BETA_BASE}/deviceAppManagement/mobileApps/{guid}?$select=id,displayName,publisher"
    );
        let transport = UreqGraphTransport {
            access_token: token,
            deadline: None,
        };
        let cancellation = NoGraphCancellation;
        let client = GraphClient::new("graph.microsoft.com", &transport, &cancellation);
        let request = GraphTransportRequest {
            method: GraphHttpMethod::Get,
            url,
            consistency_level: None,
            content_type: None,
            body: None,
            required_scope: "DeviceManagementApps.Read.All".to_string(),
        };

        match client.request_json::<serde_json::Value>(request) {
            Ok(body) => {
                parse_graph_app_json(&body, None, Some(guid), "DeviceManagementApps.Read.All")
                    .map(Some)
            }
            Err(error) if error.kind == GraphClientErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    #[cfg(test)]
    mod permission_upgrade_tests {
        use std::cell::Cell;

        use super::super::models::GraphPermissionUpgradeOutcome;
        use super::super::{GraphAuthCapabilities, GRAPH_DELEGATED_SCOPES};
        use super::*;

        const ORIGINAL_TOKEN: &str = "original-memory-only-token";
        const CANDIDATE_TOKEN: &str = "candidate-memory-only-token";
        const NEWER_TOKEN: &str = "newer-memory-only-token";

        fn status(
            is_authenticated: bool,
            upn: Option<&str>,
            tenant: Option<&str>,
            granted_scopes: &[&str],
        ) -> GraphAuthStatus {
            GraphAuthStatus {
                is_authenticated,
                user_principal_name: upn.map(str::to_string),
                // Same-account fixtures share one authoritative `oid`; the
                // account-mismatch cases below diverge on the UPN secondary
                // signal instead.
                object_id: Some("00000000-0000-0000-0000-0000000000a1".to_string()),
                tenant_id: tenant.map(str::to_string),
                app_registration_client_id: None,
                granted_scopes: granted_scopes
                    .iter()
                    .map(|scope| (*scope).to_string())
                    .collect(),
                missing_scopes: GRAPH_DELEGATED_SCOPES
                    .iter()
                    .filter(|required| {
                        !granted_scopes
                            .iter()
                            .any(|scope| scope.eq_ignore_ascii_case(required))
                    })
                    .map(|scope| (*scope).to_string())
                    .collect(),
                expires_at: Some(unix_now() + 3_600),
                capabilities: GraphAuthCapabilities::default(),
            }
        }

        fn token(value: &str, upn: &str, tenant: &str, granted_scopes: &[&str]) -> CachedToken {
            CachedToken {
                token: value.to_string(),
                status: status(true, Some(upn), Some(tenant), granted_scopes),
            }
        }

        fn seed_partial_state() -> GraphAuthState {
            let state = GraphAuthState::new();
            assert!(state.set_token_if_generation(
                0,
                token(
                    ORIGINAL_TOKEN,
                    "user@contoso.example",
                    "tenant-a",
                    &[GRAPH_DELEGATED_SCOPES[0]],
                ),
            ));
            state
        }

        #[test]
        fn cancelling_app_registration_during_exchange_discards_the_token() {
            let state = GraphAuthState::new();
            let ticket = state
                .reserve_interactive_operation(GraphInteractiveOperationKind::Authentication)
                .expect("authentication ticket");
            let lease = state
                .claim_interactive_operation(
                    &ticket.attempt_id,
                    GraphInteractiveOperationKind::Authentication,
                )
                .expect("authentication lease");

            let generation = prepare_app_registration_authentication(&state).unwrap();
            let result = authenticate_app_registration_with(&state, &lease, generation, || {
                assert!(state.cancel_interactive_operation(&ticket.attempt_id));
                Ok(token(CANDIDATE_TOKEN, "", "tenant-a", &[]))
            });

            assert_eq!(result.outcome, GraphAuthAttemptOutcome::Cancelled);
            assert_eq!(result.status, GraphAuthStatus::disconnected());
            assert!(state.get_valid_token().is_none());
        }

        #[test]
        fn invalid_app_registration_ids_fail_before_exchange() {
            let state = GraphAuthState::new();
            let ticket = state
                .reserve_interactive_operation(GraphInteractiveOperationKind::Authentication)
                .expect("authentication ticket");
            let lease = state
                .claim_interactive_operation(
                    &ticket.attempt_id,
                    GraphInteractiveOperationKind::Authentication,
                )
                .expect("authentication lease");
            let generation = prepare_app_registration_authentication(&state).unwrap();
            let result = authenticate_app_registration(
                &state,
                &lease,
                generation,
                "not-a-directory-id",
                "00000000-0000-4000-8000-000000000002",
                "synthetic-secret",
            );

            assert_eq!(result.outcome, GraphAuthAttemptOutcome::Failed);
            assert_eq!(
                result.message.as_deref(),
                Some(ClientCredentialsError::InvalidCredentials.message())
            );
            assert!(state.get_valid_token().is_none());
        }

        #[test]
        fn app_registration_rejects_an_active_delegated_session() {
            let state = seed_partial_state();
            let before = stored_token_and_generation(&state);
            let result = prepare_app_registration_authentication(&state)
                .expect_err("an active connection must block the exchange");

            assert_eq!(result.outcome, GraphAuthAttemptOutcome::Failed);
            assert_eq!(stored_token_and_generation(&state), before);
        }

        #[test]
        fn app_registration_cannot_start_a_queued_exchange_after_sign_out() {
            let state = GraphAuthState::new();
            let ticket = state
                .reserve_interactive_operation(GraphInteractiveOperationKind::Authentication)
                .unwrap();
            let lease = state
                .claim_interactive_operation(
                    &ticket.attempt_id,
                    GraphInteractiveOperationKind::Authentication,
                )
                .unwrap();

            let generation = prepare_app_registration_authentication(&state).unwrap();
            sign_out(&state);
            let result = authenticate_app_registration_with(&state, &lease, generation, || {
                panic!("a stale request must not start the exchange")
            });

            assert_eq!(result.outcome, GraphAuthAttemptOutcome::Stale);
            assert!(state.get_valid_token().is_none());
        }

        fn request_missing_permissions_for_test<F>(
            state: &GraphAuthState,
            acquire: F,
        ) -> Result<GraphPermissionUpgradeResult, AppError>
        where
            F: FnOnce() -> Result<CachedToken, WamAcquisitionFailure>,
        {
            let registry = Arc::new(GraphInteractiveOperationRegistry::default());
            let ticket = registry
                .reserve(GraphInteractiveOperationKind::PermissionConsent)
                .expect("test operation ticket");
            let lease = registry
                .claim(
                    &ticket.attempt_id,
                    GraphInteractiveOperationKind::PermissionConsent,
                )
                .expect("test operation lease");
            request_missing_permissions_with(state, &lease, acquire)
        }

        fn stored_token_and_generation(state: &GraphAuthState) -> (String, u64) {
            let guard = state.inner.access_token.lock().unwrap();
            let cached = guard.value.as_ref().expect("cached token");
            (cached.token.clone(), guard.generation)
        }

        fn assert_rejected_candidate_retains_current(candidate: CachedToken) {
            let state = seed_partial_state();
            let before = stored_token_and_generation(&state);

            let result = request_missing_permissions_for_test(&state, || Ok(candidate))
                .expect("candidate rejection is a structured outcome");

            assert_eq!(result.outcome, GraphPermissionUpgradeOutcome::Failed);
            assert!(result.message.is_some());
            assert_eq!(result.status, current_auth_status(&state));
            assert_eq!(stored_token_and_generation(&state), before);
            assert!(!format!("{result:?}").contains(CANDIDATE_TOKEN));
        }

        fn assert_acquisition_failure_retains_current(
            failure: WamAcquisitionFailure,
            expected_outcome: GraphPermissionUpgradeOutcome,
            expects_message: bool,
        ) {
            let state = seed_partial_state();
            let before = stored_token_and_generation(&state);

            let result = request_missing_permissions_for_test(&state, || Err(failure))
                .expect("acquisition failure is a structured outcome");

            assert_eq!(result.outcome, expected_outcome);
            assert_eq!(result.message.is_some(), expects_message);
            assert_eq!(result.status, current_auth_status(&state));
            assert_eq!(stored_token_and_generation(&state), before);
        }

        #[test]
        fn graph_permission_upgrade_disconnected_precondition_does_not_invoke_wam() {
            let state = GraphAuthState::new();
            let calls = Cell::new(0);

            let result = request_missing_permissions_for_test(&state, || {
                calls.set(calls.get() + 1);
                unreachable!("disconnected precondition must stop before WAM")
            });

            assert!(result.is_err());
            assert_eq!(calls.get(), 0);
        }

        #[test]
        fn graph_permission_upgrade_complete_precondition_does_not_invoke_wam() {
            let state = GraphAuthState::new();
            assert!(state.set_token_if_generation(
                0,
                token(
                    ORIGINAL_TOKEN,
                    "user@contoso.example",
                    "tenant-a",
                    &GRAPH_DELEGATED_SCOPES,
                ),
            ));
            let calls = Cell::new(0);

            let result = request_missing_permissions_for_test(&state, || {
                calls.set(calls.get() + 1);
                unreachable!("complete precondition must stop before WAM")
            });

            assert!(result.is_err());
            assert_eq!(calls.get(), 0);
        }

        #[test]
        fn graph_permission_upgrade_strict_superset_replaces_token_and_advances_once() {
            let state = seed_partial_state();
            let (_, before_generation) = stored_token_and_generation(&state);
            let before_dependent_advances = state
                .inner
                .dependent_generation_advances
                .load(std::sync::atomic::Ordering::Relaxed);
            let candidate = token(
                CANDIDATE_TOKEN,
                "user@contoso.example",
                "tenant-a",
                &[GRAPH_DELEGATED_SCOPES[0], GRAPH_DELEGATED_SCOPES[1]],
            );
            let expected_status = candidate.status.clone();
            let calls = Cell::new(0);

            let result = request_missing_permissions_for_test(&state, || {
                calls.set(calls.get() + 1);
                Ok(candidate)
            })
            .expect("strict superset upgrade");

            assert_eq!(calls.get(), 1);
            assert_eq!(result.outcome, GraphPermissionUpgradeOutcome::Upgraded);
            assert_eq!(result.status, expected_status);
            assert!(result.message.is_none());
            assert_eq!(
                stored_token_and_generation(&state),
                (CANDIDATE_TOKEN.to_string(), before_generation + 1)
            );
            assert_eq!(
                state
                    .inner
                    .dependent_generation_advances
                    .load(std::sync::atomic::Ordering::Relaxed),
                before_dependent_advances + 1
            );
        }

        #[test]
        fn graph_permission_upgrade_cancelled_lease_blocks_candidate_publication() {
            let state = seed_partial_state();
            let before = stored_token_and_generation(&state);
            let registry = Arc::new(GraphInteractiveOperationRegistry::default());
            let ticket = registry
                .reserve(GraphInteractiveOperationKind::PermissionConsent)
                .unwrap();
            let lease = registry
                .claim(
                    &ticket.attempt_id,
                    GraphInteractiveOperationKind::PermissionConsent,
                )
                .expect("test operation lease");
            assert!(registry.cancel(&ticket.attempt_id));
            let candidate = token(
                CANDIDATE_TOKEN,
                "user@contoso.example",
                "tenant-a",
                &[GRAPH_DELEGATED_SCOPES[0], GRAPH_DELEGATED_SCOPES[1]],
            );

            let result = request_missing_permissions_with(&state, &lease, || Ok(candidate))
                .expect("cancelled publication is a structured outcome");

            assert_eq!(result.outcome, GraphPermissionUpgradeOutcome::Cancelled);
            assert_eq!(result.status, current_auth_status(&state));
            assert_eq!(stored_token_and_generation(&state), before);
        }

        #[test]
        fn graph_permission_upgrade_equal_scopes_retain_original_token_and_generation() {
            let state = seed_partial_state();
            let before = stored_token_and_generation(&state);
            let candidate = token(
                CANDIDATE_TOKEN,
                "USER@CONTOSO.EXAMPLE",
                "TENANT-A",
                &[GRAPH_DELEGATED_SCOPES[0]],
            );

            let result = request_missing_permissions_for_test(&state, || Ok(candidate))
                .expect("equal scopes are unchanged");

            assert_eq!(result.outcome, GraphPermissionUpgradeOutcome::Unchanged);
            assert!(result.message.is_none());
            assert_eq!(result.status, current_auth_status(&state));
            assert_eq!(stored_token_and_generation(&state), before);
        }

        #[test]
        fn graph_permission_upgrade_scope_subset_retains_original_token() {
            let state = seed_partial_state();
            assert!(state.set_token_if_generation(
                1,
                token(
                    ORIGINAL_TOKEN,
                    "user@contoso.example",
                    "tenant-a",
                    &[GRAPH_DELEGATED_SCOPES[0], GRAPH_DELEGATED_SCOPES[1]],
                ),
            ));
            let before = stored_token_and_generation(&state);
            let candidate = token(
                CANDIDATE_TOKEN,
                "user@contoso.example",
                "tenant-a",
                &[GRAPH_DELEGATED_SCOPES[0]],
            );

            let result = request_missing_permissions_for_test(&state, || Ok(candidate))
                .expect("scope regression is a structured failure");

            assert_eq!(result.outcome, GraphPermissionUpgradeOutcome::Failed);
            assert_eq!(result.status, current_auth_status(&state));
            assert_eq!(stored_token_and_generation(&state), before);
        }

        #[test]
        fn graph_permission_upgrade_account_mismatch_retains_original_token() {
            assert_rejected_candidate_retains_current(token(
                CANDIDATE_TOKEN,
                "other@contoso.example",
                "tenant-a",
                &[GRAPH_DELEGATED_SCOPES[0], GRAPH_DELEGATED_SCOPES[1]],
            ));
        }

        #[test]
        fn graph_permission_upgrade_tenant_mismatch_retains_original_token() {
            assert_rejected_candidate_retains_current(token(
                CANDIDATE_TOKEN,
                "user@contoso.example",
                "tenant-b",
                &[GRAPH_DELEGATED_SCOPES[0], GRAPH_DELEGATED_SCOPES[1]],
            ));
        }

        #[test]
        fn graph_permission_upgrade_invalid_candidate_retains_original_token() {
            assert_rejected_candidate_retains_current(CachedToken {
                token: CANDIDATE_TOKEN.to_string(),
                status: status(
                    false,
                    Some("user@contoso.example"),
                    Some("tenant-a"),
                    &[GRAPH_DELEGATED_SCOPES[0], GRAPH_DELEGATED_SCOPES[1]],
                ),
            });
        }

        #[test]
        fn graph_permission_upgrade_cancellation_retains_original_token() {
            assert_acquisition_failure_retains_current(
                WamAcquisitionFailure::Cancelled,
                GraphPermissionUpgradeOutcome::Cancelled,
                false,
            );
        }

        #[test]
        fn graph_permission_upgrade_timeout_retains_original_token() {
            assert_acquisition_failure_retains_current(
                WamAcquisitionFailure::TimedOut,
                GraphPermissionUpgradeOutcome::TimedOut,
                true,
            );
        }

        #[test]
        fn graph_permission_upgrade_denial_retains_original_token() {
            let state = seed_partial_state();
            let before = stored_token_and_generation(&state);

            let result =
                request_missing_permissions_for_test(&state, || Err(WamAcquisitionFailure::Denied))
                    .expect("provider denial is a structured outcome");

            assert_eq!(result.outcome, GraphPermissionUpgradeOutcome::Denied);
            assert!(result.message.is_some());
            assert_eq!(result.status, current_auth_status(&state));
            assert_eq!(stored_token_and_generation(&state), before);
        }

        #[test]
        fn graph_permission_upgrade_provider_failure_retains_original_token() {
            let state = seed_partial_state();
            let before = stored_token_and_generation(&state);

            let result =
                request_missing_permissions_for_test(&state, || Err(WamAcquisitionFailure::Failed))
                    .expect("provider failure is a structured outcome");

            assert_eq!(result.outcome, GraphPermissionUpgradeOutcome::Failed);
            assert!(result.message.is_some());
            assert_eq!(result.status, current_auth_status(&state));
            assert_eq!(stored_token_and_generation(&state), before);
        }

        #[test]
        fn graph_permission_upgrade_provider_denial_is_classified_without_exposing_detail() {
            let raw_provider_text = "AADSTS65004: UserDeclinedConsent; OAuth error=access_denied";
            let failure =
                wam_provider_status_failure(Some(65_004), Some(raw_provider_text.to_string()));
            assert!(matches!(failure, WamAcquisitionFailure::Denied));
        }

        #[test]
        fn graph_permission_upgrade_unrelated_provider_failure_stays_failed() {
            let failure = wam_provider_status_failure(
                Some(65_005),
                Some("AADSTS65005: MisconfiguredApplication".to_string()),
            );
            assert!(matches!(failure, WamAcquisitionFailure::Failed));
        }

        #[test]
        fn graph_permission_upgrade_newer_sign_out_prevents_stale_candidate_replacement() {
            let state = seed_partial_state();
            let candidate = token(
                CANDIDATE_TOKEN,
                "user@contoso.example",
                "tenant-a",
                &[GRAPH_DELEGATED_SCOPES[0], GRAPH_DELEGATED_SCOPES[1]],
            );

            let result = request_missing_permissions_for_test(&state, || {
                state.clear_token();
                Ok(candidate)
            })
            .expect("stale candidate is a structured outcome");

            assert_eq!(result.outcome, GraphPermissionUpgradeOutcome::Stale);
            assert!(!result.status.is_authenticated);
            assert!(result.message.is_some());
            let guard = state.inner.access_token.lock().unwrap();
            assert!(guard.value.is_none());
            assert_eq!(guard.generation, 2);
        }

        #[test]
        fn graph_permission_upgrade_newer_auth_prevents_stale_candidate_replacement() {
            let state = seed_partial_state();
            let candidate = token(
                CANDIDATE_TOKEN,
                "user@contoso.example",
                "tenant-a",
                &[GRAPH_DELEGATED_SCOPES[0], GRAPH_DELEGATED_SCOPES[1]],
            );
            let newer = token(
                NEWER_TOKEN,
                "newer@contoso.example",
                "tenant-a",
                &[GRAPH_DELEGATED_SCOPES[0]],
            );
            let newer_status = newer.status.clone();

            let result = request_missing_permissions_for_test(&state, || {
                assert!(state.set_token_if_generation(1, newer));
                Ok(candidate)
            })
            .expect("newer authentication wins");

            assert_eq!(result.outcome, GraphPermissionUpgradeOutcome::Stale);
            assert_eq!(result.status, newer_status);
            assert_eq!(
                stored_token_and_generation(&state),
                (NEWER_TOKEN.to_string(), 2)
            );
        }

        #[test]
        fn graph_permission_upgrade_stale_failure_returns_current_authoritative_status() {
            let state = seed_partial_state();
            let newer = token(
                NEWER_TOKEN,
                "newer@contoso.example",
                "tenant-a",
                &[GRAPH_DELEGATED_SCOPES[0]],
            );
            let newer_status = newer.status.clone();

            let result = request_missing_permissions_for_test(&state, || {
                assert!(state.set_token_if_generation(1, newer));
                Err(WamAcquisitionFailure::Failed)
            })
            .expect("stale failure is a structured outcome");

            assert_eq!(result.outcome, GraphPermissionUpgradeOutcome::Stale);
            assert_eq!(result.status, newer_status);
        }

        #[cfg(feature = "esp-diagnostics")]
        #[test]
        fn graph_permission_upgrade_success_clears_guid_cache_and_cancels_older_esp_work() {
            let state = seed_partial_state();
            let (_, generation) = stored_token_and_generation(&state);
            state.cache_apps(
                generation,
                &HashMap::from([(
                    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
                    GraphAppInfo {
                        id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
                        display_name: "Cached app".to_string(),
                        publisher: None,
                        odata_type: None,
                    },
                )]),
            );
            let operation = state
                .inner
                .esp_operations
                .begin("30000000-0000-4000-8000-000000000010", generation)
                .expect("ESP operation");
            assert!(!operation.is_cancelled());

            let result = request_missing_permissions_for_test(&state, || {
                Ok(token(
                    CANDIDATE_TOKEN,
                    "user@contoso.example",
                    "tenant-a",
                    &[GRAPH_DELEGATED_SCOPES[0], GRAPH_DELEGATED_SCOPES[1]],
                ))
            })
            .expect("strict superset upgrade");

            assert_eq!(result.outcome, GraphPermissionUpgradeOutcome::Upgraded);
            assert!(operation.is_cancelled());
            let cache = state.inner.guid_cache.lock().unwrap();
            assert_eq!(cache.generation, generation + 1);
            assert!(cache.apps.is_empty());
        }
    }

    #[cfg(all(test, feature = "esp-diagnostics"))]
    mod esp_tests {
        use super::*;
        use cmtraceopen_parser::intune::enrollment::windows::esp::EspIdentityEvidence;

        fn request(request_id: &str) -> EspGraphRequest {
            EspGraphRequest {
                request_id: request_id.to_string(),
                identity: EspIdentityEvidence {
                    device_name: Some("DEVICE-01".to_string()),
                    managed_device_id: None,
                    entra_device_id: None,
                    entdm_id: None,
                    tenant_id: None,
                    tenant_domain: None,
                    user_principal_name: None,
                    serial_number: None,
                    evidence: Vec::new(),
                },
                workload_ids: Vec::new(),
                selected_managed_device_id: None,
                evidence_window_start_utc: None,
                evidence_window_end_utc: None,
                enrollment_configuration_ids: Vec::new(),
                app_ids: Vec::new(),
                policy_references: Vec::new(),
                script_references: Vec::new(),
            }
        }

        fn valid_token() -> CachedToken {
            CachedToken {
                token: "memory-only-test-token".to_string(),
                status: GraphAuthStatus {
                    is_authenticated: true,
                    user_principal_name: Some("user@contoso.example".to_string()),
                    object_id: Some("00000000-0000-0000-0000-0000000000a1".to_string()),
                    tenant_id: Some("tenant-a".to_string()),
                    app_registration_client_id: None,
                    granted_scopes: Vec::new(),
                    missing_scopes: Vec::new(),
                    expires_at: Some(unix_now() + 3_600),
                    capabilities: super::super::GraphAuthCapabilities::all(),
                },
            }
        }

        #[test]
        fn disconnected_prepare_releases_request_id_ownership() {
            let state = GraphAuthState::new();

            for _ in 0..2 {
                let result = prepare_esp_diagnostics(
                    &state,
                    request("30000000-0000-4000-8000-000000000002"),
                );
                let error = match result {
                    Ok(_) => panic!("disconnected Graph state must not prepare a request"),
                    Err(error) => error,
                };
                assert_eq!(error.to_string(), "GraphNotConnected");
            }
        }

        #[test]
        fn matching_generation_invalidation_cancels_owned_operation_once() {
            let state = GraphAuthState::new();
            assert!(state.set_token_if_generation(0, valid_token()));
            let prepared =
                prepare_esp_diagnostics(&state, request("30000000-0000-4000-8000-000000000003"))
                    .expect("request ownership");
            assert!(!prepared.operation.is_cancelled());

            assert!(state.clear_token_if_generation(1));
            assert!(prepared.operation.is_cancelled());
            assert!(!state.clear_token_if_generation(1));
        }
    }
}

#[cfg(target_os = "windows")]
pub use windows_impl::*;

#[cfg(test)]
mod tests {
    use super::client::GraphClientErrorKind;
    use super::{
        parse_graph_app_json, parse_graph_app_values, GraphAppInfo, VersionedAuthSlot,
        VersionedGuidCache,
    };
    use std::collections::HashMap;

    const APP_A: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const APP_B: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    const APP_SCOPE: &str = "DeviceManagementApps.Read.All";

    #[test]
    fn graph_host_capability_distinguishes_organizational_and_personal_hosts() {
        use super::{
            classify_graph_host_capability, GraphAccountEnumeration as Accounts,
            GraphHostCapabilityKind as Capability,
        };

        for (organizational, personal, expected) in [
            (
                Accounts::Accounts(1),
                Accounts::Accounts(0),
                Capability::Available,
            ),
            (
                Accounts::Accounts(0),
                Accounts::Accounts(1),
                Capability::PersonalAccountOnly,
            ),
            (
                Accounts::Accounts(0),
                Accounts::Accounts(0),
                Capability::NoOrganizationalAccount,
            ),
            (
                Accounts::ProviderUnavailable,
                Accounts::Accounts(0),
                Capability::ProviderUnavailable,
            ),
            (
                Accounts::Unknown,
                Accounts::Accounts(0),
                Capability::Unknown,
            ),
            (
                Accounts::Accounts(0),
                Accounts::Unknown,
                Capability::Unknown,
            ),
        ] {
            assert_eq!(
                classify_graph_host_capability(organizational, personal),
                expected
            );
        }
    }

    #[test]
    fn graph_interactive_operation_issues_single_use_kind_bound_tickets() {
        let registry = std::sync::Arc::new(super::GraphInteractiveOperationRegistry::default());
        let first_ticket = registry
            .reserve(super::GraphInteractiveOperationKind::Authentication)
            .expect("first reservation should own the slot");
        assert_eq!(
            registry
                .reserve(super::GraphInteractiveOperationKind::PermissionConsent)
                .err(),
            Some(super::GraphInteractiveOperationError::Busy)
        );
        assert_eq!(
            registry
                .claim(
                    &first_ticket.attempt_id,
                    super::GraphInteractiveOperationKind::PermissionConsent,
                )
                .err(),
            Some(super::GraphInteractiveOperationError::InvalidTicket)
        );
        let first = registry
            .claim(
                &first_ticket.attempt_id,
                super::GraphInteractiveOperationKind::Authentication,
            )
            .expect("matching operation should claim its ticket");
        assert_eq!(
            registry
                .claim(
                    &first_ticket.attempt_id,
                    super::GraphInteractiveOperationKind::Authentication,
                )
                .err(),
            Some(super::GraphInteractiveOperationError::InvalidTicket)
        );
        assert!(!registry.cancel("22d12752-4b6e-45e0-aac4-0bc351e91118"));
        assert!(registry.cancel(&first_ticket.attempt_id));
        assert!(first.is_cancelled());
        assert!(!registry.cancel(&first_ticket.attempt_id));

        drop(first);
        let second_ticket = registry
            .reserve(super::GraphInteractiveOperationKind::PermissionConsent)
            .expect("dropping the lease should release ownership");
        assert_ne!(first_ticket.attempt_id, second_ticket.attempt_id);
        assert!(!registry.cancel(&first_ticket.attempt_id));
        let second = registry
            .claim(
                &second_ticket.attempt_id,
                super::GraphInteractiveOperationKind::PermissionConsent,
            )
            .unwrap();
        assert!(!second.is_cancelled());
    }

    #[test]
    fn graph_interactive_operation_never_publishes_after_matching_cancellation() {
        let registry = std::sync::Arc::new(super::GraphInteractiveOperationRegistry::default());
        let cancelled_ticket = registry
            .reserve(super::GraphInteractiveOperationKind::Authentication)
            .unwrap();
        let cancelled = registry
            .claim(
                &cancelled_ticket.attempt_id,
                super::GraphInteractiveOperationKind::Authentication,
            )
            .unwrap();
        assert!(registry.cancel(&cancelled_ticket.attempt_id));
        let mut published = false;
        assert_eq!(cancelled.publish_if_active(|| published = true), None,);
        assert!(!published);

        drop(cancelled);
        let completed_ticket = registry
            .reserve(super::GraphInteractiveOperationKind::Authentication)
            .unwrap();
        let completed = registry
            .claim(
                &completed_ticket.attempt_id,
                super::GraphInteractiveOperationKind::Authentication,
            )
            .unwrap();
        assert_eq!(completed.publish_if_active(|| 42), Some(42));
        assert!(!registry.cancel(&completed_ticket.attempt_id));
    }

    #[test]
    fn graph_interactive_operation_cancellation_retires_an_unclaimed_ticket() {
        let registry = std::sync::Arc::new(super::GraphInteractiveOperationRegistry::default());
        let retired = registry
            .reserve(super::GraphInteractiveOperationKind::Authentication)
            .unwrap();
        assert!(registry.cancel(&retired.attempt_id));
        assert_eq!(
            registry
                .claim(
                    &retired.attempt_id,
                    super::GraphInteractiveOperationKind::Authentication,
                )
                .err(),
            Some(super::GraphInteractiveOperationError::InvalidTicket)
        );
        assert!(registry
            .reserve(super::GraphInteractiveOperationKind::Authentication)
            .is_ok());
    }

    #[test]
    fn graph_permission_upgrade_recognizes_documented_consent_denial_markers() {
        for (error_code, message) in [
            (Some(65_004), None),
            (None, Some("AADSTS65004: user declined consent")),
            (None, Some("provider=UserDeclinedConsent")),
            (None, Some("error=access_denied&error_subcode=cancel")),
            (None, Some("aadsts65004: USERDECLINEDCONSENT")),
            (None, Some("ERROR=ACCESS_DENIED")),
        ] {
            assert!(
                super::is_wam_consent_denial(error_code, message),
                "documented denial was not recognized: {error_code:?} {message:?}"
            );
        }
    }

    #[test]
    fn graph_permission_upgrade_rejects_denial_near_misses_and_unrelated_failures() {
        for (error_code, message) in [
            (None, None),
            (Some(65_005), Some("AADSTS65005: MisconfiguredApplication")),
            (None, Some("AADSTS650040")),
            (None, Some("NotUserDeclinedConsent")),
            (None, Some("access_denied_suffix")),
            (None, Some("prefixaccess_denied")),
        ] {
            assert!(
                !super::is_wam_consent_denial(error_code, message),
                "near miss was classified as a denial: {error_code:?} {message:?}"
            );
        }
    }

    fn app(id: &str, name: &str) -> GraphAppInfo {
        GraphAppInfo {
            id: id.to_string(),
            display_name: name.to_string(),
            publisher: None,
            odata_type: None,
        }
    }

    #[test]
    fn graph_guid_cache_rejects_stale_results_across_auth_generations() {
        let mut cache = VersionedGuidCache::default();
        cache.reset_to(7);
        cache.insert_all(
            7,
            &HashMap::from([("app-a".to_string(), app("app-a", "Tenant A"))]),
        );
        assert_eq!(
            cache.get(7, "app-a").map(|app| app.display_name),
            Some("Tenant A".to_string())
        );

        cache.reset_to(8);
        assert!(cache.get(8, "app-a").is_none());

        cache.insert_all(
            7,
            &HashMap::from([("app-stale".to_string(), app("app-stale", "Stale tenant"))]),
        );
        assert!(cache.get(8, "app-stale").is_none());

        cache.insert_all(
            8,
            &HashMap::from([("app-b".to_string(), app("app-b", "Tenant B"))]),
        );
        cache.reset_to(7);
        assert_eq!(
            cache.get(8, "app-b").map(|app| app.display_name),
            Some("Tenant B".to_string())
        );
    }

    #[test]
    fn graph_guid_cache_full_snapshot_replaces_same_generation_entries() {
        let mut cache = VersionedGuidCache::default();
        cache.reset_to(7);
        cache.insert_all(
            7,
            &HashMap::from([("app-stale".to_string(), app("app-stale", "Old name"))]),
        );

        cache.replace_all(
            7,
            HashMap::from([("app-current".to_string(), app("app-current", "Current"))]),
        );

        assert!(cache.get(7, "app-stale").is_none());
        assert_eq!(
            cache.get(7, "app-current").map(|app| app.display_name),
            Some("Current".to_string())
        );

        cache.replace_all(
            6,
            HashMap::from([("app-wrong".to_string(), app("app-wrong", "Wrong tenant"))]),
        );
        assert!(cache.get(7, "app-wrong").is_none());
        assert!(cache.get(7, "app-current").is_some());
    }

    #[test]
    fn graph_auth_slot_rejects_stale_token_set_and_clear_mutations() {
        let mut slot = VersionedAuthSlot::default();
        let first_attempt = slot.replace(None);
        let newer_attempt = slot.replace(None);
        assert_eq!(
            slot.replace_if_generation(first_attempt, Some("token-stale")),
            None
        );
        assert_eq!(
            slot.replace_if_generation(newer_attempt, Some("token-a")),
            Some(3)
        );

        let stale_request = newer_attempt;
        let newer_generation = slot.replace(Some("token-b"));
        assert_eq!(newer_generation, 4);
        assert_eq!(slot.replace_if_generation(stale_request, None), None);
        assert_eq!(slot.value, Some("token-b"));

        assert_eq!(slot.replace_if_generation(newer_generation, None), Some(5));
        assert_eq!(slot.value, None);
    }

    #[test]
    fn successful_graph_app_payloads_require_canonical_matching_guids() {
        let canonical = parse_graph_app_json(
            &serde_json::json!({
                "id": "{AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA}",
                "displayName": "App A",
                "publisher": "Contoso"
            }),
            Some("#microsoft.graph.win32LobApp"),
            Some(APP_A),
            APP_SCOPE,
        )
        .expect("canonical response");
        assert_eq!(canonical.id, APP_A);
        assert_eq!(
            canonical.odata_type.as_deref(),
            Some("#microsoft.graph.win32LobApp")
        );

        for payload in [
            serde_json::json!({"id": "not-a-guid", "displayName": "Bad"}),
            serde_json::json!({"id": APP_A}),
            serde_json::json!({"id": APP_A, "displayName": 42}),
            serde_json::json!({"id": APP_A, "displayName": "Bad", "publisher": 42}),
            serde_json::json!({"id": APP_B, "displayName": "Wrong app"}),
        ] {
            let error = parse_graph_app_json(&payload, None, Some(APP_A), APP_SCOPE)
                .expect_err("malformed or mismatched 2xx payload must fail");
            assert_eq!(error.kind, GraphClientErrorKind::InvalidResponse);
        }
    }

    #[test]
    fn paginated_graph_app_payloads_fail_instead_of_dropping_malformed_items() {
        let values = vec![
            serde_json::json!({"id": APP_A, "displayName": "App A"}),
            serde_json::json!({"id": "bad", "displayName": "Discarded before fix"}),
        ];

        let error = parse_graph_app_values(&values, None, APP_SCOPE)
            .expect_err("one malformed successful item invalidates the page");
        assert_eq!(error.kind, GraphClientErrorKind::InvalidResponse);
    }
}
