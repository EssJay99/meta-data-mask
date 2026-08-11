//! Optional lab control-plane stubs for Meta Data Mask.
//!
//! This service is **not** required to run the desktop app. Core protection is
//! MIT open source with no accounts, signup, or license gate. Issuance and VPN
//! entitlement routes exist only for operator/lab experiments and must stay
//! disabled for the default product path.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::SigningKey;
use metadata_mask_license::{
    issue_signed_license, public_key_fingerprint, DEFAULT_DEVICE_LIMIT, PRODUCT_ID,
};
use serde::{Deserialize, Serialize};
use tower_http::trace::TraceLayer;
use tracing::info;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

#[derive(Clone)]
struct AppState {
    issuance: Option<IssuanceState>,
    licenses: Arc<Mutex<HashMap<Uuid, StoredLicense>>>,
}

#[derive(Clone)]
struct IssuanceState {
    signing_key: SigningKey,
    token: String,
    fingerprint: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StoredLicense {
    license_id: Uuid,
    product: String,
    issued_at_unix: u64,
    device_limit: u8,
    kid: Option<String>,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    issuance_enabled: bool,
}

#[derive(Serialize)]
struct ErrorResponse {
    code: &'static str,
    message: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct IssueLicenseRequest {
    /// Optional device allowance. Defaults to 3. No identity fields accepted.
    device_limit: Option<u8>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IssueLicenseResponse {
    license_id: Uuid,
    product: String,
    issued_at_unix: u64,
    device_limit: u8,
    kid: Option<String>,
    public_key_fingerprint: String,
    license: String,
    stored_fields: [&'static str; 5],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct VpnEntitlementRequest {
    /// Opaque subscription token only. No account profile or browsing data.
    subscription_token: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VpnEntitlementResponse {
    state: &'static str,
    product: &'static str,
    detail: String,
    local_app_license_independent: bool,
}

/// Fields this control plane is forbidden to persist. Encoded in the API so
/// clients and auditors can falsify "no-logs" claims against the stub.
const NEVER_STORED: &[&str] = &[
    "source_ip",
    "destination_ip",
    "dns_queries",
    "browsing_history",
    "visited_urls",
    "file_paths",
    "file_contents",
    "scrubbed_metadata",
    "companion_activity",
    "vpn_traffic_payloads",
    "tunnel_packet_logs",
    "device_fingerprint",
    "email",
    "phone_number",
    "payment_instrument",
    "government_id",
    "precise_location",
    "user_accounts",
    "account_credentials",
];

const MAY_STORE_IF_ISSUANCE_ENABLED: &[&str] = &[
    "license_id",
    "product",
    "issued_at_unix",
    "device_limit",
    "kid",
];

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PrivacyPolicyResponse {
    policy_version: &'static str,
    no_activity_telemetry: bool,
    no_user_accounts: bool,
    core_shields_ungated: bool,
    offline_license_verify: bool,
    never_stored: &'static [&'static str],
    may_store_if_issuance_enabled: &'static [&'static str],
    vpn_entitlement_independent_of_app_license: bool,
    detail: &'static str,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            // Keep HTTP access logs quiet by default so routine issuance
            // traffic is not a de-facto activity timeline.
            EnvFilter::new("metadata_mask_api=info,tower_http=warn")
        }))
        .json()
        .init();

    let port = env::var("PORT")
        .unwrap_or_else(|_| "8080".to_owned())
        .parse::<u16>()
        .context("PORT must be a valid TCP port")?;
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    let state = AppState {
        issuance: load_issuance_state()?,
        licenses: Arc::new(Mutex::new(HashMap::new())),
    };

    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/privacy", get(privacy_policy))
        .route("/v1/licenses/issue", post(issue_license))
        .route("/v1/licenses/activate", post(activate_stub))
        .route(
            "/v1/vpn/entitlement",
            get(vpn_entitlement_get).post(vpn_entitlement_post),
        )
        // Method + path + status only. Never enable body logging.
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(address)
        .await
        .context("failed to bind API listener")?;
    info!(%address, "API listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("API server failed")
}

fn load_issuance_state() -> Result<Option<IssuanceState>> {
    let key_path = match env::var("MDM_ISSUANCE_PRIVATE_KEY_PATH") {
        Ok(path) => path,
        Err(_) => return Ok(None),
    };
    let token = env::var("MDM_ISSUANCE_TOKEN")
        .context("MDM_ISSUANCE_TOKEN is required when MDM_ISSUANCE_PRIVATE_KEY_PATH is set")?;
    if token.len() < 16 {
        bail!("MDM_ISSUANCE_TOKEN must be at least 16 characters");
    }
    if key_path.contains("prod") && env::var("MDM_ALLOW_PROD_ISSUANCE").ok().as_deref() != Some("1")
    {
        bail!("refusing production-looking key path without MDM_ALLOW_PROD_ISSUANCE=1");
    }
    let bytes = fs::read(&key_path)
        .with_context(|| format!("unable to read issuance private key at {key_path}"))?;
    if bytes.len() != 32 {
        bail!("issuance private key must be exactly 32 raw bytes");
    }
    let mut key_bytes = [0_u8; 32];
    key_bytes.copy_from_slice(&bytes);
    let signing_key = SigningKey::from_bytes(&key_bytes);
    let fingerprint = public_key_fingerprint(signing_key.verifying_key().as_bytes());
    info!(%fingerprint, "license issuance enabled");
    Ok(Some(IssuanceState {
        signing_key,
        token,
        fingerprint,
    }))
}

async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "metadata-mask-api",
        issuance_enabled: state.issuance.is_some(),
    })
}

async fn privacy_policy() -> Json<PrivacyPolicyResponse> {
    Json(PrivacyPolicyResponse {
        policy_version: "2026-08-11",
        no_activity_telemetry: true,
        no_user_accounts: true,
        core_shields_ungated: true,
        offline_license_verify: true,
        never_stored: NEVER_STORED,
        may_store_if_issuance_enabled: MAY_STORE_IF_ISSUANCE_ENABLED,
        vpn_entitlement_independent_of_app_license: true,
        detail: "Lab-only control API. Desktop core shields need no accounts or license keys. This API must not become a phone-home for browsing, DNS, files, tunnel activity, or entitlements. See docs/no-logs.md.",
    })
}

async fn issue_license(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<IssueLicenseRequest>,
) -> Result<Json<IssueLicenseResponse>, (StatusCode, Json<ErrorResponse>)> {
    let issuance = state.issuance.as_ref().ok_or_else(|| {
        error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "issuance_disabled",
            "Issuance is disabled until MDM_ISSUANCE_PRIVATE_KEY_PATH and MDM_ISSUANCE_TOKEN are set.",
        )
    })?;
    authorize_issuance(issuance, &headers)?;

    let device_limit = request.device_limit.unwrap_or(DEFAULT_DEVICE_LIMIT);
    let issued_at_unix = now_unix();
    let (claims, encoded) =
        issue_signed_license(&issuance.signing_key, issued_at_unix, device_limit).map_err(
            |error| error_response(StatusCode::BAD_REQUEST, "issue_failed", error.to_string()),
        )?;

    let stored = StoredLicense {
        license_id: claims.license_id,
        product: PRODUCT_ID.to_owned(),
        issued_at_unix: claims.issued_at_unix,
        device_limit: claims.device_limit,
        kid: claims.kid.clone(),
    };
    state
        .licenses
        .lock()
        .expect("license store lock")
        .insert(claims.license_id, stored.clone());

    Ok(Json(IssueLicenseResponse {
        license_id: stored.license_id,
        product: stored.product,
        issued_at_unix: stored.issued_at_unix,
        device_limit: stored.device_limit,
        kid: stored.kid,
        public_key_fingerprint: issuance.fingerprint.clone(),
        license: encoded,
        stored_fields: [
            "license_id",
            "product",
            "issued_at_unix",
            "device_limit",
            "kid",
        ],
    }))
}

async fn activate_stub() -> (StatusCode, Json<ErrorResponse>) {
    error_response(
        StatusCode::NOT_IMPLEMENTED,
        "not_implemented",
        "Online activation/device-count enforcement is reserved. Offline verify remains supported locally and stores no browsing data.",
    )
}

async fn vpn_entitlement_get() -> Json<VpnEntitlementResponse> {
    vpn_entitlement_response(None)
}

async fn vpn_entitlement_post(
    Json(request): Json<VpnEntitlementRequest>,
) -> Json<VpnEntitlementResponse> {
    vpn_entitlement_response(request.subscription_token)
}

fn vpn_entitlement_response(subscription_token: Option<String>) -> Json<VpnEntitlementResponse> {
    let state = if subscription_token
        .as_ref()
        .is_some_and(|token| !token.is_empty())
    {
        "pending_validation"
    } else {
        "not_subscribed"
    };
    Json(VpnEntitlementResponse {
        state,
        product: "metadata-mask-vpn",
        detail: "VPN entitlement is a separate optional subscription and never gates perpetual app features.".to_owned(),
        local_app_license_independent: true,
    })
}

fn authorize_issuance(
    issuance: &IssuanceState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    let provided = headers
        .get("x-mdm-issuance-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !constant_time_eq(provided.as_bytes(), issuance.token.as_bytes()) {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Missing or invalid issuance token.",
        ));
    }
    Ok(())
}

fn error_response(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
) -> (StatusCode, Json<ErrorResponse>) {
    (
        status,
        Json(ErrorResponse {
            code,
            message: message.into(),
        }),
    )
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (&left_byte, &right_byte) in left.iter().zip(right) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
