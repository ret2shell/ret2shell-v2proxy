use axum::{
    extract::{Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Json, Response},
};
use std::sync::Arc;
use tracing::{debug, error, info, warn};

use crate::{
    auth::{generate_token, parse_basic_auth, verify_password},
    models::{AuthRequest, UserSource},
    registry::proxy_request,
    AppState,
};

const DOCKER_DISTRIBUTION_API_VERSION: &str = "registry/2.0";

// Macro to get service name from environment variable
macro_rules! get_service_name {
    () => {
        std::env::var("V2_SERVICE").unwrap_or_else(|_| "ret2shell".to_string())
    };
}

#[macro_export]
macro_rules! get_www_auth_header {
    ($protocol:expr, $host:expr) => {{
        let realm = format!("{}://{}/v2/token", $protocol, $host);
        let service_name = std::env::var("V2_SERVICE").unwrap_or_else(|_| "ret2shell".to_string());
        format!(r#"Bearer realm="{}",service="{}""#, realm, service_name)
    }};
    ($headers:expr) => {{
        let protocol = if $headers
            .get("x-forwarded-proto")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("http")
            == "https"
        {
            "https"
        } else {
            "http"
        };

        let host = $headers
            .get("x-forwarded-host")
            .or_else(|| $headers.get("host"))
            .and_then(|h| h.to_str().ok())
            .unwrap_or("localhost");

        let realm = format!("{}://{}/v2/token", protocol, host);
        let service_name = std::env::var("V2_SERVICE").unwrap_or_else(|_| "ret2shell".to_string());
        format!(r#"Bearer realm="{}",service="{}""#, realm, service_name)
    }};
}

// Helper function to create WWW-Authenticate response
pub fn create_www_authenticate_response(headers: &HeaderMap) -> Response {
    let www_auth_value = get_www_auth_header!(headers);
    let mut response = Response::new(axum::body::Body::empty());
    *response.status_mut() = StatusCode::UNAUTHORIZED;
    response.headers_mut().insert(
        "WWW-Authenticate",
        HeaderValue::from_str(&www_auth_value).unwrap(),
    );
    response.headers_mut().insert(
        "Docker-Distribution-API-Version",
        HeaderValue::from_static(DOCKER_DISTRIBUTION_API_VERSION),
    );
    response
}

// Helper function to create error responses
fn create_error_response(status: StatusCode, message: &str) -> Response {
    let error_body = serde_json::json!({
        "errors": [{
            "code": match status {
                StatusCode::UNAUTHORIZED => "UNAUTHORIZED",
                StatusCode::FORBIDDEN => "FORBIDDEN",
                StatusCode::NOT_FOUND => "NOT_FOUND",
                StatusCode::BAD_REQUEST => "BAD_REQUEST",
                StatusCode::SERVICE_UNAVAILABLE => "SERVICE_UNAVAILABLE",
                _ => "UNKNOWN"
            },
            "message": message
        }]
    });

    let mut response = Response::new(axum::body::Body::from(error_body.to_string()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert("Content-Type", HeaderValue::from_static("application/json"));
    response
}

pub async fn health_check() -> impl IntoResponse {
    let service_name = get_service_name!();
    Json(serde_json::json!({
        "status": "healthy",
        "service": service_name
    }))
}

pub async fn registry_v2_check(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    // Check if authorization header is present
    if headers.get("authorization").is_none() {
        // Determine protocol and host from headers
        let protocol = if headers
            .get("x-forwarded-proto")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("http")
            == "https"
        {
            "https"
        } else {
            "http"
        };

        let default_host = format!("{}:{}", state.config.server.host, state.config.server.port);
        let host = headers
            .get("x-forwarded-host")
            .or_else(|| headers.get("host"))
            .and_then(|h| h.to_str().ok())
            .unwrap_or(&default_host);

        let www_auth_value = get_www_auth_header!(protocol, host);

        // Return 401 with WWW-Authenticate header to trigger Docker auth flow
        let mut response = Response::new(axum::body::Body::empty());
        *response.status_mut() = StatusCode::UNAUTHORIZED;
        response.headers_mut().insert(
            "WWW-Authenticate",
            HeaderValue::from_str(&www_auth_value).unwrap(),
        );
        response.headers_mut().insert(
            "Docker-Distribution-API-Version",
            HeaderValue::from_static(DOCKER_DISTRIBUTION_API_VERSION),
        );
        return response;
    }

    // If auth header is present, return success
    let mut response = Response::new(axum::body::Body::empty());
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        "Docker-Distribution-API-Version",
        HeaderValue::from_static(DOCKER_DISTRIBUTION_API_VERSION),
    );
    response
}

pub async fn auth_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<Vec<(String, String)>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let auth_req = AuthRequest::from(params);
    debug!(
        service = auth_req.service,
        scope = ?auth_req.scope,
        account = auth_req.account,
        "Auth request"
    );

    // Get authorization header
    let auth_header = match headers.get("authorization").and_then(|h| h.to_str().ok()) {
        Some(header) => header,
        None => {
            return create_error_response(StatusCode::UNAUTHORIZED, "Login required");
        }
    };

    // Parse basic auth
    let (username, password) = match parse_basic_auth(auth_header) {
        Some(credentials) => credentials,
        None => {
            return create_error_response(StatusCode::UNAUTHORIZED, "Failed to parse credentials");
        }
    };

    debug!("Authentication attempt for user: {}", username);

    let user = match state.htpasswd.user(&username).await {
        Ok(Some(user)) => user,
        Err(e) => {
            error!("Htpasswd error while getting user {}: {}", username, e);
            return create_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Service temporarily unavailable",
            );
        }
        // If not found in htpasswd, check the database
        Ok(None) => match state.database.get_user_by_username(&username).await {
            Ok(Some(user)) => user,
            Ok(None) => {
                warn!("User not found: {}", username);
                return create_error_response(
                    StatusCode::UNAUTHORIZED,
                    "Invalid username or password",
                );
            }
            Err(e) => {
                error!("Database error while getting user {}: {}", username, e);
                return create_error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Service temporarily unavailable",
                );
            }
        },
    };

    // Verify password
    let password_valid = match verify_password(&password, &user.password, user.source) {
        Ok(valid) => valid,
        Err(e) => {
            error!("Password verification error: {}", e);
            return create_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Service temporarily unavailable",
            );
        }
    };

    if !password_valid {
        warn!("Invalid password for user: {}", username);
        return create_error_response(StatusCode::UNAUTHORIZED, "Invalid username or password");
    }

    // Check if user can authenticate
    if !user.can_authenticate() {
        warn!(
            "User '{}' cannot authenticate (not verified or banned)",
            username
        );
        return create_error_response(
            StatusCode::UNAUTHORIZED,
            "Not verified or banned. Please check your account status.",
        );
    }

    // Check if user can access registry
    if !user.can_access_registry() {
        warn!("User '{}' does not have Game permission", username);
        return create_error_response(StatusCode::UNAUTHORIZED, "Access denied");
    }

    // Check scope permissions if specified
    let mut auth_req = auth_req;
    for scope in &mut auth_req.scope {
        let scope_parts: Vec<&str> = scope.split(':').collect();
        if scope_parts.len() >= 2 {
            let scope_name = scope_parts[1];

            // Parse namespace/image format
            let scope_image_parts: Vec<&str> = scope_name.splitn(2, '/').collect();

            if scope_image_parts.len() != 2 && scope_image_parts.len() != 1 {
                warn!("Invalid scope format: {}", scope_name);
                return create_error_response(StatusCode::BAD_REQUEST, "Invalid request format");
            }

            let (namespace, image_name) = if scope_image_parts.len() == 2 {
                (scope_image_parts[0], scope_image_parts[1])
            } else {
                ("library", scope_image_parts[0]) // Default to library if no namespace
            };

            // Check if image contains '/' (not allowed)
            if image_name.contains('/') {
                warn!("Image name contains '/', not allowed: {}", image_name);
                return create_error_response(StatusCode::BAD_REQUEST, "Invalid request format");
            }

            let actions: Vec<&str> = if scope_parts.len() >= 3 {
                scope_parts[2].split(',').collect()
            } else {
                vec![]
            };

            // For readonly user, only allow `pull` action
            if user.is_readonly() && actions.iter().any(|action| *action != "pull") {
                warn!("Readonly user '{}' requested non-pull actions", username);
                return create_error_response(StatusCode::UNAUTHORIZED, "Access denied");
            }

            // Special handling for library scope
            if namespace == "library" {
                // For library scope, check if user has required permissions
                if actions.contains(&"push") && !user.can_write_library() {
                    warn!(
                        "User '{}' does not have DevOps permission for library write",
                        username
                    );
                    return create_error_response(StatusCode::UNAUTHORIZED, "Access denied");
                }

                let mut scope_parts_clone = scope_parts.clone();
                let library_scope = format!("library/{}", scope_parts_clone[1]);
                scope_parts_clone[1] = &library_scope;
                info!("Converted scope {} -> {}", scope, library_scope);
                *scope = scope_parts_clone.join(":");
            } else {
                // Check if user is admin of the specified game scope
                match state.database.get_game_by_namespace(namespace).await {
                    Ok(Some(game)) => {
                        if user.source == UserSource::Database && !game.is_admin(user.id) {
                            warn!(
                                "User '{}' is not admin of game {}: {}",
                                username, game.id, game.bucket
                            );
                            return create_error_response(
                                StatusCode::UNAUTHORIZED,
                                "Access denied",
                            );
                        }
                        let bucket_clone = game.bucket.clone();
                        if bucket_clone != namespace {
                            // convert namespace from id to bucket
                            let mut scope_image_parts = scope_image_parts.to_vec();
                            scope_image_parts[0] = &bucket_clone;
                            let mut scope_parts = scope_parts.to_vec();
                            let scope_name = scope_image_parts.join("/");
                            scope_parts[1] = &scope_name;
                            let new_scope = scope_parts.join(":");
                            info!("Converted scope {} -> {}", scope, new_scope);
                            *scope = new_scope;
                        }
                    }
                    Ok(None) => {
                        warn!(
                            user = username,
                            "Game not found for namespace: {}", namespace
                        );
                        return create_error_response(StatusCode::UNAUTHORIZED, "Access denied");
                    }
                    Err(e) => {
                        error!("Database error while getting game: {}", e);
                        return create_error_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "Service temporarily unavailable",
                        );
                    }
                }
            }
        }
    }

    // Generate token
    let auth_response = match generate_token(&user, &auth_req, &state.config.auth.signing_key) {
        Ok(response) => response,
        Err(e) => {
            error!("Token generation error: {}", e);
            return create_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Service temporarily unavailable",
            );
        }
    };

    info!("Authentication successful for user: {}", username);

    // Return successful response
    let mut response = Response::new(axum::body::Body::from(
        serde_json::to_string(&auth_response).unwrap_or_default(),
    ));
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert("Content-Type", HeaderValue::from_static("application/json"));
    response
}

pub async fn proxy_handler(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Result<impl IntoResponse, StatusCode> {
    let path = request.uri().path();
    let method = request.method();

    debug!("Handling {} request to {}", method, path);

    // Perform the proxy request
    match proxy_request(state, request).await {
        Ok(response) => Ok(response),
        Err(status) => {
            error!("Proxy request failed with status: {}", status);
            Err(status)
        }
    }
}
