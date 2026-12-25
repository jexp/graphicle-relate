//! The edge adapter from the backend-neutral [`StoreError`] to this
//! program's HTTP-shaped [`Error`]. The mapping keeps the statuses the API
//! reports today:
//!
//! | `StoreError` | status |
//! |---|---|
//! | `Invalid` | 400 Bad Request |
//! | `Denied` | 403 Forbidden |
//! | `NotFound` | 404 Not Found |
//! | `Conflict` | 409 Conflict |
//! | `Exhausted` | 429 Too Many Requests |
//! | `Busy` | 503 Service Unavailable |
//! | `TooLarge` | 413 Payload Too Large |
//! | `Unsupported` | 400 Bad Request |
//! | `Unavailable` | 503 Service Unavailable |

use crate::Error;
use axum::http::StatusCode;
use graphicle_store::StoreError;

impl From<StoreError> for Error {
    fn from(error: StoreError) -> Self {
        let (status, message) = match error {
            StoreError::Denied => return Self::denied(),
            StoreError::Invalid(message) | StoreError::Unsupported(message) => {
                (StatusCode::BAD_REQUEST, message)
            }
            StoreError::NotFound(message) => (StatusCode::NOT_FOUND, message),
            StoreError::Conflict { kind } => (StatusCode::CONFLICT, kind),
            StoreError::Exhausted(message) => (StatusCode::TOO_MANY_REQUESTS, message),
            StoreError::TooLarge(message) => (StatusCode::PAYLOAD_TOO_LARGE, message),
            StoreError::Unavailable(message) => (StatusCode::SERVICE_UNAVAILABLE, message),
            busy @ StoreError::Busy { .. } => (StatusCode::SERVICE_UNAVAILABLE, busy.to_string()),
        };
        Self {
            status,
            message,
            provider_failure: None,
        }
    }
}

impl From<Error> for StoreError {
    fn from(error: Error) -> Self {
        match error.status {
            StatusCode::BAD_REQUEST => StoreError::Invalid(error.message),
            StatusCode::FORBIDDEN => StoreError::Denied,
            StatusCode::NOT_FOUND => StoreError::NotFound(error.message),
            StatusCode::CONFLICT => StoreError::Conflict {
                kind: error.message,
            },
            StatusCode::TOO_MANY_REQUESTS => StoreError::Exhausted(error.message),
            StatusCode::PAYLOAD_TOO_LARGE => StoreError::TooLarge(error.message),
            _ => StoreError::Unavailable(error.message),
        }
    }
}
