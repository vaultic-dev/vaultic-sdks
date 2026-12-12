use std::fmt;

/// What went wrong, for matching without string-comparing messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    NotFound,
    Forbidden,
    Authentication,
    /// 410: the previous value's grace window expired (or it was never rotated).
    Gone,
    PlanUpgradeRequired,
    Network,
    Closed,
    Other,
}

/// Every failure the SDK reports. Messages never contain secret values.
#[derive(Debug, Clone)]
pub struct Error {
    pub kind: ErrorKind,
    pub message: String,
    pub status: Option<u16>,
    pub details: Option<serde_json::Value>,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub(crate) fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Error { kind, message: message.into(), status: None, details: None }
    }

    pub(crate) fn from_response(status: u16, body: Option<serde_json::Value>) -> Self {
        let mut details = match body {
            Some(serde_json::Value::Object(m)) => m,
            _ => Default::default(),
        };
        let message = match details.remove("error") {
            Some(serde_json::Value::String(s)) => s,
            _ => format!("request failed with status {status}"),
        };
        let kind = match status {
            404 => ErrorKind::NotFound,
            410 => ErrorKind::Gone,
            401 => ErrorKind::Authentication,
            403 if details.contains_key("requiredPlan") => ErrorKind::PlanUpgradeRequired,
            403 => ErrorKind::Forbidden,
            _ => ErrorKind::Other,
        };
        Error {
            kind,
            message,
            status: Some(status),
            details: if details.is_empty() { None } else { Some(serde_json::Value::Object(details)) },
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.status {
            Some(s) => write!(f, "vaultic: {} (HTTP {s})", self.message),
            None => write!(f, "vaultic: {}", self.message),
        }
    }
}

impl std::error::Error for Error {}
