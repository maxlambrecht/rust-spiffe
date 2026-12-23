//! Error types shared across SPIFFE APIs.

/// An error returned while decoding or encoding JSON.
///
/// `Display` and [`source`](std::error::Error::source) are those of the underlying JSON error,
/// whose type is not part of this crate's public API and may change between releases.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct JsonError {
    source: serde_json::Error,
}

impl JsonError {
    pub(crate) const fn new(source: serde_json::Error) -> Self {
        Self { source }
    }
}
