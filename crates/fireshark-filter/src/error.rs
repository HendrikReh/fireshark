/// Error returned by the filter lexer, parser or compiler.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("filter error: {message} at position {position}")]
pub struct FilterError {
    pub message: String,
    /// Zero-based UTF-8 byte offset of the offending token, or input length at EOF.
    pub position: usize,
}

impl FilterError {
    pub fn new(message: impl Into<String>, position: usize) -> Self {
        Self {
            message: message.into(),
            position,
        }
    }
}
