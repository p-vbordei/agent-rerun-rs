use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("schema violation: {0}")]
    Schema(String),
    #[error("jcs error: {0}")]
    Jcs(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("encoding error: {0}")]
    Encoding(String),
    #[error("invalid input: {0}")]
    Invalid(String),
}
