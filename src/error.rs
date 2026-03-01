use std::fmt;

use crate::enscryption::{self, EncryptionError};

#[derive(Debug)]
pub enum AppError {
    Saving(std::io::Error),
    Reading(std::io::Error),
    Parsing(serde_json::Error),
    Encryption(aes_gcm::Error),
    Decryption(String),
    NotFound(String),
    DuplicateService(String)
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppError::Saving(err) => write!(f, "Error saving file: {}", err),
            AppError::Reading(err) => write!(f, "Error reading file: {}", err),
            AppError::Parsing(err) => write!(f, "Error parsing JSON: {}", err),
            AppError::Encryption(err) => write!(f, "Encryption failed: {}", err),
            AppError::Decryption(msg) => write!(f, "Decryption failed: {}", msg),
            AppError::NotFound(msg) => write!(f, "{} was not found", msg),
            AppError::DuplicateService(msg) => write!(f, "{} already exists", msg),
        }
    }
}

impl From<std::io::Error> for AppError {
    fn from(err: std::io::Error) -> Self {
        AppError::Reading(err)
    }
}

impl From<serde_json::Error> for AppError {
    fn from(err: serde_json::Error) -> Self {
        AppError::Parsing(err)
    }
}

impl From<aes_gcm::Error> for AppError {
    fn from(err: aes_gcm::Error) -> Self {
        AppError::Encryption(err)
    }
}

impl From<enscryption::EncryptionError> for AppError {
    fn from(value: enscryption::EncryptionError) -> Self {
        match value {
            EncryptionError::Decryption(err) => AppError::Decryption(err),
            EncryptionError::FSError(err) => AppError::Reading(err),
            EncryptionError::Parsing(err) => AppError::Parsing(err),
            EncryptionError::Encryption(err) => AppError::Encryption(err)
        }
    }
}