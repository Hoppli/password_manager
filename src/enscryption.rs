

use std::fs;

use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use base64::{Engine, engine::general_purpose};
use rand::RngCore;
use serde::{Serialize, Deserialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};



#[derive(Debug)]
pub enum EncryptionError {
    Parsing(serde_json::Error),
    Encryption(aes_gcm::Error),
    FSError(std::io::Error),
    Decryption(String)
}

impl From<std::io::Error> for EncryptionError {
    fn from(err: std::io::Error) -> Self {
        EncryptionError::FSError(err)
    }
}

impl From<serde_json::Error> for EncryptionError {
    fn from(err: serde_json::Error) -> Self {
        EncryptionError::Parsing(err)
    }
}

impl From<aes_gcm::Error> for EncryptionError {
    fn from(err: aes_gcm::Error) -> Self {
        EncryptionError::Encryption(err)
    }
}


#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct Encrypted {
    pub nonce : String,
    pub ciphertext : String
}

impl Encrypted {
    pub fn new(nonce: String, ciphertext:String) -> Self{
        Self { nonce, ciphertext }
    }

    pub fn new_from_nonce_and_cipher(nonce: [u8; 12], ciphertext:Vec<u8>) -> Self{
        Self { nonce : general_purpose::STANDARD.encode(nonce), ciphertext : general_purpose::STANDARD.encode(ciphertext) }
    }

    pub fn derive_key(password: &str) -> [u8; 32] {
        let hash = Sha256::digest(password.as_bytes());
        hash.into()
    }

    pub fn generate_nonce() -> [u8; 12] {
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        nonce_bytes
    }


    pub fn encrypt_struct<T> (structure:&T, password: &str) -> Result<Self, EncryptionError>
    where
        T: Serialize,
    {
        let key = Encrypted::derive_key(password);
        let cipher= Aes256Gcm::new(&key.into());

        let nonce_bytes = Encrypted::generate_nonce();
        let nonce = Nonce::from_slice(&nonce_bytes);

        let plaintext = serde_json::to_string(&structure)?;

        let ciphertext = cipher.encrypt(nonce, plaintext.as_ref())?;

        Ok(Self::new_from_nonce_and_cipher(nonce_bytes, ciphertext))
    }


    pub fn decrypt<T>(&self, password: &str) -> Result<T, EncryptionError>
    where
        T: DeserializeOwned,
    {
        let key = Self::derive_key(password);

        let nonce_bytes = general_purpose::STANDARD
            .decode(&self.nonce)
            .map_err(|_| EncryptionError::Decryption("Invalid base64 for nonce".into()))?;

        let ciphertext_bytes = general_purpose::STANDARD
            .decode(&self.ciphertext)
            .map_err(|_| EncryptionError::Decryption("Invalid base64 for ciphertext".into()))?;

        if nonce_bytes.len() != 12 {
            return Err(EncryptionError::Decryption("Invalid nonce length".into()));
        }

        let nonce = aes_gcm::Nonce::from_slice(&nonce_bytes);
        let cipher = aes_gcm::Aes256Gcm::new(&key.into());

        let decrypted_bytes = cipher
            .decrypt(nonce, ciphertext_bytes.as_ref())
            .map_err(|_| EncryptionError::Decryption("Wrong password or corrupted file".into()))?;

        let value = serde_json::from_slice(&decrypted_bytes)?;

        Ok(value)
    }


    pub fn save_to(&self, path:&str) -> Result<(), EncryptionError> {
        let json = serde_json::to_string_pretty(&self)?;

        fs::write(path, json)?;
        Ok(())
    }

    pub fn load_from(path:&str) -> Result<Self, EncryptionError> {
        let content = fs::read_to_string(path)?;
        serde_json::from_str(&content).map_err(EncryptionError::Parsing)
    }
}

#[cfg(test)]
mod tests {

    use tempfile::NamedTempFile;

    use super::*;

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct TestData {
        id: u32,
        name: String,
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let value = String::from("Content");
        let password = "secret";

        let encrypted = Encrypted::encrypt_struct(&value, password).unwrap();
        let decrypted: String = encrypted.decrypt(password).unwrap();

        assert_eq!(value, decrypted);
    }

    #[test]
    fn encrypt_decrypt_roundtrip_complex_struct() {
        let value = TestData { id: 1, name:"Cedric".to_owned()};
        let password = "secret";

        let encrypted = Encrypted::encrypt_struct(&value, password).unwrap();
        let decrypted: TestData = encrypted.decrypt(password).unwrap();

        assert_eq!(value, decrypted);
    }
    

    #[test]
    fn encrypt_decrypt_roundtrip_empty_string() {
        let value = String::from("");
        let password = "secret";

        let encrypted = Encrypted::encrypt_struct(&value, password).unwrap();
        let decrypted: String = encrypted.decrypt(password).unwrap();

        assert_eq!(value, decrypted);
    }

    #[test]
    fn decrypt_with_wrong_password_fails() {
        let value = String::from("Content");

        let encrypted = Encrypted::encrypt_struct(&value, "secret").unwrap();
        let result: Result<String, _> = encrypted.decrypt("wrong");

        assert!(result.is_err());
    }

    #[test]
    fn save_and_load() {
        let value = String::from("");
        let password = "secret";

        let file = NamedTempFile::new().unwrap();

        let encrypted = Encrypted::encrypt_struct(&value, password).unwrap();
        encrypted.save_to(file.path().to_str().unwrap()).unwrap();


        let loaded = Encrypted::load_from(file.path().to_str().unwrap()).unwrap();

        assert_eq!(loaded.decrypt::<String>(password).unwrap(), value);
    }

    #[test]
    fn corrupted_ciphertext() {
        let value = TestData { id: 1, name:"Cedric".to_owned()};
        let mut encrypted = Encrypted::encrypt_struct(&value, "secret").unwrap();
        encrypted.ciphertext = "AAAA".to_string();

        let result: Result<String, _> = encrypted.decrypt("secret");
        assert!(result.is_err());
    }
}


