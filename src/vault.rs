use serde::{Deserialize, Serialize};
use crate::enscryption::*;
use crate::arguments::*;
use crate::entry::*;
use crate::error::AppError;


pub enum CommandOutput {
    Added,
    Deleted,
    Listed(Vec<Entry>),
    Found(Entry),
}



#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Vault {
    entries: Vec<Entry>
}

impl Vault {
    pub fn new() -> Self{
        Self {entries:Vec::new()}
    }

    pub fn save(&self, path: &str, master_password:&str) -> Result<(), AppError> {
        let encrypted = Encrypted::encrypt_struct(&self, master_password)?;
        encrypted.save_to(path).map_err(|err| err.into())
    }

    pub fn load(path: &str, master_password:&str) -> Result<Self, AppError> {
        let encrypted = Encrypted::load_from(path)?;
        encrypted.decrypt(master_password).map_err(|err| err.into())
    }

    pub fn push(&mut self, entry: Entry) -> Result<(), AppError> {
        if self.entries.iter().any(|e| e.service() == entry.service()) {
            return Err(AppError::DuplicateService(entry.service().to_owned()));
        }

        self.entries.push(entry);
        Ok(())
    }

    pub fn delete(&mut self, service: &str) -> Result<(), AppError> {
        let original_len = self.entries.len();

        self.entries.retain(|entry| entry.service() != service);

        if self.entries.len() == original_len {
            Err(AppError::NotFound(service.to_owned()))
        } else {
            Ok(())
        }
    }

    pub fn get(&self, service: &str) -> Result<&Entry, AppError> {
        self.entries
            .iter()
            .find(|entry| entry.service() == service)
            .ok_or(AppError::NotFound(service.to_owned()))
    }

    pub fn handle_command(&mut self, command:Commands) -> Result<CommandOutput, AppError> {
        match command {
        Commands::Add { service, username, password} => {
            self.push(Entry::new(service, username, password))?;
            Ok(CommandOutput::Added)
        }

        Commands::List => {Ok(CommandOutput::Listed(self.entries.clone()))}

        Commands::Delete { service } => {self.delete(&service)?; Ok(CommandOutput::Deleted)}

        Commands::Get { service } => {Ok(CommandOutput::Found(self.get(&service)?.clone()))}
    }
}}

impl Default for Vault {
    fn default() -> Self {
        Vault::new()
    }
}

#[cfg(test)]
mod tests {
    use tempfile::NamedTempFile;

    use super::*;


     #[test]
    fn test_add_and_get_entry() {
        let mut vault = Vault::new();

        let entry = Entry::new("service".to_owned(), "username".to_owned(), "password".to_owned());
        
        vault.push(entry.clone()).unwrap();

        assert_eq!(vault.get("service").unwrap(), &entry);
    }

    #[test]
    fn test_add_duplicated_entry() {
        let mut vault = Vault::new();

        let entry = Entry::new("service".to_owned(), "username".to_owned(), "password".to_owned());
        
        vault.push(entry.clone()).unwrap();
        assert!(vault.push(entry.clone()).is_err());

        assert_eq!(vault.get("service").unwrap(), &entry);
        assert_eq!(vault.entries.len(), 1);
        

        vault.delete("service").unwrap();

        assert!(vault.get("service").is_err());
    }

    #[test]
    fn test_get_non_existent_entry() {
        let vault = Vault::new();

        assert!(vault.get("service").is_err());
    }

    #[test]
    fn test_remove_get_entry() {
        let mut vault = Vault::new();

        let entry = Entry::new("service".to_owned(), "username".to_owned(), "password".to_owned());
        vault.push(entry.clone()).unwrap();
        assert_eq!(vault.get("service").unwrap(), &entry);

        vault.delete("service").unwrap();

        assert!(vault.get("service").is_err());
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let vault = Vault::new();
        let password = "secret";

        let encrypted = Encrypted::encrypt_struct(&vault, password).unwrap();
        let decrypted: Vault = encrypted.decrypt(password).unwrap();

        assert_eq!(vault, decrypted);
    }


    #[test]
    fn decrypt_with_wrong_password_fails() {
        let vault = Vault::new();

        let encrypted = Encrypted::encrypt_struct(&vault, "correct").unwrap();

        let result: Result<Vault, _> = encrypted.decrypt("wrong");

        assert!(result.is_err());
    }

    #[test]
    fn save_load_file() {
        let vault = Vault::new();
        let password = "secret";

        let file = NamedTempFile::new().unwrap();

        let encrypted = Encrypted::encrypt_struct(&vault, password).unwrap();

        encrypted.save_to(file.path().to_str().unwrap()).unwrap();

        let loaded = Encrypted::load_from(file.path().to_str().unwrap()).unwrap();

        assert_eq!(loaded.decrypt::<Vault>(password).unwrap(), vault);
    }

    #[test]
    fn save_load_file_wrong_password() {
        let vault = Vault::new();
        let password = "secret";

        let file = NamedTempFile::new().unwrap();

        let encrypted = Encrypted::encrypt_struct(&vault, password).unwrap();

        encrypted.save_to(file.path().to_str().unwrap()).unwrap();

        let loaded = Encrypted::load_from(file.path().to_str().unwrap()).unwrap();

        assert!(loaded.decrypt::<Vault>("wrong").is_err());
    }
}
