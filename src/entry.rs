use std::fmt;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    service: String,
    username: String,
    password: String,
}


impl Entry {
    pub fn new(service:String, username:String, password:String) -> Self{
        Self {service, username, password}
    }

    pub fn service(&self) -> &str {
        &self.service
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn password(&self) -> &str {
        &self.password
    }
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Service : {}\n\tUsername : {}\n\tPassword : {}", self.service, self.username, self.password)
    }
}