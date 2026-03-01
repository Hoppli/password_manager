use clap::{Parser, Subcommand};

const DEFAULT_SAVE_PATH : &str = "./save.json";

#[derive(Parser)]
pub struct Arguments {
    #[command(subcommand)]
    pub command: Commands,

    #[arg(long= "save-file", short, default_value = DEFAULT_SAVE_PATH, global = true)]
    pub save_file: String
}

#[derive(Subcommand)]
pub enum Commands {
    Add {
        service : String,
        username : String,
        password : String,
    },
    List,
    Get {service : String},
    Delete {service : String}
}