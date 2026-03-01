use std::io;
use std::io::Write;
use std::process::exit;

use clap::Parser;
use rpassword::read_password;



use password_manager::vault::*;
use password_manager::arguments::*;
use password_manager::error::AppError;

fn prompt_user() -> bool{
    print!("Do you want to create a new vault ? [Y/n]: ");
    io::stdout().flush().unwrap();

    let mut input = String::new();
    io::stdin().read_line(&mut input).unwrap();

    let answer = input.trim().to_lowercase();
    answer.is_empty() || answer == "y"
}

fn main() {
    let args = Arguments::parse();

    println!("Enter your master password:");

    let master_password = read_password().expect("Failed to read password");

    println!("You entered a password of length {}", master_password.len());

    
    let mut vault = match Vault::load(&args.save_file, &master_password) {
        Ok(v) => v,
        Err(e) => {
            println!("Accessing the vault failed: {e}");

            match e {
                AppError::Reading(_) => {
                    if prompt_user() {
                        Vault::new()
                    } else {
                        exit(2)
                    }
                }
                _ => exit(1),
            }
        }
    };

    match vault.handle_command(args.command) {

        Ok(CommandOutput::Listed(list)) => {for entry in list {
            println!("{entry}");
        }},
        Ok(CommandOutput::Found(entry)) => {println!("{entry}")},
        Ok(_) => {println!("Successfull operation")},

        Err(e) => {eprintln!("{e}");}
    }

    match vault.save(&args.save_file, &master_password) {
        Ok(_) => exit(0),
        Err(e) => {eprintln!("Couldn't exit properly : {e}");}
    }
}

