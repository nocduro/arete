use argon2::password_hash::SaltString;
use argon2::password_hash::rand_core::OsRng;
use argon2::{Argon2, PasswordHasher};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct User {
    username: String,
    password_hash: String,
}

#[derive(Serialize, Deserialize)]
struct Config {
    #[serde(flatten)]
    rest: serde_json::Map<String, serde_json::Value>,
    users: Vec<User>,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("Usage: gen_users <username> <password>");
        std::process::exit(1);
    }

    let username = &args[1];
    let password = &args[2];

    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .expect("Failed to hash password")
        .to_string();

    let path = "config.json";
    let mut config: Config = std::fs::read_to_string(path)
        .ok()
        .and_then(|data| serde_json::from_str(&data).ok())
        .unwrap_or(Config {
            rest: serde_json::Map::new(),
            users: vec![],
        });

    if let Some(user) = config.users.iter_mut().find(|u| u.username == *username) {
        user.password_hash = hash;
        eprintln!("Updated password for user '{username}'");
    } else {
        config.users.push(User {
            username: username.clone(),
            password_hash: hash,
        });
        eprintln!("Added user '{username}'");
    }

    let json = serde_json::to_string_pretty(&config).unwrap();
    std::fs::write(path, &json).expect("Failed to write config.json");
    println!("{json}");
}
