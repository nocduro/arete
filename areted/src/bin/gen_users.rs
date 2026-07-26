use std::path::Path;

use areted::persist::atomic_write_private;
use argon2::password_hash::SaltString;
use argon2::password_hash::rand_core::OsRng;
use argon2::{Argon2, PasswordHasher};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct User {
    username: String,
    password_hash: String,
}

/// Only the users list is modelled; everything else in the file is
/// carried through verbatim so this tool can't drop config it doesn't
/// know about. The flatten is at both levels: the root keeps the
/// dataplane section, the system section keeps its own settings.
#[derive(Serialize, Deserialize, Default)]
struct Config {
    #[serde(default)]
    system: System,
    #[serde(flatten)]
    rest: serde_json::Map<String, serde_json::Value>,
}

#[derive(Serialize, Deserialize, Default)]
struct System {
    #[serde(default)]
    users: Vec<User>,
    #[serde(flatten)]
    rest: serde_json::Map<String, serde_json::Value>,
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

    // Default only when the file is absent. A parse error must be fatal:
    // falling back to defaults here and writing would replace the whole
    // switch config — dataplane included — with a users-only file.
    let path = "config.json";
    let mut config: Config = match std::fs::read_to_string(path) {
        Ok(data) => serde_json::from_str(&data).unwrap_or_else(|e| {
            eprintln!("{path} is not valid JSON: {e}");
            eprintln!("Refusing to overwrite it; fix the file and retry.");
            std::process::exit(1);
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default(),
        Err(e) => {
            eprintln!("Failed to read {path}: {e}");
            std::process::exit(1);
        }
    };

    let users = &mut config.system.users;
    if let Some(user) = users.iter_mut().find(|u| u.username == *username) {
        user.password_hash = hash;
        eprintln!("Updated password for user '{username}'");
    } else {
        users.push(User {
            username: username.clone(),
            password_hash: hash,
        });
        eprintln!("Added user '{username}'");
    }

    let json = serde_json::to_string_pretty(&config).unwrap();
    // The same atomic 0600 write the daemon uses: a power cut mid-write
    // must not leave a truncated config.json, because the daemon refuses
    // to boot from one and this tool runs during first-boot provisioning.
    if let Err(e) = atomic_write_private(Path::new(path), json.as_bytes()) {
        eprintln!("Failed to write {path}: {e}");
        std::process::exit(1);
    }
    // Deliberately not printing the file: it holds every user's password
    // hash, and stdout ends up in terminal scrollback and first-boot
    // console logs.
    // A running areted holds the config in memory: it won't see this
    // change, and its next commit would write the old users back.
    eprintln!("If areted is running, restart it now: rc-service areted restart");
}
