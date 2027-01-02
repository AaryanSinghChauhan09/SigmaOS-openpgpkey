#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
fn state_path() -> PathBuf {
    dirs::state_dir()
        .map(|p| p.join("sigmaos/openpgpkey.json"))
        .unwrap_or_else(|| PathBuf::from("/var/lib/sigmaos/openpgpkey.json"))
}
fn load() -> sigmaos_openpgpkey::KeyringConfig {
    let path = state_path();
    if path.exists() {
        sigmaos_openpgpkey::KeyringConfig::from_json(&fs::read_to_string(&path).unwrap())
            .unwrap_or_else(|_| sigmaos_openpgpkey::KeyringConfig::new())
    } else {
        sigmaos_openpgpkey::KeyringConfig::new()
    }
}
fn save(cfg: &sigmaos_openpgpkey::KeyringConfig) -> Result<(), Box<dyn std::error::Error>> {
    let path = state_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, cfg.to_json()?)?;
    Ok(())
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: sigmaos-openpgpkey <command>\ncommands: add list remove path");
        return Ok(());
    }
    match args[0].as_str() {
        "add" => {
            if args.len() < 6 {
                return Err(
                    "usage: sigmaos-openpgpkey add <id> <name> <email> <fingerprint> <type>".into(),
                );
            }
            let mut cfg = load();
            cfg.add_key(sigmaos_openpgpkey::PgpKey {
                id: args[1].clone(),
                name: args[2].clone(),
                email: args[3].clone(),
                fingerprint: args[4].clone(),
                key_type: args[5].clone(),
            })?;
            save(&cfg)?;
            println!("key '{}' added", args[1]);
        }
        "list" => {
            for key in load().list_keys() {
                println!(
                    "{}: {} <{}> ({})",
                    key.id, key.name, key.email, key.key_type
                );
            }
        }
        "remove" => {
            if args.len() != 2 {
                return Err("usage: sigmaos-openpgpkey remove <id>".into());
            }
            let mut cfg = load();
            cfg.keys.remove(&args[1]);
            save(&cfg)?;
            println!("key '{}' removed", args[1]);
        }
        "path" => println!("{}", state_path().display()),
        _ => return Err(format!("unknown command: {}", args[0]).into()),
    }
    Ok(())
}
