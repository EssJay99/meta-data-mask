use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

fn main() {
    println!("cargo:rerun-if-changed=keys/license-public.key");
    println!("cargo:rerun-if-env-changed=MDM_LICENSE_PUBLIC_KEY_HEX");
    println!("cargo:rerun-if-env-changed=MDM_LICENSE_PUBLIC_KEY_PATH");
    println!("cargo:rerun-if-env-changed=MDM_LICENSE_KEY_ENV");
    println!("cargo:rerun-if-env-changed=MDM_LICENSE_PREVIOUS_PUBLIC_KEY_HEX");
    println!("cargo:rerun-if-env-changed=MDM_LICENSE_PREVIOUS_PUBLIC_KEY_PATH");
    println!("cargo:rerun-if-env-changed=MDM_LICENSE_PREVIOUS_VALID_UNTIL_UNIX");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let current = resolve_public_key(
        "MDM_LICENSE_PUBLIC_KEY_HEX",
        "MDM_LICENSE_PUBLIC_KEY_PATH",
        Some("keys/license-public.key"),
    );
    let current_fingerprint = fingerprint(&current);
    let current_path = out_dir.join("license_public_key.bin");
    fs::write(&current_path, current).expect("write current license public key");
    println!(
        "cargo:rustc-env=MDM_LICENSE_PUBLIC_KEY_FILE={}",
        current_path.display()
    );
    println!("cargo:rustc-env=MDM_LICENSE_PUBLIC_KEY_FINGERPRINT={current_fingerprint}");

    let previous_path = out_dir.join("license_previous_public_key.bin");
    match resolve_optional_previous_key() {
        Some((previous_key, valid_until_unix)) => {
            let previous_fingerprint = fingerprint(&previous_key);
            if previous_key == current {
                panic!("previous license public key must differ from the current key");
            }
            fs::write(&previous_path, previous_key).expect("write previous license public key");
            println!(
                "cargo:rustc-env=MDM_LICENSE_PREVIOUS_PUBLIC_KEY_FINGERPRINT={previous_fingerprint}"
            );
            println!("cargo:rustc-env=MDM_LICENSE_PREVIOUS_VALID_UNTIL_UNIX={valid_until_unix}");
            println!("cargo:rustc-env=MDM_LICENSE_ROTATION_ENABLED=1");
            let now = now_unix();
            let window_state = if now <= valid_until_unix {
                "open"
            } else {
                "expired"
            };
            println!(
                "cargo:warning=license dual-key rotation {window_state}: current={current_fingerprint} previous={previous_fingerprint} valid_until={valid_until_unix}"
            );
        }
        None => {
            fs::write(&previous_path, [0_u8; 32]).expect("write empty previous key placeholder");
            println!("cargo:rustc-env=MDM_LICENSE_PREVIOUS_PUBLIC_KEY_FINGERPRINT=");
            println!("cargo:rustc-env=MDM_LICENSE_PREVIOUS_VALID_UNTIL_UNIX=0");
            println!("cargo:rustc-env=MDM_LICENSE_ROTATION_ENABLED=0");
            println!(
                "cargo:warning=license public key fingerprint {current_fingerprint} ({})",
                env::var("MDM_LICENSE_KEY_ENV").unwrap_or_else(|_| "embedded".to_owned())
            );
        }
    }
    println!(
        "cargo:rustc-env=MDM_LICENSE_PREVIOUS_PUBLIC_KEY_FILE={}",
        previous_path.display()
    );

    tauri_build::build();
}

fn resolve_optional_previous_key() -> Option<([u8; 32], u64)> {
    let has_hex = env::var_os("MDM_LICENSE_PREVIOUS_PUBLIC_KEY_HEX").is_some();
    let has_path = env::var_os("MDM_LICENSE_PREVIOUS_PUBLIC_KEY_PATH").is_some();
    if !has_hex && !has_path {
        return None;
    }
    let key = resolve_public_key(
        "MDM_LICENSE_PREVIOUS_PUBLIC_KEY_HEX",
        "MDM_LICENSE_PREVIOUS_PUBLIC_KEY_PATH",
        None,
    );
    let valid_until = env::var("MDM_LICENSE_PREVIOUS_VALID_UNTIL_UNIX")
        .unwrap_or_else(|_| {
            panic!(
                "MDM_LICENSE_PREVIOUS_VALID_UNTIL_UNIX is required when a previous public key is set"
            )
        })
        .parse::<u64>()
        .unwrap_or_else(|error| {
            panic!("MDM_LICENSE_PREVIOUS_VALID_UNTIL_UNIX must be a unix timestamp: {error}");
        });
    Some((key, valid_until))
}

fn resolve_public_key(hex_env: &str, path_env: &str, fallback_rel: Option<&str>) -> [u8; 32] {
    if let Ok(hex) = env::var(hex_env) {
        return parse_hex(&hex).unwrap_or_else(|error| {
            panic!("{hex_env} is invalid: {error}");
        });
    }
    if let Ok(path) = env::var(path_env) {
        let bytes = fs::read(&path).unwrap_or_else(|error| {
            panic!("unable to read {path_env}={path}: {error}");
        });
        return to_key(&bytes);
    }
    let Some(fallback_rel) = fallback_rel else {
        panic!("{hex_env} or {path_env} must be set");
    };
    let fallback = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"))
        .join(fallback_rel);
    let bytes = fs::read(&fallback).unwrap_or_else(|error| {
        panic!(
            "missing fallback license public key at {}: {error}",
            fallback.display()
        );
    });
    to_key(&bytes)
}

fn to_key(bytes: &[u8]) -> [u8; 32] {
    if bytes.len() != 32 {
        panic!(
            "license public key must be exactly 32 bytes, got {}",
            bytes.len()
        );
    }
    let mut key = [0_u8; 32];
    key.copy_from_slice(bytes);
    key
}

fn parse_hex(value: &str) -> Result<[u8; 32], String> {
    let cleaned = value.trim().replace([':', ' ', '-'], "");
    if cleaned.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", cleaned.len()));
    }
    let mut bytes = [0_u8; 32];
    for (index, chunk) in cleaned.as_bytes().chunks(2).enumerate() {
        let hex = std::str::from_utf8(chunk).map_err(|error| error.to_string())?;
        bytes[index] = u8::from_str_radix(hex, 16).map_err(|error| error.to_string())?;
    }
    Ok(bytes)
}

fn fingerprint(key: &[u8; 32]) -> String {
    let digest = Sha256::digest(key);
    digest
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}
