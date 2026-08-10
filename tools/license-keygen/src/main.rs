use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use ed25519_dalek::SigningKey;
use metadata_mask_license::{issue_signed_license, public_key_fingerprint, DEFAULT_DEVICE_LIMIT};
use rand_core::OsRng;

fn main() -> ExitCode {
    match run(env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::from(2)
        }
    }
}

fn run(args: Vec<String>) -> Result<()> {
    if args.is_empty() || args.iter().any(|arg| arg == "--help" || arg == "-h") {
        print_help();
        return Ok(());
    }

    match args[0].as_str() {
        "generate" => generate(&args[1..])?,
        "issue-dev" => issue_dev(&args[1..])?,
        "fingerprint" => fingerprint(&args[1..])?,
        other => bail!("unknown command: {other}"),
    }
    Ok(())
}

fn print_help() {
    println!(
        "Meta Data Mask license key tooling (offline)

Commands:
  generate --out <dir> [--env dev|prod] [--force]
      Create an Ed25519 issuer keypair. Private key is never printed.
  issue-dev --private-key <path> [--device-limit N]
      Sign a lab/dev license. Refuse prod private keys.
  fingerprint --public-key <path|hex>
      Print the short public-key fingerprint.

Private keys must stay outside git. Prefer an HSM or offline machine for prod.
"
    );
}

fn generate(args: &[String]) -> Result<()> {
    let out = required_value(args, "--out")?;
    let environment = optional_value(args, "--env").unwrap_or_else(|| "dev".to_owned());
    let force = args.iter().any(|arg| arg == "--force");
    if environment != "dev" && environment != "prod" {
        bail!("--env must be dev or prod");
    }

    let out_dir = PathBuf::from(&out);
    fs::create_dir_all(&out_dir).context("unable to create output directory")?;
    let private_path = out_dir.join(format!("license-{environment}-private.key"));
    let public_path = out_dir.join(format!("license-{environment}-public.key"));
    let meta_path = out_dir.join(format!("license-{environment}-meta.json"));

    if !force && (private_path.exists() || public_path.exists()) {
        bail!("output keys already exist; pass --force to overwrite intentionally");
    }

    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    let public_bytes = verifying_key.to_bytes();
    let fingerprint = public_key_fingerprint(&public_bytes);

    write_private(&private_path, &signing_key.to_bytes())?;
    write_bytes(&public_path, &public_bytes)?;
    let meta = serde_json::json!({
        "environment": environment,
        "algorithm": "ed25519",
        "fingerprint": fingerprint,
        "created_at_unix": now_unix(),
        "warning": "Private key material must never enter git, CI logs, or desktop builds."
    });
    write_bytes(&meta_path, serde_json::to_vec_pretty(&meta)?.as_slice())?;

    println!("environment={environment}");
    println!("fingerprint={fingerprint}");
    println!("public_key={}", public_path.display());
    println!("private_key={}", private_path.display());
    println!("Copy only the public key into apps/desktop/src-tauri/keys/ for builds.");
    Ok(())
}

fn issue_dev(args: &[String]) -> Result<()> {
    let private_path = required_value(args, "--private-key")?;
    let device_limit = optional_value(args, "--device-limit")
        .map(|value| value.parse::<u8>())
        .transpose()
        .context("--device-limit must be an integer")?
        .unwrap_or(DEFAULT_DEVICE_LIMIT);

    if private_path.contains("prod") {
        bail!("refusing to issue from a path that looks like a production private key");
    }
    let bytes = fs::read(&private_path).context("unable to read private key")?;
    if bytes.len() != 32 {
        bail!("private key must be exactly 32 raw bytes");
    }
    let mut key_bytes = [0_u8; 32];
    key_bytes.copy_from_slice(&bytes);
    let signing_key = SigningKey::from_bytes(&key_bytes);
    let (claims, encoded) = issue_signed_license(&signing_key, now_unix(), device_limit)
        .context("unable to issue license")?;
    println!("{encoded}");
    eprintln!(
        "issued license_id={} device_limit={} kid={} fingerprint={}",
        claims.license_id,
        claims.device_limit,
        claims.kid.as_deref().unwrap_or("-"),
        public_key_fingerprint(signing_key.verifying_key().as_bytes())
    );
    Ok(())
}

fn fingerprint(args: &[String]) -> Result<()> {
    let value = required_value(args, "--public-key")?;
    let bytes = if Path::new(&value).exists() {
        let raw = fs::read(&value).context("unable to read public key")?;
        if raw.len() != 32 {
            bail!("public key file must be exactly 32 raw bytes");
        }
        let mut key = [0_u8; 32];
        key.copy_from_slice(&raw);
        key
    } else {
        metadata_mask_license::parse_public_key_hex(&value)
            .context("unable to parse public key hex")?
    };
    println!("{}", public_key_fingerprint(&bytes));
    Ok(())
}

fn required_value(args: &[String], flag: &str) -> Result<String> {
    optional_value(args, flag).with_context(|| format!("missing required {flag}"))
}

fn optional_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|window| window[0] == flag)
        .map(|window| window[1].clone())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    write_bytes(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .context("unable to set private key permissions")?;
    }
    Ok(())
}

fn write_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file =
        fs::File::create(path).with_context(|| format!("unable to create {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("unable to write {}", path.display()))?;
    Ok(())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}
