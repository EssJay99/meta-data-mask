use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use ed25519_dalek::SigningKey;
use metadata_mask_blocklist::issuance::sign_manifest;
use metadata_mask_blocklist::{
    parse_public_key_hex, public_key_fingerprint, BlocklistEngine, BlocklistManifest,
    BlocklistTrust,
};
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
        "sign" => sign(&args[1..])?,
        "verify" => verify(&args[1..])?,
        "fingerprint" => fingerprint(&args[1..])?,
        other => bail!("unknown command: {other}"),
    }
    Ok(())
}

fn print_help() {
    println!(
        "Meta Data Mask blocklist signing (offline)

Commands:
  generate --out <dir> [--env lab|prod] [--force]
      Create an Ed25519 keypair for blocklist manifests. Private key is never printed.
  sign --private-key <path> --manifest <path> [--out <path>]
      Sign a manifest JSON (writes signature + key_id). Default --out overwrites input.
  verify --public-key <path|hex> --manifest <path>
      Verify a signed manifest offline.
  fingerprint --public-key <path|hex>
      Print the short public-key fingerprint (key_id).

Canonical payload: version, name, generated_at_unix, key_id, entries
(sorted by domain). Signature is Ed25519 over compact JSON bytes, base64url.

Private keys must stay outside git. Prefer an offline machine for prod.
"
    );
}

fn generate(args: &[String]) -> Result<()> {
    let out = required_value(args, "--out")?;
    let environment = optional_value(args, "--env").unwrap_or_else(|| "lab".to_owned());
    let force = args.iter().any(|arg| arg == "--force");
    if environment != "lab" && environment != "prod" {
        bail!("--env must be lab or prod");
    }

    let out_dir = PathBuf::from(&out);
    fs::create_dir_all(&out_dir).context("unable to create output directory")?;
    let private_path = out_dir.join(format!("blocklist-{environment}-private.key"));
    let public_path = out_dir.join(format!("blocklist-{environment}-public.key"));
    let meta_path = out_dir.join(format!("blocklist-{environment}-meta.json"));

    if !force && (private_path.exists() || public_path.exists()) {
        bail!("output keys already exist; pass --force to overwrite intentionally");
    }

    let signing_key = SigningKey::generate(&mut OsRng);
    let public_bytes = signing_key.verifying_key().to_bytes();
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
    println!("Set MDM_BLOCKLIST_PUBLIC_KEY to the public key hex for runtime verify.");
    Ok(())
}

fn sign(args: &[String]) -> Result<()> {
    let private_path = required_value(args, "--private-key")?;
    let manifest_path = required_value(args, "--manifest")?;
    let out_path = optional_value(args, "--out").unwrap_or_else(|| manifest_path.clone());

    let signing_key = load_private_key(Path::new(&private_path))?;
    let raw = fs::read_to_string(&manifest_path).context("unable to read manifest")?;
    let manifest: BlocklistManifest =
        serde_json::from_str(&raw).context("manifest JSON is malformed")?;
    let signed = sign_manifest(&signing_key, manifest).context("signing failed")?;
    let pretty = serde_json::to_vec_pretty(&signed).context("serialize signed manifest")?;
    write_bytes(Path::new(&out_path), &pretty)?;
    println!("signed={}", out_path);
    println!("key_id={}", signed.key_id.as_deref().unwrap_or("missing"));
    Ok(())
}

fn verify(args: &[String]) -> Result<()> {
    let public = required_value(args, "--public-key")?;
    let manifest_path = required_value(args, "--manifest")?;
    let trust = load_trust(&public)?;
    let raw = fs::read_to_string(&manifest_path).context("unable to read manifest")?;
    let engine =
        BlocklistEngine::from_json_with_trust(&raw, Some(&trust)).context("verification failed")?;
    if !engine.signature_verified() {
        bail!("manifest loaded but signature_verified=false");
    }
    println!("verified=true");
    println!(
        "list={} v{}",
        engine.manifest().name,
        engine.manifest().version
    );
    println!("entries={}", engine.manifest().entries.len());
    println!(
        "key_id={}",
        engine.manifest().key_id.as_deref().unwrap_or("-")
    );
    Ok(())
}

fn fingerprint(args: &[String]) -> Result<()> {
    let public = required_value(args, "--public-key")?;
    let key = load_public_key_bytes(&public)?;
    println!("{}", public_key_fingerprint(&key));
    Ok(())
}

fn load_trust(public: &str) -> Result<BlocklistTrust> {
    Ok(BlocklistTrust::from_key(load_public_key_bytes(public)?))
}

fn load_public_key_bytes(public: &str) -> Result<[u8; 32]> {
    let path = Path::new(public);
    if path.exists() {
        let bytes = fs::read(path).context("unable to read public key")?;
        if bytes.len() == 32 {
            let mut key = [0_u8; 32];
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
        let text = String::from_utf8(bytes).context("public key file is not utf-8")?;
        return Ok(parse_public_key_hex(&text)?);
    }
    Ok(parse_public_key_hex(public)?)
}

fn load_private_key(path: &Path) -> Result<SigningKey> {
    let bytes = fs::read(path).context("unable to read private key")?;
    if bytes.len() != 32 {
        bail!("private key must be exactly 32 raw bytes");
    }
    let mut key = [0_u8; 32];
    key.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&key))
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .context("unable to create private key with 0600")?;
        file.write_all(bytes)
            .context("unable to write private key")?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes).context("unable to write private key")?;
        Ok(())
    }
}

fn write_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).ok();
    }
    fs::write(path, bytes).with_context(|| format!("unable to write {}", path.display()))?;
    Ok(())
}

fn required_value(args: &[String], flag: &str) -> Result<String> {
    let Some(index) = args.iter().position(|arg| arg == flag) else {
        bail!("missing {flag}");
    };
    args.get(index + 1)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("missing value for {flag}"))
}

fn optional_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|arg| arg == flag)
        .and_then(|index| args.get(index + 1).cloned())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or(0)
}
