// Signs the kind=wasm manifest for the summarise example extension.
//
// Flow:
//   1. Read `dev-keypair.json` (32-byte signing seed, public dev key).
//   2. Compute SHA-256 of the built `.wasm` artefact at
//      ../target/wasm32-unknown-unknown/release/summarise_module.wasm.
//   3. Build the IntegrationManifest with kind=wasm + the sha + a path
//      pointing at extension.wasm (the daemon copies this into
//      <data_dir>/extensions/{id}/extension.wasm at install time).
//   4. Build the canonical signing payload (mirrors
//      crux-integrations::ManifestSigningPayload), sign with Ed25519,
//      and write `manifest.json` + `extension.wasm` to repo root.

use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

const INTEGRATION_SCHEMA_V1: &str = "crux.integration.v1";

#[derive(Debug, Serialize, Deserialize)]
struct IntegrationEntry {
    kind: String,
    path: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct NetworkAccess {
    #[serde(default)]
    allowed_hosts: Vec<String>,
    #[serde(default)]
    requires_user_token: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct DataAccess {
    #[serde(default)]
    tenant_scopes: Vec<String>,
    #[serde(default)]
    content_preview: bool,
    #[serde(default)]
    private_facts: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct SafetyPolicy {
    sandbox: String,
    max_runtime_ms: u64,
    max_output_bytes: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct ManifestHashes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    manifest: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SignatureEnvelope {
    alg: String,
    passport_fpr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_key_hex: Option<String>,
    sig: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ExternalToolDefinition {
    name: String,
    description: String,
    input_schema: serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize)]
struct IntegrationManifest {
    schema: String,
    id: String,
    name: String,
    version: String,
    publisher_passport_fpr: String,
    summary: String,
    entry: IntegrationEntry,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    network: NetworkAccess,
    data_access: DataAccess,
    safety: SafetyPolicy,
    #[serde(default)]
    hashes: ManifestHashes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signature: Option<SignatureEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    external_tool_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tools: Vec<ExternalToolDefinition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wasm_module_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wasm_module_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wasm_module_sha256: Option<String>,
}

#[derive(Debug, Serialize)]
struct ManifestSigningPayload<'a> {
    schema: &'a str,
    id: &'a str,
    name: &'a str,
    version: &'a str,
    publisher_passport_fpr: &'a str,
    summary: &'a str,
    entry: &'a IntegrationEntry,
    capabilities: &'a [String],
    network: &'a NetworkAccess,
    data_access: &'a DataAccess,
    safety: &'a SafetyPolicy,
}

#[derive(Debug, Deserialize)]
struct DevKeypair {
    signing_key_seed_hex: String,
    #[allow(dead_code)]
    passport_fpr_label: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Resolve repo root (parent of the signer crate dir).
    let repo_root = std::env::current_dir()?
        .ancestors()
        .find(|p| p.join("Cargo.toml").exists() && p.join("module").exists())
        .map(Path::to_path_buf)
        .ok_or("could not find repo root")?;
    let keypair_path = repo_root.join("dev-keypair.json");
    let wasm_src = repo_root.join("target/wasm32-unknown-unknown/release/summarise_module.wasm");
    let wasm_dest = repo_root.join("extension.wasm");
    let manifest_dest = repo_root.join("manifest.json");

    println!("repo root:    {}", repo_root.display());
    println!("keypair:      {}", keypair_path.display());
    println!("wasm source:  {}", wasm_src.display());
    println!("wasm dest:    {}", wasm_dest.display());
    println!("manifest:     {}", manifest_dest.display());
    println!();

    let keypair: DevKeypair = serde_json::from_slice(&std::fs::read(&keypair_path)?)?;
    let seed: [u8; 32] = hex::decode(&keypair.signing_key_seed_hex)?
        .try_into()
        .map_err(|_| "signing_key_seed_hex must be 32 bytes hex")?;
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();
    let public_key_hex = hex::encode(verifying_key.to_bytes());
    let h = blake3::hash(&verifying_key.to_bytes());
    let fpr = format!("p_{}", hex::encode(&h.as_bytes()[..16]));
    println!("dev-key public:      {public_key_hex}");
    println!("dev-key fingerprint: {fpr}");

    // Copy + hash the wasm.
    if !wasm_src.exists() {
        return Err(format!(
            "wasm artefact not found at {}\nrun `cargo build --release -p summarise-module --target wasm32-unknown-unknown` first",
            wasm_src.display()
        )
        .into());
    }
    let wasm_bytes = std::fs::read(&wasm_src)?;
    std::fs::write(&wasm_dest, &wasm_bytes)?;
    let module_sha = sha256_hex(&wasm_bytes);
    println!("wasm bytes:          {} ({} bytes)", module_sha, wasm_bytes.len());

    // Build manifest.
    let mut manifest = IntegrationManifest {
        schema: INTEGRATION_SCHEMA_V1.to_string(),
        id: "ext.summarise".to_string(),
        name: "Wasm summariser".to_string(),
        version: "0.1.0".to_string(),
        publisher_passport_fpr: fpr.clone(),
        summary: "Extractive sentence summariser over a fact prefix.".to_string(),
        entry: IntegrationEntry {
            kind: "wasm".to_string(),
            path: "wasm".to_string(),
        },
        capabilities: vec![],
        network: NetworkAccess::default(),
        data_access: DataAccess {
            tenant_scopes: vec!["selected".to_string()],
            content_preview: false,
            private_facts: false,
        },
        safety: SafetyPolicy {
            sandbox: "wasm".to_string(),
            max_runtime_ms: 1_000,
            max_output_bytes: 65_536,
        },
        hashes: ManifestHashes::default(),
        signature: None,
        external_tool_endpoint: None,
        tools: vec![ExternalToolDefinition {
            name: "ext.summarise.prefix".to_string(),
            description: "Reads facts under args.prefix, returns a top-N extractive summary, also writes it under summarise::{prefix} key=summary.".to_string(),
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["prefix"],
                "properties": {
                    "prefix": { "type": "string", "description": "Entity-prefix to summarise (e.g. \"personal::notes::\")." },
                    "top_sentences": { "type": "integer", "minimum": 1, "maximum": 20, "default": 3 }
                }
            }),
        }],
        wasm_module_path: Some("extension.wasm".to_string()),
        wasm_module_url: None,
        wasm_module_sha256: Some(module_sha),
    };

    // Sign.
    let payload = ManifestSigningPayload {
        schema: &manifest.schema,
        id: &manifest.id,
        name: &manifest.name,
        version: &manifest.version,
        publisher_passport_fpr: &manifest.publisher_passport_fpr,
        summary: &manifest.summary,
        entry: &manifest.entry,
        capabilities: &manifest.capabilities,
        network: &manifest.network,
        data_access: &manifest.data_access,
        safety: &manifest.safety,
    };
    let payload_bytes = serde_json::to_vec(&payload)?;
    let signature = signing_key.sign(&payload_bytes);
    manifest.signature = Some(SignatureEnvelope {
        alg: "ed25519".to_string(),
        passport_fpr: fpr,
        public_key_hex: Some(public_key_hex),
        sig: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
    });
    manifest.hashes.manifest = Some(format!("blake3:{}", blake3::hash(&payload_bytes).to_hex()));

    let json = serde_json::to_string_pretty(&manifest)?;
    std::fs::write(&manifest_dest, &json)?;
    println!();
    println!("Wrote manifest.json ({} bytes) and extension.wasm.", json.len());
    Ok(())
}
