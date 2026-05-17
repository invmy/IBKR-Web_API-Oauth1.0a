use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::Utc;
use hmac::{Hmac, Mac};
use rand::Rng;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BigUint, RsaPrivateKey};
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

// --- Configuration ---
const BASE_URL: &str = "api.ibkr.com";
const REALM_VALUE: &str = "limited_poa";

const ENCRYPTION_KEY_PATH: &str = "./key/private_encryption.pem";
const SIGNATURE_KEY_PATH: &str = "./key/private_signature.pem";
const DH_PARAM_PATH: &str = "./key/dhparam.pem";

const CONSUMER_KEY_PATH: &str = "./key/consumer_key.txt";
const TOKEN_PATH: &str = "./key/token.txt";
const SECRET_PATH: &str = "./key/secret.txt";

// --- Types ---
type HmacSha256 = Hmac<Sha256>;
type HmacSha1 = Hmac<Sha1>;

// --- Logging Helper ---
struct Logger {
    buffer: Vec<String>,
}

impl Logger {
    fn new() -> Self {
        Self { buffer: Vec::new() }
    }

    fn log(&mut self, msg: &str) {
        println!("{}", msg);
        self.buffer.push(msg.to_string());
    }

    fn save_and_open(&self, path: &str) -> std::io::Result<()> {
        let mut file = File::create(path)?;
        for line in &self.buffer {
            writeln!(file, "{}", line)?;
        }
        
        // Adaptive platform opening
        #[cfg(target_os = "windows")]
        {
            let _ = Command::new("notepad.exe").arg(path).spawn();
        }
        #[cfg(target_os = "macos")]
        {
            let _ = Command::new("open").arg(path).spawn();
        }
        #[cfg(target_os = "linux")]
        {
            let _ = Command::new("xdg-open").arg(path).spawn();
        }
        
        Ok(())
    }
}

// --- Utilities ---

fn generate_nonce(length: usize) -> String {
    let mut rng = rand::thread_rng();
    let bytes: Vec<u8> = (0..length).map(|_| rng.gen()).collect();
    hex::encode(bytes)
}

fn get_standard_auth_header(
    method: &str,
    url: &str,
    consumer_key: &str,
    access_token: &str,
    lst_base64: &str,
) -> String {
    let mut oauth_params = BTreeMap::new();
    oauth_params.insert("oauth_consumer_key".to_string(), consumer_key.to_string());
    oauth_params.insert("oauth_nonce".to_string(), generate_nonce(16));
    oauth_params.insert("oauth_signature_method".to_string(), "HMAC-SHA256".to_string());
    oauth_params.insert(
        "oauth_timestamp".to_string(),
        Utc::now().timestamp().to_string(),
    );
    oauth_params.insert("oauth_token".to_string(), access_token.to_string());
    oauth_params.insert("realm".to_string(), REALM_VALUE.to_string());

    let sorted_params: String = oauth_params
        .iter()
        .filter(|(k, _)| k.starts_with("oauth_"))
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<String>>()
        .join("&");

    let base_string = format!(
        "{}&{}&{}",
        method,
        urlencoding::encode(url),
        urlencoding::encode(&sorted_params)
    );

    let key = BASE64.decode(lst_base64).expect("Failed to decode LST");
    let mut mac = HmacSha256::new_from_slice(&key).expect("HMAC can take key of any size");
    mac.update(base_string.as_bytes());
    let signature = BASE64.encode(mac.finalize().into_bytes());

    oauth_params.insert("oauth_signature".to_string(), signature);

    let header_parts: Vec<String> = oauth_params
        .iter()
        .map(|(k, v)| format!("{}=\"{}\"", k, urlencoding::encode(v)))
        .collect();

    format!("OAuth {}", header_parts.join(", "))
}

fn read_len(buffer: &[u8], offset: &mut usize) -> usize {
    let mut len = buffer[*offset] as usize;
    *offset += 1;
    if len & 0x80 != 0 {
        let mut count = len & 0x7F;
        len = 0;
        while count > 0 {
            len = (len << 8) | buffer[*offset] as usize;
            *offset += 1;
            count -= 1;
        }
    }
    len
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut logger = Logger::new();
    logger.log("Starting IBKR OAuth Live Session Token generation...");

    // 0. Verify required files exist
    let required_files = [
        ENCRYPTION_KEY_PATH,
        SIGNATURE_KEY_PATH,
        DH_PARAM_PATH,
        CONSUMER_KEY_PATH,
        TOKEN_PATH,
        SECRET_PATH,
    ];

    for file in &required_files {
        if !Path::new(file).exists() {
            let err = format!("Missing required file: {}. Please ensure it exists in the ./key directory.", file);
            logger.log(&err);
            let _ = logger.save_and_open("run.txt");
            return Err(err.into());
        }
    }

    // 1. Load Credentials and Keys
    let consumer_key = fs::read_to_string(CONSUMER_KEY_PATH)?.trim().to_string();
    let access_token = fs::read_to_string(TOKEN_PATH)?.trim().to_string();
    let access_token_secret_b64 = fs::read_to_string(SECRET_PATH)?.trim().to_string();

    let encryption_key_pem = fs::read_to_string(ENCRYPTION_KEY_PATH)?;
    let signature_key_pem = fs::read_to_string(SIGNATURE_KEY_PATH)?;
    let dh_param_pem = fs::read_to_string(DH_PARAM_PATH)?;

    // 2. Parse DH Parameters
    let dh_param_b64 = dh_param_pem
        .replace("-----BEGIN DH PARAMETERS-----", "")
        .replace("-----END DH PARAMETERS-----", "")
        .replace(|c: char| c.is_whitespace(), "");
    let dh_buffer = BASE64.decode(dh_param_b64)?;

    let mut offset = 0;
    if dh_buffer[offset] != 0x30 {
        return Err("Invalid DH Param format".into());
    }
    offset += 1;
    read_len(&dh_buffer, &mut offset);

    if dh_buffer[offset] != 0x02 {
        return Err("Invalid DH Param format (P)".into());
    }
    offset += 1;
    let p_len = read_len(&dh_buffer, &mut offset);
    let p = BigUint::from_bytes_be(&dh_buffer[offset..offset + p_len]);
    offset += p_len;

    let mut g = BigUint::from(2u32);
    if offset < dh_buffer.len() && dh_buffer[offset] == 0x02 {
        offset += 1;
        let g_len = read_len(&dh_buffer, &mut offset);
        g = BigUint::from_bytes_be(&dh_buffer[offset..offset + g_len]);
    }
    logger.log("DH Prime (P) loaded.");

    // 3. Generate DH Challenge
    let mut rng = rand::thread_rng();
    let mut dh_random_bytes = [0u8; 32];
    rng.fill(&mut dh_random_bytes);
    let dh_random = BigUint::from_bytes_be(&dh_random_bytes);
    let dh_challenge = g.modpow(&dh_random, &p).to_str_radix(16);
    logger.log("DH Challenge generated.");

    // 4. Decrypt Access Token Secret to get Prepend
    let rsa_encryption = RsaPrivateKey::from_pkcs1_pem(&encryption_key_pem)
        .or_else(|_| RsaPrivateKey::from_pkcs8_pem(&encryption_key_pem))?;
    
    let encrypted_secret = BASE64.decode(access_token_secret_b64)?;
    
    // Manual "No Padding" decryption
    let n = rsa_encryption.n();
    let d = rsa_encryption.d();
    let c = BigUint::from_bytes_be(&encrypted_secret);
    let m = c.modpow(d, n);
    let mut raw_decrypted = m.to_bytes_be();
    
    let block_size = (n.bits() + 7) / 8;
    while raw_decrypted.len() < block_size as usize {
        raw_decrypted.insert(0, 0);
    }

    let decrypt_offset = if raw_decrypted[0] == 0x02 {
        1
    } else if raw_decrypted[0] == 0x00 && raw_decrypted[1] == 0x02 {
        2
    } else if raw_decrypted[0] == 0x00 && raw_decrypted[1] == 0x00 {
        2
    } else {
        return Err("Invalid PKCS1v1.5 padding start".into());
    };

    let zero_index = raw_decrypted[decrypt_offset..]
        .iter()
        .position(|&x| x == 0)
        .ok_or("Invalid PKCS1v1.5 padding: no zero separator")?;
    let prepend_hex = hex::encode(&raw_decrypted[decrypt_offset + zero_index + 1..]);
    logger.log("Prepend decrypted.");

    // 5. Request Live Session Token
    let mut lst_params = BTreeMap::new();
    lst_params.insert("oauth_consumer_key".to_string(), consumer_key.clone());
    lst_params.insert("oauth_nonce".to_string(), generate_nonce(16));
    lst_params.insert("oauth_signature_method".to_string(), "RSA-SHA256".to_string());
    lst_params.insert(
        "oauth_timestamp".to_string(),
        Utc::now().timestamp().to_string(),
    );
    lst_params.insert("oauth_token".to_string(), access_token.clone());
    lst_params.insert("diffie_hellman_challenge".to_string(), dh_challenge);
    lst_params.insert("realm".to_string(), REALM_VALUE.to_string());

    let lst_url = format!("https://{}/v1/api/oauth/live_session_token", BASE_URL);
    
    // Base string ignores realm and signature
    let lst_sorted_params: String = lst_params
        .iter()
        .filter(|(k, _)| k.starts_with("oauth_") || *k == "diffie_hellman_challenge")
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<String>>()
        .join("&");

    let lst_base_string = format!(
        "{}POST&{}&{}",
        prepend_hex,
        urlencoding::encode(&lst_url),
        urlencoding::encode(&lst_sorted_params)
    );

    // RSA-SHA256 signing
    let sig_pkey = RsaPrivateKey::from_pkcs1_pem(&signature_key_pem)
        .or_else(|_| RsaPrivateKey::from_pkcs8_pem(&signature_key_pem))?;
    
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::{Signer, SignatureEncoding};
    let signing_key = SigningKey::<Sha256>::new(sig_pkey);
    let signature_bytes = signing_key.sign(lst_base_string.as_bytes());
    let signature = BASE64.encode(signature_bytes.to_vec());
    lst_params.insert("oauth_signature".to_string(), signature);

    let lst_header_parts: Vec<String> = lst_params
        .iter()
        .map(|(k, v)| format!("{}=\"{}\"", k, urlencoding::encode(v)))
        .collect();
    let lst_auth_header = format!("OAuth {}", lst_header_parts.join(", "));

    logger.log("Requesting Live Session Token...");
    let client = reqwest::Client::builder()
        .user_agent("bun/1.0")
        .build()?;
    
    let lst_response = client
        .post(&lst_url)
        .header("Authorization", &lst_auth_header)
        .header("Accept", "*/*")
        .header("Accept-Encoding", "gzip,deflate")
        .header("Connection", "keep-alive")
        .header("Host", BASE_URL)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Content-Length", "0")
        .body("")
        .send()
        .await?;

    if !lst_response.status().is_success() {
        let status = lst_response.status();
        let body = lst_response.text().await?;
        logger.log(&format!("LST Request failed with status {}: {}", status, body));
        logger.log(&format!("Debug - Base String: {}", lst_base_string));
        logger.log(&format!("Debug - Auth Header: {}", lst_auth_header));
        let _ = logger.save_and_open("run.txt");
        return Ok(());
    }

    let lst_data: Value = lst_response.json().await?;
    let dh_response_hex = lst_data["diffie_hellman_response"]
        .as_str()
        .ok_or("Missing diffie_hellman_response")?;
    let lst_signature = lst_data["live_session_token_signature"]
        .as_str()
        .ok_or("Missing live_session_token_signature")?;
    let lst_expiration = lst_data["live_session_token_expiration"]
        .as_i64()
        .ok_or("Missing live_session_token_expiration")?;

    // 6. Compute and Validate LST
    let b = BigUint::parse_bytes(dh_response_hex.as_bytes(), 16).ok_or("Invalid DH response")?;
    let k = b.modpow(&dh_random, &p);
    let k_bytes = k.to_bytes_be();
    
    let prepend_bytes = hex::decode(&prepend_hex)?;
    let mut hmac_sha1 = HmacSha1::new_from_slice(&k_bytes).expect("HMAC can take key of any size");
    hmac_sha1.update(&prepend_bytes);
    let computed_lst = BASE64.encode(hmac_sha1.finalize().into_bytes());

    let computed_lst_bytes = BASE64.decode(&computed_lst)?;
    let mut validation_hmac = HmacSha1::new_from_slice(&computed_lst_bytes).expect("HMAC can take key of any size");
    validation_hmac.update(consumer_key.as_bytes());
    let calculated_signature = hex::encode(validation_hmac.finalize().into_bytes());

    if calculated_signature != lst_signature {
        logger.log("❌ LST validation FAILED.");
        logger.log(&format!("Calculated Signature: {}", calculated_signature));
        logger.log(&format!("Expected Signature: {}", lst_signature));
        let _ = logger.save_and_open("run.txt");
        return Ok(());
    }
    logger.log("✅ Live Session Token validation SUCCESSFUL!");

    // --- SESSION INITIALIZATION & STATUS TEST ---

    // 1. Initialize Brokerage Session
    logger.log("\n1. Initializing Brokerage Session...");
    let init_url = format!("https://{}/v1/api/iserver/auth/ssodh/init", BASE_URL);
    let init_auth_header = get_standard_auth_header(
        "POST",
        &init_url,
        &consumer_key,
        &access_token,
        &computed_lst,
    );

    let init_response = client
        .post(&init_url)
        .header("Authorization", &init_auth_header)
        .header("Accept", "*/*")
        .header("Accept-Encoding", "gzip,deflate")
        .header("Connection", "keep-alive")
        .header("Host", BASE_URL)
        .header("Content-Type", "application/json")
        .json(&json!({ "publish": true, "compete": true }))
        .send()
        .await?;

    logger.log(&format!("Init Status: {}", init_response.status()));
    let init_data: Value = init_response.json().await?;
    logger.log(&format!("Init Response: {}", init_data));

    // 2. Check Authentication Status (Wait 3 seconds)
    logger.log("\n2. Waiting 3 seconds for session propagation...");
    thread::sleep(Duration::from_secs(3));
    logger.log("Checking Authentication Status...");
    let status_url = format!("https://{}/v1/api/iserver/auth/status", BASE_URL);
    let status_auth_header = get_standard_auth_header(
        "POST",
        &status_url,
        &consumer_key,
        &access_token,
        &computed_lst,
    );

    let status_response = client
        .post(&status_url)
        .header("Authorization", &status_auth_header)
        .header("Accept", "*/*")
        .header("Accept-Encoding", "gzip,deflate")
        .header("Connection", "keep-alive")
        .header("Host", BASE_URL)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Content-Length", "0")
        .body("")
        .send()
        .await?;

    logger.log(&format!("Status Status: {}", status_response.status()));
    let status_data: Value = status_response.json().await?;
    logger.log(&format!("Status Response: {}", status_data));

    // 3. Logout
    logger.log("\n3. Logging out...");
    let logout_url = format!("https://{}/v1/api/logout", BASE_URL);
    let logout_auth_header = get_standard_auth_header(
        "POST",
        &logout_url,
        &consumer_key,
        &access_token,
        &computed_lst,
    );

    let logout_response = client
        .post(&logout_url)
        .header("Authorization", &logout_auth_header)
        .header("Accept", "*/*")
        .header("Accept-Encoding", "gzip,deflate")
        .header("Connection", "keep-alive")
        .header("Host", BASE_URL)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Content-Length", "0")
        .body("")
        .send()
        .await?;

    logger.log(&format!("Logout Status: {}", logout_response.status()));
    let logout_data: Value = logout_response.json().await?;
    logger.log(&format!("Logout Response: {}", logout_data));

    logger.log("\nDone!");

    // Final Output (LST info)
    logger.log(&format!("\n{}", "=".repeat(80)));
    logger.log(&format!("CONSUMER KEY: {}", consumer_key));
    logger.log(&format!("ACCESS TOKEN: {}", access_token));
    logger.log(&format!("LIVE SESSION TOKEN (LST): {}", computed_lst));
    logger.log(&format!("EXPIRATION TIMESTAMP: {}", lst_expiration));
    if let Some(dt) = chrono::DateTime::from_timestamp(lst_expiration / 1000, 0) {
         logger.log(&format!("EXPIRATION TIME: {}", dt.to_rfc2822()));
    }
    logger.log(&"=".repeat(80));

    // Final Save and Open
    let _ = logger.save_and_open("run.txt");

    Ok(())
}
