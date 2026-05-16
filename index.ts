import { readFileSync, existsSync } from "fs";
import {
  createPrivateKey,
  privateDecrypt,
  constants,
  createSign,
  createHmac,
  randomBytes,
} from "node:crypto";

// --- Configuration ---
const BASE_URL = "api.ibkr.com";
const REALM_VALUE = "limited_poa";

const ENCRYPTION_KEY_PATH = "./key/private_encryption.pem";
const SIGNATURE_KEY_PATH = "./key/private_signature.pem";
const DH_PARAM_PATH = "./key/dhparam.pem";

const CONSUMER_KEY_PATH = "./key/consumer_key.txt";
const TOKEN_PATH = "./key/token.txt";
const SECRET_PATH = "./key/secret.txt";

// --- Utilities ---

function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
  if (modulus === 1n) return 0n;
  let result = 1n;
  base = base % modulus;
  while (exponent > 0n) {
    if (exponent % 2n === 1n) result = (result * base) % modulus;
    exponent = exponent / 2n;
    base = (base * base) % modulus;
  }
  return result;
}

function generateNonce(length: number = 32): string {
  return randomBytes(length).toString("hex");
}

/**
 * Generates the standard OAuth 1.0a Authorization header using the Live Session Token.
 */
function getStandardAuthHeader(
  method: string,
  url: string,
  consumerKey: string,
  accessToken: string,
  lstBase64: string,
): string {
  const oauthParams: Record<string, string> = {
    oauth_consumer_key: consumerKey,
    oauth_nonce: generateNonce(16),
    oauth_signature_method: "HMAC-SHA256",
    oauth_timestamp: Math.floor(Date.now() / 1000).toString(),
    oauth_token: accessToken,
  };

  const sortedParams = Object.keys(oauthParams)
    .sort()
    .map((key) => `${key}=${oauthParams[key]}`)
    .join("&");

  const baseString = `${method}&${encodeURIComponent(url)}&${encodeURIComponent(sortedParams)}`;

  const hmac = createHmac("sha256", Buffer.from(lstBase64, "base64"));
  hmac.update(baseString);
  const signature = hmac.digest("base64");
  oauthParams.oauth_signature = signature;

  return (
    "OAuth " +
    Object.keys(oauthParams)
      .sort()
      .map((key) => `${key}="${encodeURIComponent(oauthParams[key])}"`)
      .join(", ") +
    `, realm="${REALM_VALUE}"`
  );
}

async function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// --- Main Flow ---

async function main() {
  try {
    console.log("Starting IBKR OAuth Live Session Token generation...");

    // 0. Verify required files exist
    const requiredFiles = [
      ENCRYPTION_KEY_PATH,
      SIGNATURE_KEY_PATH,
      DH_PARAM_PATH,
      CONSUMER_KEY_PATH,
      TOKEN_PATH,
      SECRET_PATH,
    ];

    for (const file of requiredFiles) {
      if (!existsSync(file)) {
        throw new Error(`Missing required file: ${file}. Please ensure it exists in the ./key directory.`);
      }
    }

    // 1. Load Credentials and Keys
    const CONSUMER_KEY = readFileSync(CONSUMER_KEY_PATH, "utf8").trim();
    const ACCESS_TOKEN = readFileSync(TOKEN_PATH, "utf8").trim();
    const ACCESS_TOKEN_SECRET_B64 = readFileSync(SECRET_PATH, "utf8").trim();

    const encryptionKeyPem = readFileSync(ENCRYPTION_KEY_PATH, "utf8");
    const signatureKeyPem = readFileSync(SIGNATURE_KEY_PATH, "utf8");
    const dhParamPem = readFileSync(DH_PARAM_PATH, "utf8");

    // 2. Parse DH Parameters
    const dhParamB64 = dhParamPem
      .replace("-----BEGIN DH PARAMETERS-----", "")
      .replace("-----END DH PARAMETERS-----", "")
      .replace(/\s/g, "");
    const dhBuffer = Buffer.from(dhParamB64, "base64");

    let offset = 0;
    function readLen() {
      let len = dhBuffer[offset++];
      if (len & 0x80) {
        let count = len & 0x7f;
        len = 0;
        while (count--) {
          len = (len << 8) | dhBuffer[offset++];
        }
      }
      return len;
    }
    if (dhBuffer[offset++] !== 0x30) throw new Error("Invalid DH Param format");
    readLen();
    if (dhBuffer[offset++] !== 0x02)
      throw new Error("Invalid DH Param format (P)");
    const pLen = readLen();
    const p = BigInt(
      "0x" + dhBuffer.slice(offset, offset + pLen).toString("hex"),
    );
    offset += pLen;
    let g = 2n;
    if (offset < dhBuffer.length && dhBuffer[offset++] === 0x02) {
      const gLen = readLen();
      g = BigInt("0x" + dhBuffer.slice(offset, offset + gLen).toString("hex"));
    }
    console.log("DH Prime (P) loaded.");

    // 3. Generate DH Challenge
    const dhRandom = BigInt("0x" + randomBytes(32).toString("hex"));
    const dhChallenge = modPow(g, dhRandom, p).toString(16);
    console.log("DH Challenge generated.");

    // 4. Decrypt Access Token Secret to get Prepend
    const privateKey = createPrivateKey(encryptionKeyPem);
    const rawDecrypted = privateDecrypt(
      {
        key: privateKey,
        padding: constants.RSA_NO_PADDING,
      },
      Buffer.from(ACCESS_TOKEN_SECRET_B64, "base64"),
    );

    let decryptOffset = 0;
    if (rawDecrypted[0] === 0x02) {
      decryptOffset = 1;
    } else if (rawDecrypted[0] === 0x00 && rawDecrypted[1] === 0x02) {
      decryptOffset = 2;
    } else {
      throw new Error("Invalid PKCS1v1.5 padding start");
    }
    const zeroIndex = rawDecrypted.indexOf(0, decryptOffset);
    if (zeroIndex === -1)
      throw new Error("Invalid PKCS1v1.5 padding: no zero separator");
    const prepend = rawDecrypted.slice(zeroIndex + 1).toString("hex");
    console.log("Prepend decrypted.");

    // 5. Request Live Session Token
    const lstParams: Record<string, string> = {
      oauth_consumer_key: CONSUMER_KEY,
      oauth_nonce: generateNonce(16),
      oauth_signature_method: "RSA-SHA256",
      oauth_timestamp: Math.floor(Date.now() / 1000).toString(),
      oauth_token: ACCESS_TOKEN,
      diffie_hellman_challenge: dhChallenge,
    };

    const lstUrl = `https://${BASE_URL}/v1/api/oauth/live_session_token`;
    const lstSortedParams = Object.keys(lstParams)
      .sort()
      .map((k) => `${k}=${lstParams[k]}`)
      .join("&");
    const lstBaseString = `${prepend}POST&${encodeURIComponent(lstUrl)}&${encodeURIComponent(lstSortedParams)}`;

    const signer = createSign("RSA-SHA256");
    signer.update(lstBaseString);
    lstParams.oauth_signature = signer.sign(signatureKeyPem, "base64");

    const lstAuthHeader =
      "OAuth " +
      Object.keys(lstParams)
        .sort()
        .map((k) => `${k}="${encodeURIComponent(lstParams[k])}"`)
        .join(", ") +
      `, realm="${REALM_VALUE}"`;

    console.log("Requesting Live Session Token...");
    const lstResponse = await fetch(lstUrl, {
      method: "POST",
      headers: { Authorization: lstAuthHeader, "User-Agent": "bun/1.0" },
    });

    if (!lstResponse.ok) {
      console.error("LST Request failed:", await lstResponse.text());
      return;
    }

    const lstData = await lstResponse.json();
    const {
      diffie_hellman_response,
      live_session_token_signature,
      live_session_token_expiration,
    } = lstData;

    // 6. Compute and Validate LST
    const B = BigInt("0x" + diffie_hellman_response);
    const K = modPow(B, dhRandom, p);
    let hexK = K.toString(16);
    if (hexK.length % 2 !== 0) hexK = "0" + hexK;
    const hmac = createHmac("sha1", Buffer.from(hexK, "hex"));
    hmac.update(Buffer.from(prepend, "hex"));
    const computedLst = hmac.digest("base64");

    const validationHmac = createHmac(
      "sha1",
      Buffer.from(computedLst, "base64"),
    );
    validationHmac.update(CONSUMER_KEY);
    const calculatedSignature = validationHmac.digest("hex");
    if (calculatedSignature !== live_session_token_signature) {
      console.error("❌ LST validation FAILED.");
      console.log("Calculated Signature:", calculatedSignature);
      console.log("Expected Signature:", live_session_token_signature);
      return;
    }
    console.log("✅ Live Session Token validation SUCCESSFUL!");

    // --- SESSION INITIALIZATION & STATUS TEST ---

    // 1. Initialize Brokerage Session
    console.log("\n1. Initializing Brokerage Session...");
    const initUrl = `https://${BASE_URL}/v1/api/iserver/auth/ssodh/init`;
    const initAuthHeader = getStandardAuthHeader(
      "POST",
      initUrl,
      CONSUMER_KEY,
      ACCESS_TOKEN,
      computedLst,
    );

    const initResponse = await fetch(initUrl, {
      method: "POST",
      headers: {
        Authorization: initAuthHeader,
        "User-Agent": "bun/1.0",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ publish: true, compete: true }),
    });
    console.log("Init Status:", initResponse.status);
    console.log("Init Response:", await initResponse.json());

    // 2. Check Authentication Status (Wait 3 seconds)
    console.log("\n2. Waiting 3 seconds for session propagation...");
    await sleep(3000);
    console.log("Checking Authentication Status...");
    const statusUrl = `https://${BASE_URL}/v1/api/iserver/auth/status`;
    const statusAuthHeader = getStandardAuthHeader(
      "POST",
      statusUrl,
      CONSUMER_KEY,
      ACCESS_TOKEN,
      computedLst,
    );

    const statusResponse = await fetch(statusUrl, {
      method: "POST",
      headers: { Authorization: statusAuthHeader, "User-Agent": "bun/1.0" },
    });
    console.log("Status Status:", statusResponse.status);
    console.log("Status Response:", await statusResponse.json());

    // 3. Logout
    console.log("\n3. Logging out...");
    const logoutUrl = `https://${BASE_URL}/v1/api/logout`;
    const logoutAuthHeader = getStandardAuthHeader(
      "POST",
      logoutUrl,
      CONSUMER_KEY,
      ACCESS_TOKEN,
      computedLst,
    );

    const logoutResponse = await fetch(logoutUrl, {
      method: "POST",
      headers: { Authorization: logoutAuthHeader, "User-Agent": "bun/1.0" },
    });
    console.log("Logout Status:", logoutResponse.status);
    console.log("Logout Response:", await logoutResponse.json());

    // --- FINAL OUTPUT FOR USER ---
    console.log("\n" + "=".repeat(80));
    console.log(`LIVE SESSION TOKEN (LST): ${computedLst}`);
    console.log(`EXPIRATION TIMESTAMP: ${live_session_token_expiration}`);
    console.log(
      `EXPIRATION TIME: ${new Date(live_session_token_expiration).toLocaleString()}`,
    );
    console.log("=".repeat(80));

    console.log("\n[CURL Example - Initialize Session]");
    console.log(
      'curl -X POST "https://api.ibkr.com/v1/api/iserver/auth/ssodh/init" \\',
    );
    console.log('     -H "User-Agent: bun/1.0" \\');
    console.log('     -H "Content-Type: application/json" \\');
    console.log('     -H "Authorization: Oauth <OAUTH_HEADER>" \\');
    console.log('     -d \'{"publish": true, "compete": true}\'');

    console.log("\n[Variable Descriptions]");
    console.log(
      "1. oauth_consumer_key: Your 9-character consumer key (Loaded from KEY file)",
    );
    console.log(
      "2. oauth_token: Your Access Token (Loaded from ACCESS_TOKEN file)",
    );
    console.log(
      "3. oauth_signature_method: Must be HMAC-SHA256 (Used with LST for signing)",
    );
    console.log("4. oauth_timestamp: Current Unix timestamp in seconds");
    console.log("5. oauth_nonce: A random, unique 16-byte hex string");
    console.log(
      "6. oauth_signature: The core cryptographic signature. Generated using LST as the Key to sign the request via HMAC-SHA256.",
    );
    console.log("7. realm: Always 'limited_poa' or 'test_realm'");
    console.log("=".repeat(80));
  } catch (err) {
    console.error("\nError!", err);
  } finally {
    console.log("\nDone! Press Enter to exit...");
    for await (const line of console) {
      break;
    }
  }
}

main().catch(console.error);
