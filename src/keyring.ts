// Ciphertext blob layout:
//   [0]      format version (BLOB_FORMAT)
//   [1]      master key version that sealed it (1-255)
//   [2..14)  AES-GCM IV
//   [14..)   AES-GCM ciphertext || 16-byte tag
// The header, the key ID and the encryption context are bound in as AAD.

const BLOB_FORMAT = 1;
const IV_LENGTH = 12;
const HEADER_LENGTH = 2 + IV_LENGTH;
const TAG_LENGTH = 16;
const KEY_LENGTH = 32;

const encoder = new TextEncoder();

export class KeyringError extends Error {}
export class InvalidCiphertextError extends Error {}

export type EncryptionContext = Record<string, string>;

export interface Keyring {
  activeVersion: number;
  keys: Map<number, CryptoKey>;
}

// MASTER_KEYS format: "1:<base64 32 bytes>,2:<base64 32 bytes>". The highest version encrypts.
export async function loadKeyring(raw: string): Promise<Keyring> {
  const keys = new Map<number, CryptoKey>();
  for (const entry of raw.split(",").map((e) => e.trim()).filter(Boolean)) {
    const sep = entry.indexOf(":");
    const version = Number(entry.slice(0, sep));
    if (sep < 1 || !Number.isInteger(version) || version < 1 || version > 255) {
      throw new KeyringError("MASTER_KEYS entry has an invalid version.");
    }
    if (keys.has(version)) {
      throw new KeyringError(`MASTER_KEYS has duplicate version ${version}.`);
    }
    const material = fromBase64(entry.slice(sep + 1));
    if (material.length !== KEY_LENGTH) {
      throw new KeyringError(`MASTER_KEYS version ${version} is not 32 bytes.`);
    }
    keys.set(
      version,
      await crypto.subtle.importKey("raw", material, "AES-GCM", false, ["encrypt", "decrypt"]),
    );
  }
  if (keys.size === 0) {
    throw new KeyringError("MASTER_KEYS is empty.");
  }
  return { activeVersion: Math.max(...keys.keys()), keys };
}

export async function sealBlob(
  ring: Keyring,
  keyId: string,
  plaintext: Uint8Array,
  context: EncryptionContext,
): Promise<Uint8Array> {
  const header = new Uint8Array(HEADER_LENGTH);
  header[0] = BLOB_FORMAT;
  header[1] = ring.activeVersion;
  crypto.getRandomValues(header.subarray(2));
  const ciphertext = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: header.subarray(2),
      additionalData: aad(header, keyId, context),
      tagLength: TAG_LENGTH * 8,
    },
    ring.keys.get(ring.activeVersion)!,
    plaintext,
  );
  return concat(header, new Uint8Array(ciphertext));
}

export async function openBlob(
  ring: Keyring,
  keyId: string,
  blob: Uint8Array,
  context: EncryptionContext,
): Promise<{ plaintext: Uint8Array; keyVersion: number }> {
  if (blob.length < HEADER_LENGTH + TAG_LENGTH || blob[0] !== BLOB_FORMAT) {
    throw new InvalidCiphertextError();
  }
  const header = blob.subarray(0, HEADER_LENGTH);
  const key = ring.keys.get(header[1]);
  if (!key) {
    throw new InvalidCiphertextError();
  }
  try {
    const plaintext = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: header.subarray(2),
        additionalData: aad(header, keyId, context),
        tagLength: TAG_LENGTH * 8,
      },
      key,
      blob.subarray(HEADER_LENGTH),
    );
    return { plaintext: new Uint8Array(plaintext), keyVersion: header[1] };
  } catch {
    throw new InvalidCiphertextError();
  }
}

function aad(header: Uint8Array, keyId: string, context: EncryptionContext): Uint8Array {
  const sortedContext = Object.keys(context)
    .sort()
    .map((k) => [k, context[k]]);
  return concat(
    header,
    encoder.encode(JSON.stringify(["vault-kms-worker/v1", keyId, sortedContext])),
  );
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

export function fromBase64(value: string): Uint8Array {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(value) || value.length % 4 !== 0) {
    throw new TypeError("invalid base64");
  }
  return Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
}

export function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary);
}
