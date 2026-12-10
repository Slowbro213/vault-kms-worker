import {
  type EncryptionContext,
  InvalidCiphertextError,
  fromBase64,
  loadKeyring,
  openBlob,
  sealBlob,
  toBase64,
} from "./keyring";
import { AuthError, verifySigV4 } from "./sigv4";

const MAX_BODY_BYTES = 64 * 1024;
const MAX_PLAINTEXT_BYTES = 4096;
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;
const TARGET_PREFIX = "TrentService.";
const ALGORITHM = "SYMMETRIC_DEFAULT";

class KmsError extends Error {
  constructor(
    readonly type: string,
    message: string,
    readonly status = 400,
  ) {
    super(message);
  }
}

interface Caller {
  ip: string;
  country: string;
}

export default {
  async fetch(request, env, ctx): Promise<Response> {
    const caller: Caller = {
      ip: request.headers.get("cf-connecting-ip") ?? "unknown",
      country: String(request.cf?.country ?? "??"),
    };
    let operation = "unknown";
    try {
      const url = new URL(request.url);
      if (request.method !== "POST" || url.pathname !== "/" || url.search !== "") {
        return new Response("Not Found", { status: 404 });
      }
      const target = request.headers.get("x-amz-target") ?? "";
      if (target.startsWith(TARGET_PREFIX)) {
        operation = target.slice(TARGET_PREFIX.length);
      }

      const body = await readBody(request);
      await verifySigV4(request, body, {
        accessKeyId: env.ACCESS_KEY_ID,
        secretAccessKey: env.SECRET_ACCESS_KEY,
        region: env.REGION,
        service: "kms",
        maxSkewMs: MAX_CLOCK_SKEW_MS,
      });

      const input = parseJson(body);
      const output = await dispatch(operation, input, env);
      log("info", { operation, ok: true, ...caller });
      if (operation === "Encrypt" || operation === "Decrypt") {
        ctx.waitUntil(notify(env, `:unlock: \`${operation}\` succeeded from ${caller.ip} (${caller.country})`));
      }
      return json(200, output);
    } catch (err) {
      if (err instanceof AuthError) {
        log("warn", { operation, ok: false, error: err.type, message: err.message, ...caller });
        if (err.knownAccessKey) {
          ctx.waitUntil(
            notify(env, `:rotating_light: \`${operation}\` rejected (${err.type}: ${err.message}) from ${caller.ip} (${caller.country})`),
          );
        }
        return awsError(400, err.type, err.message);
      }
      if (err instanceof KmsError) {
        log("warn", { operation, ok: false, error: err.type, message: err.message, ...caller });
        return awsError(err.status, err.type, err.message);
      }
      log("error", { operation, ok: false, error: err instanceof Error ? err.message : String(err), ...caller });
      return awsError(500, "KMSInternalException", "Internal error.");
    }
  },
} satisfies ExportedHandler<Env>;

async function dispatch(operation: string, input: Record<string, unknown>, env: Env) {
  const arn = `arn:aws:kms:${env.REGION}:${env.ACCOUNT_ID}:key/${env.KEY_ID}`;
  switch (operation) {
    case "DescribeKey": {
      requireOwnKey(input.KeyId, env, arn, "NotFoundException");
      return {
        KeyMetadata: {
          AWSAccountId: env.ACCOUNT_ID,
          KeyId: env.KEY_ID,
          Arn: arn,
          Enabled: true,
          KeyState: "Enabled",
          KeyUsage: "ENCRYPT_DECRYPT",
          KeySpec: ALGORITHM,
          CustomerMasterKeySpec: ALGORITHM,
          EncryptionAlgorithms: [ALGORITHM],
          KeyManager: "CUSTOMER",
          Origin: "EXTERNAL",
          MultiRegion: false,
          Description: "vault-kms-worker",
        },
      };
    }
    case "Encrypt": {
      requireOwnKey(input.KeyId, env, arn, "NotFoundException");
      checkAlgorithm(input.EncryptionAlgorithm);
      const plaintext = decodeBlob(input.Plaintext, "Plaintext");
      if (plaintext.length < 1 || plaintext.length > MAX_PLAINTEXT_BYTES) {
        throw new KmsError("ValidationException", "Plaintext must be 1-4096 bytes.");
      }
      const ring = await loadKeyring(env.MASTER_KEYS);
      const blob = await sealBlob(ring, env.KEY_ID, plaintext, parseContext(input.EncryptionContext));
      return { CiphertextBlob: toBase64(blob), KeyId: arn, EncryptionAlgorithm: ALGORITHM };
    }
    case "Decrypt": {
      if (input.KeyId !== undefined) {
        requireOwnKey(input.KeyId, env, arn, "IncorrectKeyException");
      }
      checkAlgorithm(input.EncryptionAlgorithm);
      const blob = decodeBlob(input.CiphertextBlob, "CiphertextBlob");
      const ring = await loadKeyring(env.MASTER_KEYS);
      try {
        const { plaintext } = await openBlob(ring, env.KEY_ID, blob, parseContext(input.EncryptionContext));
        return { Plaintext: toBase64(plaintext), KeyId: arn, EncryptionAlgorithm: ALGORITHM };
      } catch (err) {
        if (err instanceof InvalidCiphertextError) {
          throw new KmsError("InvalidCiphertextException", "The ciphertext is invalid.");
        }
        throw err;
      }
    }
    default:
      throw new KmsError("UnknownOperationException", "Unsupported operation.");
  }
}

function requireOwnKey(keyId: unknown, env: Env, arn: string, errorType: string): void {
  if (typeof keyId !== "string" || keyId === "") {
    throw new KmsError("ValidationException", "KeyId is required.");
  }
  if (keyId !== env.KEY_ID && keyId !== arn) {
    throw new KmsError(errorType, "Key not found.");
  }
}

function checkAlgorithm(algorithm: unknown): void {
  if (algorithm !== undefined && algorithm !== ALGORITHM) {
    throw new KmsError("ValidationException", "Only SYMMETRIC_DEFAULT is supported.");
  }
}

function decodeBlob(value: unknown, field: string): Uint8Array {
  if (typeof value !== "string") {
    throw new KmsError("ValidationException", `${field} is required.`);
  }
  try {
    return fromBase64(value);
  } catch {
    throw new KmsError("SerializationException", `${field} is not valid base64.`);
  }
}

function parseContext(value: unknown): EncryptionContext {
  if (value === undefined || value === null) {
    return {};
  }
  if (typeof value !== "object" || Array.isArray(value)) {
    throw new KmsError("ValidationException", "EncryptionContext must be a map.");
  }
  const context: EncryptionContext = {};
  for (const [k, v] of Object.entries(value)) {
    if (typeof v !== "string") {
      throw new KmsError("ValidationException", "EncryptionContext values must be strings.");
    }
    context[k] = v;
  }
  return context;
}

function parseJson(body: Uint8Array): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(body));
  } catch {
    throw new KmsError("SerializationException", "Request body is not valid JSON.");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new KmsError("SerializationException", "Request body must be a JSON object.");
  }
  return parsed as Record<string, unknown>;
}

async function readBody(request: Request): Promise<Uint8Array> {
  const declared = Number(request.headers.get("content-length") ?? "0");
  if (declared > MAX_BODY_BYTES) {
    throw new KmsError("ValidationException", "Request body too large.", 413);
  }
  if (!request.body) {
    return new Uint8Array();
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  const reader = request.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    total += value.length;
    if (total > MAX_BODY_BYTES) {
      await reader.cancel();
      throw new KmsError("ValidationException", "Request body too large.", 413);
    }
    chunks.push(value);
  }
  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.length;
  }
  return body;
}

function json(status: number, payload: unknown): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/x-amz-json-1.1" },
  });
}

function awsError(status: number, type: string, message: string): Response {
  const response = json(status, { __type: type, message });
  response.headers.set("x-amzn-errortype", type);
  return response;
}

function log(level: "info" | "warn" | "error", fields: Record<string, unknown>): void {
  const line = JSON.stringify({ message: "kms request", ...fields });
  if (level === "error") {
    console.error(line);
  } else if (level === "warn") {
    console.warn(line);
  } else {
    console.log(line);
  }
}

async function notify(env: Env, content: string): Promise<void> {
  if (!env.DISCORD_WEBHOOK_URL) {
    return;
  }
  try {
    const res = await fetch(env.DISCORD_WEBHOOK_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: "vault-kms", content, allowed_mentions: { parse: [] } }),
    });
    if (!res.ok) {
      log("error", { operation: "notify", ok: false, status: res.status });
    }
  } catch (err) {
    log("error", { operation: "notify", ok: false, error: err instanceof Error ? err.message : String(err) });
  }
}
