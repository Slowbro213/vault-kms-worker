const AUTH_RE =
  /^AWS4-HMAC-SHA256 Credential=([^,\s]+),\s*SignedHeaders=([a-z0-9;-]+),\s*Signature=([0-9a-f]{64})$/;
const AMZ_DATE_RE = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/;
const REQUIRED_SIGNED_HEADERS = ["host", "x-amz-date", "x-amz-target"];

const encoder = new TextEncoder();

export class AuthError extends Error {
  constructor(
    readonly type: string,
    message: string,
    readonly knownAccessKey = false,
  ) {
    super(message);
  }
}

export interface SigV4Config {
  accessKeyId: string;
  secretAccessKey: string;
  region: string;
  service: string;
  maxSkewMs: number;
}

export async function verifySigV4(
  request: Request,
  body: Uint8Array,
  cfg: SigV4Config,
  now = Date.now(),
): Promise<void> {
  const auth = request.headers.get("authorization");
  if (!auth) {
    throw new AuthError("MissingAuthenticationTokenException", "Missing authentication token.");
  }
  const match = AUTH_RE.exec(auth);
  if (!match) {
    throw new AuthError("IncompleteSignatureException", "Malformed Authorization header.");
  }
  const [, credential, signedHeadersRaw, signature] = match;

  const scope = credential.split("/");
  if (scope.length !== 5) {
    throw new AuthError("IncompleteSignatureException", "Malformed credential scope.");
  }
  const [accessKeyId, date, region, service, terminator] = scope;
  if (!(await constantTimeEqual(accessKeyId, cfg.accessKeyId))) {
    throw new AuthError(
      "UnrecognizedClientException",
      "The security token included in the request is invalid.",
    );
  }
  if (region !== cfg.region || service !== cfg.service || terminator !== "aws4_request") {
    throw new AuthError("InvalidSignatureException", "Credential scope mismatch.", true);
  }

  const amzDate = request.headers.get("x-amz-date") ?? "";
  const dateMatch = AMZ_DATE_RE.exec(amzDate);
  if (!dateMatch || amzDate.slice(0, 8) !== date) {
    throw new AuthError("IncompleteSignatureException", "Missing or invalid X-Amz-Date.", true);
  }
  const [, y, mo, d, h, mi, s] = dateMatch.map(Number);
  const signedAt = Date.UTC(y, mo - 1, d, h, mi, s);
  if (Math.abs(now - signedAt) > cfg.maxSkewMs) {
    throw new AuthError("InvalidSignatureException", "Signature expired.", true);
  }

  if (request.headers.has("x-amz-security-token")) {
    throw new AuthError("UnrecognizedClientException", "Session tokens are not supported.", true);
  }

  const signedHeaders = signedHeadersRaw.split(";");
  const sorted = [...new Set(signedHeaders)].sort();
  if (sorted.join(";") !== signedHeadersRaw) {
    throw new AuthError("IncompleteSignatureException", "SignedHeaders must be sorted and unique.", true);
  }
  for (const required of REQUIRED_SIGNED_HEADERS) {
    if (!signedHeaders.includes(required)) {
      throw new AuthError("IncompleteSignatureException", `Header ${required} must be signed.`, true);
    }
  }

  let canonicalHeaders = "";
  for (const name of signedHeaders) {
    const value = request.headers.get(name);
    if (value === null) {
      throw new AuthError("IncompleteSignatureException", `Signed header ${name} is missing.`, true);
    }
    canonicalHeaders += `${name}:${value.trim().replace(/\s+/g, " ")}\n`;
  }

  const url = new URL(request.url);
  const canonicalRequest = [
    request.method,
    url.pathname,
    url.search.replace(/^\?/, ""),
    canonicalHeaders,
    signedHeadersRaw,
    await sha256Hex(body),
  ].join("\n");

  const credentialScope = `${date}/${region}/${service}/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    await sha256Hex(encoder.encode(canonicalRequest)),
  ].join("\n");

  let key = await hmac(encoder.encode(`AWS4${cfg.secretAccessKey}`), date);
  key = await hmac(key, region);
  key = await hmac(key, service);
  key = await hmac(key, "aws4_request");
  const expected = toHex(await hmac(key, stringToSign));

  if (!crypto.subtle.timingSafeEqual(encoder.encode(expected), encoder.encode(signature))) {
    throw new AuthError(
      "InvalidSignatureException",
      "The request signature we calculated does not match the signature you provided.",
      true,
    );
  }
}

async function hmac(key: Uint8Array, data: string): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, encoder.encode(data)));
}

async function sha256Hex(data: Uint8Array): Promise<string> {
  return toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", data)));
}

async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(a)),
    crypto.subtle.digest("SHA-256", encoder.encode(b)),
  ]);
  return crypto.subtle.timingSafeEqual(ha, hb);
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
