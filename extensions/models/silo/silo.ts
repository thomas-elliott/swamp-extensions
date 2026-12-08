import { z } from "npm:zod@4";
import { argon2id, md5 } from "npm:hash-wasm@4.12.0";
// Type-only imports, erased at compile time and never bundled. The
// `satisfies ModelDefinition<typeof GlobalArgs>` clause uses them so each method's
// `execute` is contextually typed without an explicit `any`.
import type {
  DataHandle,
  MethodContext,
  ModelDefinition,
} from "jsr:@systeminit/swamp-testing@0.20260521.16";

/**
 * `@thomas/silo`: administration of a Silo (the maintained MinIO fork) or
 * MinIO deployment through its S3 API and its admin API
 * (`/minio/admin/v3`). Both are signed with AWS Signature V4; there is no
 * bearer token. Admin calls that carry credentials are encrypted with the
 * caller's secret key, as madmin does.
 *
 * SCOPE: buckets and their versioning, object lock, lifecycle, quota, tag and
 * replication settings; replication targets; canned policies; built-in users,
 * their status, secrets and policy attachments. Two kinds of method touch
 * object data: `object_inventory` lists a bucket's objects and can read them
 * back, and the probes write, read and delete scratch objects under
 * `.swamp-probe/` to prove conditional writes, object lock, signed bodyless
 * deletes and replication. Delete methods verify their target first,
 * `bucket_delete` refuses a bucket that holds any object version, and a
 * target that is already gone is recorded as `absent` rather than an error.
 *
 * Secrets: `accessKey` and `secretKey` come from a vault expression. A
 * created or rotated user's secret is surfaced on `user-result` as
 * `secretKey`; that field is marked sensitive, so swamp stores the value in a
 * vault and keeps a reference in the data. Only the methods that mint a secret
 * write `user-result`, so its latest record always carries that reference;
 * other user changes go to `user-change`.
 */

// ─────────────────────────── global arguments ───────────────────────────

const GlobalArgs = z.object({
  endpoint: z.string().describe(
    "Base URL of the S3 API, e.g. http://silo.example.com:9000. The admin API " +
      "is on the same port under /minio/admin/v3.",
  ),
  accessKey: z.string().meta({ sensitive: true }).optional().describe(
    "Access key of an admin user (root, or a user with an admin policy). " +
      "Supply via vault: ${{ vault.get(<vault>, silo/root_user) }}. " +
      "Leave out when signing in with webIdentityToken.",
  ),
  secretKey: z.string().meta({ sensitive: true }).optional().describe(
    "Secret key for accessKey. Also the password admin request bodies are " +
      "encrypted with. Supply via vault.",
  ),
  webIdentityToken: z.string().meta({ sensitive: true }).optional().describe(
    "An OpenID token (JWT) to exchange for temporary credentials with " +
      "AssumeRoleWithWebIdentity, in place of accessKey and secretKey. Its " +
      "aud or azp must hold the client ID Silo is configured with. Supply via " +
      "vault, e.g. a @local/zitadel-session vault's token.",
  ),
  roleArn: z.string().optional().describe(
    "Role ARN for webIdentityToken, as Silo derives it from a role-policy " +
      "OpenID provider: arn:minio:iam:<region>::role/<id>",
  ),
  region: z.string().default("us-east-1").describe(
    "Signing region. Silo rejects a request signed for any region but its own.",
  ),
  timeoutMs: z.coerce.number().int().positive().default(30000).describe(
    "Per-request timeout in milliseconds",
  ),
});

// Resolved global-argument shape. Kept internal: `z.infer` is a "slow type", so
// it must not appear on the public API. The exported seams use {@link Json}.
type GlobalArgsT = z.infer<typeof GlobalArgs>;

const Action = z.enum([
  "created",
  "unchanged",
  "updated",
  "deleted",
  "attached",
  "detached",
  "observed",
  "absent",
  "rotated",
]);

// ─────────────────────────── data names ───────────────────────────

/** `<spec>:<key>`, with the characters swamp rejects in a data name escaped. */
function dataName(spec: string, key?: string): string {
  if (key === undefined) return spec;
  const safeKey = key
    .replaceAll("%", "%25")
    .replaceAll("/", "%2F")
    .replaceAll("\\", "%5C")
    .replaceAll("\0", "%00")
    .replaceAll("..", ".%2E");
  return `${spec}:${safeKey}`;
}

/**
 * The `user-result` instance name for a user: `user-result-` followed by the
 * user name with every character outside `a-z0-9` written as `-` and two
 * lowercase hex digits per UTF-8 byte (so `-` itself is `-2d`). swamp builds
 * the vaulted secret's key from this name, so it must hold no `:` (1Password's
 * `op://` references reject it) and nothing swamp's vault-key sanitiser
 * changes (it drops `@`, turns `/` and `\` into `-`, and collapses `..`).
 * Only `a-z`, `0-9` and `-` remain, and the escape is reversible, so two users
 * never share a name, even ones that differ only in case. Exported for tests.
 */
export function userResultName(user: string): string {
  let out = "";
  for (const b of new TextEncoder().encode(user)) {
    const c = String.fromCharCode(b);
    out += /[a-z0-9]/.test(c) ? c : `-${b.toString(16).padStart(2, "0")}`;
  }
  return `user-result-${out}`;
}

// ─────────────────────────── resource schemas ───────────────────────────

const Drive = z.object({
  endpoint: z.string(),
  state: z.string(),
  totalBytes: z.number().optional(),
  usedBytes: z.number().optional(),
  availableBytes: z.number().optional(),
});

const ServerInfo = z.object({
  mode: z.string(),
  region: z.string().optional(),
  servers: z.array(z.object({
    endpoint: z.string(),
    state: z.string(),
    version: z.string().optional(),
    uptimeSeconds: z.number().optional(),
    drives: z.array(Drive),
  })),
  bucketCount: z.number().optional(),
  objectCount: z.number().optional(),
  usageBytes: z.number().optional(),
  timestamp: z.string(),
});

const LifecycleRule = z.object({
  id: z.string(),
  enabled: z.boolean().default(true),
  prefix: z.string().optional().describe("Apply only to keys with this prefix"),
  expirationDays: z.number().int().positive().optional().describe(
    "Expire current versions this many days after creation",
  ),
  noncurrentVersionExpirationDays: z.number().int().positive().optional()
    .describe("Delete a version this many days after it stops being current"),
  expiredObjectDeleteMarker: z.boolean().optional().describe(
    "Remove a delete marker that no longer has versions behind it",
  ),
});

const BucketInfo = z.object({
  name: z.string(),
  created: z.string().optional(),
  versioning: z.enum(["Unversioned", "Enabled", "Suspended"]),
  objectLock: z.object({
    enabled: z.boolean(),
    defaultMode: z.string().optional(),
    defaultDays: z.number().optional(),
    defaultYears: z.number().optional(),
  }),
  lifecycleRules: z.array(LifecycleRule),
  replication: z.object({
    configured: z.boolean(),
    destinations: z.array(z.string()),
  }),
  quotaBytes: z.number().nullable(),
  tags: z.record(z.string(), z.string()),
  sizeBytes: z.number().optional(),
  objects: z.number().optional(),
  action: Action,
  timestamp: z.string(),
});

const BucketResult = z.object({
  name: z.string(),
  detail: z.string().optional(),
  action: Action,
  timestamp: z.string(),
});

const PolicyInfo = z.object({
  name: z.string(),
  document: z.record(z.string(), z.unknown()),
  action: Action,
  timestamp: z.string(),
});

const PolicyResult = z.object({
  name: z.string(),
  action: Action,
  timestamp: z.string(),
});

const UserInfo = z.object({
  // An access key is the user's public ID, not a secret; the secret key is.
  // swamp-quality-ignore credentials-sensitive-field
  accessKey: z.string(),
  status: z.string(),
  policies: z.array(z.string()),
  memberOf: z.array(z.string()),
  action: Action,
  timestamp: z.string(),
});

const UserResult = z.object({
  // An access key is the user's public ID, not a secret; the secret key is.
  // swamp-quality-ignore credentials-sensitive-field
  accessKey: z.string(),
  /** Set by user_create and user_rotate_secret. Sensitive: swamp stores the
   * value in a vault and persists only the vault reference here. */
  secretKey: z.string().meta({ sensitive: true }).nullable().optional(),
  policies: z.array(z.string()).optional(),
  action: Action,
  timestamp: z.string(),
});

const UserChange = z.object({
  // An access key is the user's public ID, not a secret; the secret key is.
  // swamp-quality-ignore credentials-sensitive-field
  accessKey: z.string(),
  status: z.string().optional().describe("The user's status after the change"),
  policies: z.array(z.string()).optional().describe(
    "The user's policies after the change",
  ),
  changed: z.array(z.string()).optional().describe(
    "The policies this call attached or detached",
  ),
  action: Action,
  timestamp: z.string(),
});

const ProbeStep = z.object({
  step: z.string(),
  expected: z.string(),
  got: z.string(),
  ok: z.boolean(),
});

const ProbeResult = z.object({
  probe: z.string(),
  bucket: z.string(),
  passed: z.boolean(),
  steps: z.array(ProbeStep),
  cleanedUp: z.boolean(),
  prefix: z.string().optional().describe(
    "Where a replication probe wrote, for probe_replication_check and probe_purge",
  ),
  counts: z.record(z.string(), z.number()).optional().describe(
    "Objects by replication status, from probe_replication_check",
  ),
  notes: z.array(z.string()).optional().describe(
    "Why cleanup failed: each scratch version that would not delete, and the " +
      "server's answer",
  ),
  timestamp: z.string(),
});

const Inventory = z.object({
  bucket: z.string(),
  prefix: z.string(),
  objects: z.number().describe("Current object versions under the prefix"),
  totalBytes: z.number(),
  digest: z.string().describe(
    "SHA-256 over every key, size and ETag, in key order. Equal digests mean " +
      "the same keys, sizes and ETags. An ETag depends on how an object was " +
      "uploaded (multipart part size) and on server-side encryption, so the " +
      "same content can give different digests: a mismatch may be false, a " +
      "match is not.",
  ),
  read: z.boolean().describe("Whether reading every object back was requested"),
  objectsRead: z.number().describe(
    "Objects read back in full at their listed size; 0 when not requested",
  ),
  readFailures: z.array(z.string()).describe(
    "Each object that did not read in full: HTTP error, short read, dropped " +
      "connection or timeout",
  ),
  passed: z.boolean().nullable().describe(
    "With read: true only when every object was read in full and none " +
      "failed. null when reading was not requested.",
  ),
  timestamp: z.string(),
});

const RemoteTarget = z.object({
  arn: z.string(),
  sourceBucket: z.string(),
  // Absent only on an `absent` record, where the target was already gone.
  endpoint: z.string().optional(),
  secure: z.boolean().optional(),
  targetBucket: z.string().optional(),
  // An access key is the user's public ID, not a secret; the secret key is.
  // swamp-quality-ignore credentials-sensitive-field
  accessKey: z.string().optional(),
  online: z.boolean().optional(),
  action: Action,
  timestamp: z.string(),
});

// ─────────────────────────── transport seam ───────────────────────────

/** A JSON object: the resolved global args or a request body. */
export type Json = Record<string, unknown>;

/** One HTTP request, before signing. */
export interface HttpRequest {
  /** HTTP method. */
  method: string;
  /** Path from the endpoint root, starting with `/`, not yet URI-encoded. */
  path: string;
  /** Query parameters; an empty string is a bare flag such as `?versioning`. */
  query: Record<string, string>;
  /** Headers to send and sign. Names are lowercased before signing. */
  headers: Record<string, string>;
  /** Send without a signature: only the STS exchange sets it. */
  unsigned?: boolean;
  /** Request body. */
  body?: Uint8Array;
  /**
   * Headers covered by the signature but not sent, as a proxy that drops them
   * would deliver the request. Only the probes set it.
   */
  signedNotSent?: Record<string, string>;
  /** Timeout for the whole request, body included; the global timeoutMs if unset. */
  timeoutMs?: number;
  /**
   * Stream the body and count its bytes without keeping them: the response's
   * `body` is empty and `bodyBytes` holds the count. For reading objects back.
   */
  countBodyOnly?: boolean;
}

/** One HTTP response. */
export interface HttpResponse {
  /** HTTP status code. */
  status: number;
  /** Response headers, names lowercased. */
  headers: Record<string, string>;
  /** Raw response body; empty when the request set `countBodyOnly`. */
  body: Uint8Array;
  /** Bytes received, when the request set `countBodyOnly`. */
  bodyBytes?: number;
}

/**
 * Transport seam: sends one request and returns the response whatever its
 * status. `g` is typed loosely as {@link Json} so this exported type carries
 * no zod-inferred type. The real transport signs the request with SigV4.
 */
export type HttpFn = (g: Json, req: HttpRequest) => Promise<HttpResponse>;

let _httpOverride: HttpFn | null = null;

/** Test-only seam: substitute the transport. Pass `null` to restore the real one. */
export function __setSiloHttp(fn: HttpFn | null): void {
  _httpOverride = fn;
}

const enc = new TextEncoder();
const dec = new TextDecoder();

function hex(buf: ArrayBuffer | Uint8Array): string {
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

// Copies into a fresh ArrayBuffer-backed array, which WebCrypto's types require.
function bytes(u: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(u.byteLength));
  out.set(u);
  return out;
}

async function sha256Hex(data: Uint8Array): Promise<string> {
  return hex(await crypto.subtle.digest("SHA-256", bytes(data)));
}

async function hmac(
  key: Uint8Array,
  data: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const k = await crypto.subtle.importKey(
    "raw",
    bytes(key),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(data)));
}

/** RFC 3986 encoding as SigV4 wants it; `/` kept when encoding a path. */
function uriEncode(s: string, keepSlash: boolean): string {
  const e = encodeURIComponent(s).replace(
    /[!'()*]/g,
    (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase(),
  );
  return keepSlash ? e.replaceAll("%2F", "/") : e;
}

/**
 * The canonical query string SigV4 signs: each name and value RFC 3986
 * encoded, then sorted by name and value. Exported for tests.
 */
export function canonicalQuery(query: Record<string, string>): string {
  return Object.entries(query)
    .map(([k, v]) => [uriEncode(k, false), uriEncode(v, false)])
    .sort((a, b) =>
      a[0] < b[0]
        ? -1
        : a[0] > b[0]
        ? 1
        : a[1] < b[1]
        ? -1
        : a[1] > b[1]
        ? 1
        : 0
    )
    .map(([k, v]) => `${k}=${v}`)
    .join("&");
}

/** Signing inputs that the request alone does not carry. */
export interface SigningInput {
  /** Host header value, with the port when it is not the scheme's default. */
  host: string;
  /** Access key id. */
  accessKey: string;
  /** Secret access key. */
  secretKey: string;
  /** Signing region. */
  region: string;
  /** Request time. */
  date: Date;
}

/**
 * Signs `req` with AWS Signature V4 for service `s3`, signing every header it
 * carries plus `host`, `x-amz-date` and `x-amz-content-sha256`. Returns the
 * headers to send, including `authorization`. Exported for the signing test.
 */
export async function signV4(
  req: HttpRequest,
  s: SigningInput,
): Promise<Record<string, string>> {
  const amzDate = s.date.toISOString().replace(/[-:]/g, "").replace(
    /\.\d{3}/,
    "",
  );
  const day = amzDate.slice(0, 8);
  const payloadHash = req.headers["x-amz-content-sha256"] ??
    await sha256Hex(req.body ?? new Uint8Array());
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(req.headers)) {
    headers[k.toLowerCase()] = v.trim();
  }
  headers["host"] = s.host;
  headers["x-amz-date"] = amzDate;
  headers["x-amz-content-sha256"] = payloadHash;
  const names = Object.keys(headers).sort();
  const signedHeaders = names.join(";");
  const canonicalRequest = [
    req.method,
    uriEncode(req.path, true),
    canonicalQuery(req.query),
    names.map((n) => `${n}:${headers[n]}\n`).join(""),
    signedHeaders,
    payloadHash,
  ].join("\n");
  const scope = `${day}/${s.region}/s3/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    scope,
    await sha256Hex(enc.encode(canonicalRequest)),
  ].join("\n");
  let key = await hmac(enc.encode("AWS4" + s.secretKey), day);
  key = await hmac(key, s.region);
  key = await hmac(key, "s3");
  key = await hmac(key, "aws4_request");
  const signature = hex(await hmac(key, stringToSign));
  const out = { ...headers };
  delete out["host"];
  out["authorization"] =
    `AWS4-HMAC-SHA256 Credential=${s.accessKey}/${scope}, ` +
    `SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return out;
}

async function realHttp(
  g: GlobalArgsT,
  req: HttpRequest,
): Promise<HttpResponse> {
  const base = new URL(g.endpoint);
  const qs = canonicalQuery(req.query);
  const url = `${base.origin}${uriEncode(req.path, true)}${qs ? `?${qs}` : ""}`;
  const headers = req.unsigned ? { ...req.headers } : await signV4(
    { ...req, headers: { ...req.headers, ...req.signedNotSent } },
    {
      host: base.host,
      accessKey: g.accessKey ?? "",
      secretKey: g.secretKey ?? "",
      region: g.region,
      date: new Date(),
    },
  );
  for (const k of Object.keys(req.signedNotSent ?? {})) {
    delete headers[k.toLowerCase()];
  }
  const timeoutMs = Number(req.timeoutMs ?? g.timeoutMs);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: req.method,
      headers,
      body: req.body ? bytes(req.body) : undefined,
      signal: ctrl.signal,
    });
    const h: Record<string, string> = {};
    res.headers.forEach((v, k) => (h[k.toLowerCase()] = v));
    if (req.countBodyOnly) {
      // Count as the body streams in, so a large object is never held whole;
      // a dropped connection or the timeout rejects the read.
      let n = 0;
      if (res.body) {
        const reader = res.body.getReader();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          n += value.byteLength;
        }
      }
      return {
        status: res.status,
        headers: h,
        body: new Uint8Array(),
        bodyBytes: n,
      };
    }
    const body = new Uint8Array(await res.arrayBuffer());
    return { status: res.status, headers: h, body };
  } catch (e) {
    const cause = ctrl.signal.aborted
      ? `timed out after ${timeoutMs} ms`
      : (e as Error).message;
    throw new Error(`Silo ${req.method} ${req.path} failed: ${cause}`);
  } finally {
    clearTimeout(timer);
  }
}

function transport(g: GlobalArgsT, req: HttpRequest): Promise<HttpResponse> {
  return (_httpOverride ?? realHttp as HttpFn)(g, req);
}

interface Creds {
  accessKey: string;
  secretKey: string;
  sessionToken?: string;
}

// Temporary credentials by endpoint, role and token, so a method that makes many
// calls exchanges once, and a token is never reused against another server.
const stsCache = new Map<string, { creds: Creds; expires: number }>();

/** The credentials to sign with: the static pair, or ones exchanged for the token. */
async function credentials(g: GlobalArgsT): Promise<Creds> {
  if (!g.webIdentityToken) {
    if (!g.accessKey || !g.secretKey) {
      throw new Error("Set accessKey and secretKey, or webIdentityToken");
    }
    return { accessKey: g.accessKey, secretKey: g.secretKey };
  }
  const cacheKey = `${g.endpoint}\n${g.roleArn ?? ""}\n${g.webIdentityToken}`;
  const cached = stsCache.get(cacheKey);
  if (cached && cached.expires - Date.now() > 60_000) return cached.creds;
  const form = new URLSearchParams({
    Action: "AssumeRoleWithWebIdentity",
    Version: "2011-06-15",
    WebIdentityToken: g.webIdentityToken,
    DurationSeconds: "3600",
    ...(g.roleArn ? { RoleArn: g.roleArn } : {}),
  });
  const res = await transport(g, {
    method: "POST",
    path: "/",
    query: {},
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: enc.encode(form.toString()),
    unsigned: true,
  });
  const text = dec.decode(res.body);
  const accessKey = xmlOne(text, "AccessKeyId");
  const secretKey = xmlOne(text, "SecretAccessKey");
  if (!ok(res) || !accessKey || !secretKey) {
    throw new Error(
      `Silo AssumeRoleWithWebIdentity failed (HTTP ${res.status}): ` +
        `${xmlOne(text, "Code") ?? ""} ${xmlOne(text, "Message") ?? ""}`.trim(),
    );
  }
  const creds = {
    accessKey,
    secretKey,
    sessionToken: xmlOne(text, "SessionToken"),
  };
  const exp = Date.parse(xmlOne(text, "Expiration") ?? "");
  stsCache.set(cacheKey, {
    creds,
    expires: Number.isNaN(exp) ? Date.now() + 900_000 : exp,
  });
  return creds;
}

async function http(g: GlobalArgsT, req: HttpRequest): Promise<HttpResponse> {
  const c = await credentials(g);
  const headers = c.sessionToken
    ? { ...req.headers, "x-amz-security-token": c.sessionToken }
    : req.headers;
  return transport(
    { ...g, accessKey: c.accessKey, secretKey: c.secretKey },
    { ...req, headers },
  );
}

// ─────────────────────────── madmin encryption ───────────────────────────

// madmin.EncryptData output: salt(32) | algorithm id(1) | nonce(8) | sio stream.
// The sio stream is 16 KiB plaintext fragments, each sealed with the nonce
// followed by a little-endian fragment counter (1, 2, ...). Every fragment's
// associated data is a flag byte (0x80 on the last, 0x00 otherwise) and the tag
// of an empty message sealed with counter 0.
const ARGON2ID_AES_GCM = 0x00;
const ARGON2ID_CHACHA20 = 0x01;
const PBKDF2_AES_GCM = 0x02;
const SIO_BUF = 16384;
const GCM_TAG = 16;

function ivFor(nonce: Uint8Array, seq: number): Uint8Array<ArrayBuffer> {
  const iv = new Uint8Array(new ArrayBuffer(12));
  iv.set(nonce, 0);
  new DataView(iv.buffer).setUint32(8, seq, true);
  return iv;
}

async function aesKey(raw: Uint8Array): Promise<CryptoKey> {
  return await crypto.subtle.importKey(
    "raw",
    bytes(raw),
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"],
  );
}

async function pbkdf2Key(
  password: string,
  salt: Uint8Array,
): Promise<Uint8Array> {
  const base = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  return new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt: bytes(salt), iterations: 8192 },
      base,
      256,
    ),
  );
}

async function argon2Key(
  password: string,
  salt: Uint8Array,
): Promise<Uint8Array> {
  return await argon2id({
    password,
    salt,
    parallelism: 4,
    iterations: 1,
    memorySize: 64 * 1024,
    hashLength: 32,
    outputType: "binary",
  });
}

async function sioTag0(key: CryptoKey, nonce: Uint8Array): Promise<Uint8Array> {
  const tag = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: ivFor(nonce, 0), tagLength: 128 },
    key,
    new Uint8Array(),
  );
  return new Uint8Array(tag);
}

function adFor(tag0: Uint8Array, final: boolean): Uint8Array<ArrayBuffer> {
  const ad = new Uint8Array(new ArrayBuffer(1 + tag0.length));
  ad[0] = final ? 0x80 : 0x00;
  ad.set(tag0, 1);
  return ad;
}

/**
 * Encrypts `data` as madmin.EncryptData does, using its PBKDF2/AES-GCM variant,
 * which every server accepts. Exported for tests.
 */
export async function madminEncrypt(
  password: string,
  data: Uint8Array,
): Promise<Uint8Array> {
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const nonce = crypto.getRandomValues(new Uint8Array(8));
  const key = await aesKey(await pbkdf2Key(password, salt));
  const tag0 = await sioTag0(key, nonce);
  const parts: Uint8Array[] = [salt, new Uint8Array([PBKDF2_AES_GCM]), nonce];
  const fragments = Math.max(1, Math.ceil(data.length / SIO_BUF));
  for (let i = 0; i < fragments; i++) {
    const chunk = data.subarray(i * SIO_BUF, (i + 1) * SIO_BUF);
    const final = i === fragments - 1;
    parts.push(
      new Uint8Array(
        await crypto.subtle.encrypt(
          {
            name: "AES-GCM",
            iv: ivFor(nonce, i + 1),
            additionalData: adFor(tag0, final),
            tagLength: 128,
          },
          key,
          bytes(chunk),
        ),
      ),
    );
  }
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/** Decrypts madmin.EncryptData output (argon2id or PBKDF2, AES-GCM). Exported for tests. */
export async function madminDecrypt(
  password: string,
  data: Uint8Array,
): Promise<Uint8Array> {
  if (data.length < 41 + GCM_TAG) {
    throw new Error("encrypted admin response is too short");
  }
  const salt = data.subarray(0, 32);
  const id = data[32];
  const nonce = data.subarray(33, 41);
  let raw: Uint8Array;
  if (id === ARGON2ID_AES_GCM) raw = await argon2Key(password, salt);
  else if (id === PBKDF2_AES_GCM) raw = await pbkdf2Key(password, salt);
  else if (id === ARGON2ID_CHACHA20) {
    throw new Error(
      "admin response is encrypted with ChaCha20-Poly1305 (a server without " +
        "AES hardware); this model decrypts AES-GCM only",
    );
  } else throw new Error(`unknown admin encryption algorithm id ${id}`);
  const key = await aesKey(raw);
  const tag0 = await sioTag0(key, nonce);
  const body = data.subarray(41);
  const seg = SIO_BUF + GCM_TAG;
  const out: Uint8Array[] = [];
  let seq = 1;
  for (let off = 0; off < body.length; off += seg, seq++) {
    const chunk = body.subarray(off, off + seg);
    const final = off + seg >= body.length;
    try {
      out.push(
        new Uint8Array(
          await crypto.subtle.decrypt(
            {
              name: "AES-GCM",
              iv: ivFor(nonce, seq),
              additionalData: adFor(tag0, final),
              tagLength: 128,
            },
            key,
            bytes(chunk),
          ),
        ),
      );
    } catch {
      throw new Error(
        "admin response did not decrypt: wrong secret key or damaged data",
      );
    }
  }
  const total = new Uint8Array(out.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of out) {
    total.set(p, o);
    o += p.length;
  }
  return total;
}

// ─────────────────────────── S3 and admin helpers ───────────────────────────

/** An S3 or admin error response, with the code the server gave. */
class SiloError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code: string,
  ) {
    super(message);
  }
}

function errorFrom(what: string, res: HttpResponse): SiloError {
  const text = dec.decode(res.body);
  let code = xmlOne(text, "Code") ?? "";
  let message = xmlOne(text, "Message") ?? "";
  if (!code) {
    try {
      const j = JSON.parse(text) as { Code?: string; Message?: string };
      code = j.Code ?? "";
      message = j.Message ?? "";
    } catch { /* neither XML nor JSON: use the raw text */ }
  }
  const detail = [code, message].filter(Boolean).join(": ") ||
    text.slice(0, 200) || "no body";
  return new SiloError(
    `Silo ${what} failed (HTTP ${res.status}): ${detail}`,
    res.status,
    code,
  );
}

function ok(res: HttpResponse): boolean {
  return res.status >= 200 && res.status < 300;
}

async function s3(
  g: GlobalArgsT,
  method: string,
  bucket: string,
  opts: {
    key?: string;
    query?: Record<string, string>;
    headers?: Record<string, string>;
    body?: Uint8Array;
  } = {},
): Promise<HttpResponse> {
  const path = `/${bucket}${opts.key !== undefined ? `/${opts.key}` : ""}`;
  return await http(g, {
    method,
    path,
    query: opts.query ?? {},
    headers: opts.headers ?? {},
    body: opts.body,
  });
}

async function s3Ok(
  g: GlobalArgsT,
  what: string,
  method: string,
  bucket: string,
  opts: Parameters<typeof s3>[3] = {},
): Promise<HttpResponse> {
  const res = await s3(g, method, bucket, opts);
  if (!ok(res)) throw errorFrom(what, res);
  return res;
}

async function admin(
  g: GlobalArgsT,
  method: string,
  op: string,
  opts: {
    query?: Record<string, string>;
    json?: unknown;
    encrypt?: boolean;
    decrypt?: boolean;
  } = {},
): Promise<unknown> {
  let body: Uint8Array | undefined;
  const headers: Record<string, string> = {};
  if (opts.json !== undefined) {
    const plain = enc.encode(JSON.stringify(opts.json));
    body = opts.encrypt
      ? await madminEncrypt((await credentials(g)).secretKey, plain)
      : plain;
    headers["content-type"] = opts.encrypt
      ? "application/octet-stream"
      : "application/json";
  }
  const res = await http(g, {
    method,
    path: `/minio/admin/v3/${op}`,
    query: opts.query ?? {},
    headers,
    body,
  });
  if (!ok(res)) throw errorFrom(op, res);
  if (res.body.length === 0) return undefined;
  const raw = opts.decrypt
    ? await madminDecrypt((await credentials(g)).secretKey, res.body)
    : res.body;
  const text = dec.decode(raw);
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

async function md5Base64(data: Uint8Array): Promise<string> {
  const h = await md5(data);
  const b = new Uint8Array(h.match(/../g)!.map((x) => parseInt(x, 16)));
  return btoa(String.fromCharCode(...b));
}

// ─────────────────────────── XML ───────────────────────────

// S3 configuration documents are flat and small; these read the few tags the
// model needs without a parser. Namespaced tags are not used by Silo.
function xmlAll(text: string, tag: string): string[] {
  const re = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`, "g");
  return Array.from(text.matchAll(re), (m) => m[1]);
}

function xmlOne(text: string, tag: string): string | undefined {
  const v = xmlAll(text, tag)[0];
  return v === undefined ? undefined : xmlUnescape(v);
}

function xmlUnescape(s: string): string {
  return s.replaceAll("&lt;", "<").replaceAll("&gt;", ">")
    .replaceAll("&quot;", '"').replaceAll("&apos;", "'").replaceAll(
      "&amp;",
      "&",
    );
}

function xmlEscape(s: string): string {
  return s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(
    ">",
    "&gt;",
  ).replaceAll('"', "&quot;");
}

function num(v: string | undefined): number | undefined {
  if (v === undefined) return undefined;
  const n = Number(v);
  return Number.isFinite(n) ? n : undefined;
}

type LifecycleRuleT = z.infer<typeof LifecycleRule>;

/** Builds a lifecycle configuration document. Exported for tests. */
export function lifecycleXml(rules: Json[]): string {
  const parsed = rules.map((r) => LifecycleRule.parse(r));
  const body = parsed.map((r) => {
    const parts = [
      `<ID>${xmlEscape(r.id)}</ID>`,
      `<Status>${r.enabled ? "Enabled" : "Disabled"}</Status>`,
      `<Filter><Prefix>${xmlEscape(r.prefix ?? "")}</Prefix></Filter>`,
    ];
    if (r.expirationDays !== undefined || r.expiredObjectDeleteMarker) {
      parts.push(
        "<Expiration>" +
          (r.expirationDays !== undefined
            ? `<Days>${r.expirationDays}</Days>`
            : "") +
          (r.expiredObjectDeleteMarker
            ? "<ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker>"
            : "") +
          "</Expiration>",
      );
    }
    if (r.noncurrentVersionExpirationDays !== undefined) {
      parts.push(
        `<NoncurrentVersionExpiration><NoncurrentDays>${r.noncurrentVersionExpirationDays}</NoncurrentDays></NoncurrentVersionExpiration>`,
      );
    }
    return `<Rule>${parts.join("")}</Rule>`;
  }).join("");
  return `<LifecycleConfiguration>${body}</LifecycleConfiguration>`;
}

/** Reads a lifecycle configuration document. Exported for tests. */
export function parseLifecycle(text: string): Json[] {
  return xmlAll(text, "Rule").map((r): LifecycleRuleT => {
    const exp = xmlAll(r, "Expiration")[0];
    const nc = xmlAll(r, "NoncurrentVersionExpiration")[0];
    return {
      id: xmlOne(r, "ID") ?? "",
      enabled: xmlOne(r, "Status") === "Enabled",
      prefix: xmlOne(r, "Prefix") || undefined,
      expirationDays: exp ? num(xmlOne(exp, "Days")) : undefined,
      noncurrentVersionExpirationDays: nc
        ? num(xmlOne(nc, "NoncurrentDays"))
        : undefined,
      expiredObjectDeleteMarker: exp
        ? xmlOne(exp, "ExpiredObjectDeleteMarker") === "true" || undefined
        : undefined,
    };
  });
}

// ─────────────────────────── shaping ───────────────────────────

type Ctx = MethodContext<GlobalArgsT>;

function logInfo(
  context: Pick<Ctx, "logger">,
  message: string,
  props?: Record<string, unknown>,
): void {
  context.logger?.info?.(message, props ?? {});
}

function asObj(v: unknown): Record<string, unknown> {
  return v && typeof v === "object" ? v as Record<string, unknown> : {};
}
function asArr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}
function asNum(v: unknown): number | undefined {
  const n = typeof v === "number" ? v : typeof v === "string" ? Number(v) : NaN;
  return Number.isFinite(n) ? n : undefined;
}

/** A sub-resource read that answers 404 when the setting is absent. */
async function optional(
  g: GlobalArgsT,
  bucket: string,
  sub: string,
): Promise<string | undefined> {
  const res = await s3(g, "GET", bucket, { query: { [sub]: "" } });
  if (res.status === 404) {
    const e = errorFrom(sub, res);
    if (e.code === "NoSuchBucket") throw e;
    return undefined;
  }
  if (!ok(res)) throw errorFrom(`${bucket}?${sub}`, res);
  return dec.decode(res.body);
}

async function bucketExists(g: GlobalArgsT, bucket: string): Promise<boolean> {
  const res = await s3(g, "HEAD", bucket);
  if (res.status === 404) return false;
  if (!ok(res)) throw errorFrom(`HEAD ${bucket}`, res);
  return true;
}

async function usageByBucket(
  g: GlobalArgsT,
): Promise<Record<string, { size?: number; objects?: number }>> {
  const raw = asObj(await admin(g, "GET", "datausageinfo"));
  const out: Record<string, { size?: number; objects?: number }> = {};
  for (const [name, v] of Object.entries(asObj(raw.bucketsUsageInfo))) {
    const o = asObj(v);
    out[name] = { size: asNum(o.size), objects: asNum(o.objectsCount) };
  }
  return out;
}

async function readBucket(
  g: GlobalArgsT,
  name: string,
  created: string | undefined,
  usage: { size?: number; objects?: number } | undefined,
  ts: string,
): Promise<z.infer<typeof BucketInfo>> {
  const versioningXml = await optional(g, name, "versioning");
  const status = versioningXml ? xmlOne(versioningXml, "Status") : undefined;
  const lockXml = await optional(g, name, "object-lock");
  const lifecycleXmlText = await optional(g, name, "lifecycle");
  const replXml = await optional(g, name, "replication");
  const tagXml = await optional(g, name, "tagging");
  const quota = asObj(
    await admin(g, "GET", "get-bucket-quota", { query: { bucket: name } }),
  );
  const quotaBytes = asNum(quota.size) || asNum(quota.quota) || null;
  return {
    name,
    created,
    versioning: status === "Enabled" || status === "Suspended"
      ? status
      : "Unversioned",
    objectLock: {
      enabled: lockXml
        ? xmlOne(lockXml, "ObjectLockEnabled") === "Enabled"
        : false,
      defaultMode: lockXml ? xmlOne(lockXml, "Mode") : undefined,
      defaultDays: lockXml ? num(xmlOne(lockXml, "Days")) : undefined,
      defaultYears: lockXml ? num(xmlOne(lockXml, "Years")) : undefined,
    },
    lifecycleRules: lifecycleXmlText
      ? parseLifecycle(lifecycleXmlText) as LifecycleRuleT[]
      : [],
    replication: {
      configured: replXml !== undefined && xmlAll(replXml, "Rule").length > 0,
      destinations: replXml
        ? xmlAll(replXml, "Destination").map((d) => xmlOne(d, "Bucket") ?? "")
        : [],
    },
    quotaBytes,
    tags: tagXml ? parseTags(tagXml) : {},
    sizeBytes: usage?.size,
    objects: usage?.objects,
    action: "observed",
    timestamp: ts,
  };
}

/** Reads a Tagging document into key → value. */
export function parseTags(xml: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const t of xmlAll(xml, "Tag")) {
    const key = xmlOne(t, "Key");
    if (key !== undefined) out[key] = xmlOne(t, "Value") ?? "";
  }
  return out;
}

/** Builds a Tagging document; keys are sorted so the body is stable. */
export function tagsXml(tags: Record<string, string>): string {
  const body = Object.keys(tags).sort().map((k) =>
    `<Tag><Key>${xmlEscape(k)}</Key><Value>${xmlEscape(tags[k])}</Value></Tag>`
  ).join("");
  return `<Tagging><TagSet>${body}</TagSet></Tagging>`;
}

async function listBucketNames(
  g: GlobalArgsT,
): Promise<Array<{ name: string; created?: string }>> {
  const res = await http(g, {
    method: "GET",
    path: "/",
    query: {},
    headers: {},
  });
  if (!ok(res)) throw errorFrom("ListBuckets", res);
  return xmlAll(dec.decode(res.body), "Bucket").map((b) => ({
    name: xmlOne(b, "Name") ?? "",
    created: xmlOne(b, "CreationDate"),
  })).filter((b) => b.name);
}

async function listUsers(g: GlobalArgsT): Promise<Record<string, unknown>> {
  return asObj(await admin(g, "GET", "list-users", { decrypt: true }));
}

function splitPolicies(v: unknown): string[] {
  return typeof v === "string" && v ? v.split(",").map((s) => s.trim()) : [];
}

function randomSecret(length: number): string {
  const alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const out: string[] = [];
  // 248 is the largest multiple of 62 below 256, so the draw is unbiased.
  while (out.length < length) {
    for (const b of crypto.getRandomValues(new Uint8Array(length * 2))) {
      if (b < 248 && out.length < length) out.push(alphabet[b % 62]);
    }
  }
  return out.join("");
}

/** What one {@link purgePrefix} pass listed, deleted and failed to delete. */
interface PurgeOutcome {
  listed: number;
  deleted: number;
  /** `key@versionId: HTTP status code` for each delete the server refused. */
  failures: string[];
}

/**
 * Deletes every version and delete marker under `prefix` on the first page of
 * ListObjectVersions (up to 1000 entries). Keeps the status and error code of
 * each delete that fails, so a caller can say why cleanup did not finish.
 */
async function purgePrefix(
  g: GlobalArgsT,
  bucket: string,
  prefix: string,
  bypassGovernance: boolean,
): Promise<PurgeOutcome> {
  const res = await s3Ok(g, "ListObjectVersions", "GET", bucket, {
    query: { versions: "", prefix },
  });
  const text = dec.decode(res.body);
  const entries = [...xmlAll(text, "Version"), ...xmlAll(text, "DeleteMarker")];
  const out: PurgeOutcome = {
    listed: entries.length,
    deleted: 0,
    failures: [],
  };
  for (const e of entries) {
    const key = xmlOne(e, "Key");
    const versionId = xmlOne(e, "VersionId") ?? "null";
    if (!key) continue;
    const del = await s3(g, "DELETE", bucket, {
      key,
      query: { versionId },
      headers: bypassGovernance
        ? { "x-amz-bypass-governance-retention": "true" }
        : {},
    });
    if (ok(del)) out.deleted++;
    else {
      const err = errorFrom("delete", del);
      out.failures.push(
        `${key}@${versionId}: HTTP ${del.status}${
          err.code ? ` ${err.code}` : ""
        }`,
      );
    }
  }
  return out;
}

/** Purges one probe's scratch key and returns whether it is gone, with notes. */
async function cleanUpScratch(
  context: Pick<Ctx, "logger">,
  g: GlobalArgsT,
  bucket: string,
  key: string,
  bypassGovernance: boolean,
): Promise<{ cleanedUp: boolean; notes?: string[] }> {
  try {
    const r = await purgePrefix(g, bucket, key, bypassGovernance);
    if (r.failures.length === 0) return { cleanedUp: true };
    context.logger?.warn?.(
      "Probe cleanup left {count} version(s) under {key}: {failures}",
      { count: r.failures.length, key, failures: r.failures },
    );
    return { cleanedUp: false, notes: r.failures };
  } catch (e) {
    const note = `cleanup of ${key} failed: ${(e as Error).message}`;
    context.logger?.warn?.("Probe cleanup failed: {note}", { note });
    return { cleanedUp: false, notes: [note] };
  }
}

/** The bucket's default retention mode, or undefined when it has none. */
async function defaultRetentionMode(
  g: GlobalArgsT,
  bucket: string,
): Promise<string | undefined> {
  const lock = await optional(g, bucket, "object-lock");
  if (!lock) return undefined;
  const rule = xmlAll(lock, "DefaultRetention")[0];
  return rule ? xmlOne(rule, "Mode") : undefined;
}

/**
 * Refuses to run a probe that cleans up without a governance bypass on a
 * bucket whose default retention would lock its scratch objects in place.
 */
async function refuseDefaultRetention(
  g: GlobalArgsT,
  bucket: string,
  probe: string,
): Promise<void> {
  const mode = await defaultRetentionMode(g, bucket);
  if (mode) {
    throw new Error(
      `bucket ${bucket} has ${mode} default retention, so the scratch ` +
        `objects ${probe} writes could not be deleted afterwards; run it ` +
        "against a bucket without default retention",
    );
  }
}

function shapeTarget(
  v: unknown,
  action: z.infer<typeof Action>,
  ts: string,
): z.infer<typeof RemoteTarget> {
  const t = asObj(v);
  return {
    arn: String(t.arn ?? ""),
    sourceBucket: String(t.sourcebucket ?? ""),
    endpoint: String(t.endpoint ?? ""),
    secure: t.secure === true,
    targetBucket: String(t.targetbucket ?? ""),
    accessKey: typeof asObj(t.credentials).accessKey === "string"
      ? String(asObj(t.credentials).accessKey)
      : undefined,
    online: typeof t.isOnline === "boolean" ? t.isOnline : undefined,
    action,
    timestamp: ts,
  };
}

async function listTargets(g: GlobalArgsT, bucket: string): Promise<unknown[]> {
  return asArr(
    await admin(g, "GET", "list-remote-targets", {
      query: { bucket, type: "replication" },
    }),
  );
}

/** Builds a replication configuration document. Exported for tests. */
export function replicationXml(rules: Json[]): string {
  const parsed = rules.map((r) => ReplicationRule.parse(r));
  const st = (b: boolean) => `<Status>${b ? "Enabled" : "Disabled"}</Status>`;
  // Silo takes the target from each rule's Destination; Role may be empty.
  return "<ReplicationConfiguration><Role></Role>" +
    parsed.map((r) =>
      `<Rule><ID>${xmlEscape(r.id)}</ID><Status>Enabled</Status>` +
      `<Priority>${r.priority}</Priority>` +
      `<DeleteMarkerReplication>${
        st(r.deleteMarkerReplication)
      }</DeleteMarkerReplication>` +
      `<DeleteReplication>${st(r.deleteReplication)}</DeleteReplication>` +
      `<Filter><Prefix>${xmlEscape(r.prefix ?? "")}</Prefix></Filter>` +
      `<Destination><Bucket>${xmlEscape(r.targetArn)}</Bucket></Destination>` +
      `<ExistingObjectReplication>${
        st(r.existingObjects)
      }</ExistingObjectReplication>` +
      "</Rule>"
    ).join("") + "</ReplicationConfiguration>";
}

// ─────────────────────────── arguments ───────────────────────────

const Empty = z.object({});
const BucketName = z.string().min(3).max(63).regex(
  /^[a-z0-9][a-z0-9.-]*[a-z0-9]$/,
  "bucket names are lowercase letters, digits, dots and hyphens",
);
const BucketArgs = z.object({ name: BucketName });
const BucketCreateArgs = z.object({
  name: BucketName,
  objectLock: z.boolean().default(false).describe(
    "Create with object lock enabled. It can only be set at creation, and it " +
      "turns versioning on for good.",
  ),
  versioning: z.boolean().default(false).describe("Turn versioning on"),
});
const VersioningArgs = z.object({
  name: BucketName,
  status: z.enum(["Enabled", "Suspended"]),
});
// S3's limits for bucket tags: 50 tags, keys up to 128 and values up to 256
// characters.
const TagsArgs = z.object({
  name: BucketName,
  tags: z.record(z.string().min(1).max(128), z.string().max(256)).refine(
    (t) => Object.keys(t).length <= 50,
    "at most 50 tags",
  ).describe("The whole tag set; an empty object removes every tag"),
});
const ObjectLockArgs = z.object({
  name: BucketName,
  mode: z.enum(["GOVERNANCE", "COMPLIANCE"]),
  days: z.number().int().positive(),
  allowCompliance: z.boolean().default(false).describe(
    "COMPLIANCE retention cannot be shortened or bypassed, even by root, so " +
      "it is refused unless this is true",
  ),
});
const LifecycleArgs = z.object({
  name: BucketName,
  rules: z.array(LifecycleRule).describe(
    "The whole configuration; an empty list removes it",
  ),
});
const QuotaArgs = z.object({
  name: BucketName,
  bytes: z.number().int().min(0).describe("Hard quota in bytes; 0 removes it"),
});
const PolicyNameArgs = z.object({ name: z.string().min(1) });
const PolicySetArgs = z.object({
  name: z.string().min(1),
  document: z.record(z.string(), z.unknown()).describe(
    "IAM policy document: { Version, Statement: [...] }",
  ),
});
const UserArgs = z.object({
  user: z.string().min(3).describe("The user's access key, which is its name"),
});
const UserCreateArgs = z.object({
  user: z.string().min(3).max(128).regex(/^[A-Za-z0-9._@-]+$/),
  policies: z.array(z.string()).default([]).describe(
    "Canned policies to attach after creating the user",
  ),
});
const AttachArgs = z.object({
  user: z.string().min(3),
  policies: z.array(z.string()).min(1),
});
const UserStatusArgs = z.object({
  user: z.string().min(3),
  status: z.enum(["enabled", "disabled"]),
});
const ProbeArgs = z.object({ bucket: BucketName });
const PROBE_ROOT = ".swamp-probe/";
const ProbePrefix = z.string().startsWith(PROBE_ROOT).describe(
  "A prefix under .swamp-probe/, as a replication probe recorded it",
);
const ReplicationWriteArgs = z.object({
  bucket: BucketName,
  count: z.number().int().min(1).max(1000).default(20),
});
const ReplicationCheckArgs = z.object({
  bucket: BucketName,
  prefix: ProbePrefix,
});
const InventoryArgs = z.object({
  bucket: BucketName,
  prefix: z.string().default(""),
  read: z.boolean().default(false).describe(
    "GET every object and check its length, which makes the server verify " +
      "its checksums; reads the whole bucket",
  ),
  readTimeoutMs: z.number().int().positive().default(60000).describe(
    "Time allowed to read one object, plus one second per MiB of its listed " +
      "size. An object that takes longer is recorded as a read failure.",
  ),
});
const PurgeArgs = z.object({
  bucket: BucketName,
  prefix: ProbePrefix,
  bypassGovernance: z.boolean().default(false),
});
const RemoteTargetSetArgs = z.object({
  bucket: BucketName.describe("Source bucket on this server"),
  endpoint: z.string().regex(/^[^/:]+(:\d+)?$/).describe(
    "Target server as host:port, no scheme, e.g. silo.example.com:9000",
  ),
  secure: z.boolean().describe("true for HTTPS to the target"),
  targetBucket: BucketName,
  targetAccessKey: z.string().meta({ sensitive: true }).describe(
    "A user on the target allowed to replicate into targetBucket. Supply via vault.",
  ),
  targetSecretKey: z.string().meta({ sensitive: true }).describe(
    "That user's secret. Supply via vault.",
  ),
});
const RemoteTargetDeleteArgs = z.object({
  bucket: BucketName,
  arn: z.string().min(1),
});
const ReplicationRule = z.object({
  id: z.string().min(1),
  targetArn: z.string().min(1).describe(
    "From remote_target_set or remote_target_list",
  ),
  priority: z.number().int().min(1).default(1),
  prefix: z.string().optional(),
  deleteMarkerReplication: z.boolean().default(false).describe(
    "Copy delete markers to the target",
  ),
  deleteReplication: z.boolean().default(false).describe(
    "Copy permanent deletes of versions to the target",
  ),
  existingObjects: z.boolean().default(true).describe(
    "Also copy objects that existed before the rule",
  ),
});
const ReplicationSetArgs = z.object({
  name: BucketName,
  rules: z.array(ReplicationRule).describe(
    "The whole configuration; an empty list removes it",
  ),
});

// ─────────────────────────── user policy changes ───────────────────────────

/** Attaches the policies a user lacks, or detaches those it has; idempotent. */
async function changePolicies(
  context: Pick<Ctx, "globalArgs" | "logger" | "writeResource">,
  a: { user: string; policies: string[] },
  op: "attach" | "detach",
): Promise<{ dataHandles: DataHandle[] }> {
  const g = context.globalArgs;
  const users = await listUsers(g);
  if (!(a.user in users)) throw new Error(`user ${a.user} does not exist`);
  const u = asObj(users[a.user]);
  const current = splitPolicies(u.policyName);
  const wanted = [...new Set(a.policies)];
  const changed = op === "attach"
    ? wanted.filter((p) => !current.includes(p))
    : wanted.filter((p) => current.includes(p));
  if (changed.length) {
    await admin(g, "POST", `idp/builtin/policy/${op}`, {
      json: { policies: changed, user: a.user },
      encrypt: true,
      decrypt: true,
    });
  }
  const after = op === "attach"
    ? [...current, ...changed]
    : current.filter((p) => !changed.includes(p));
  const action = changed.length
    ? (op === "attach" ? "attached" : "detached")
    : "unchanged";
  logInfo(context, "User {accessKey} policies {action}: {changed}", {
    accessKey: a.user,
    action,
    changed,
  });
  const handle = await context.writeResource(
    "user-change",
    dataName("user-change", a.user),
    {
      accessKey: a.user,
      status: String(u.status ?? "") || undefined,
      policies: after,
      changed,
      action,
      timestamp: new Date().toISOString(),
    },
  );
  return { dataHandles: [handle] };
}

// ─────────────────────────── model ───────────────────────────

/** The `@thomas/silo` model definition. */
export const model = {
  type: "@thomas/silo",
  version: "2026.12.07.1",
  globalArguments: GlobalArgs,
  checks: {
    "reachable": {
      description:
        "Verify the admin API answers with these credentials (GET /minio/admin/v3/info)",
      labels: ["live"],
      execute: async (context: Pick<Ctx, "globalArgs">) => {
        const parsed = GlobalArgs.safeParse(context.globalArgs);
        if (!parsed.success) {
          return { pass: false, errors: [z.prettifyError(parsed.error)] };
        }
        const g = parsed.data;
        try {
          await admin(g, "GET", "info");
          return { pass: true };
        } catch (e) {
          return {
            pass: false,
            errors: [
              `Cannot reach the Silo admin API at ${g.endpoint}: ${
                (e as Error).message
              }`,
            ],
          };
        }
      },
    },
  },
  resources: {
    "server": {
      description: "Server and drive state, and totals",
      schema: ServerInfo,
      lifetime: "1h",
      garbageCollection: 5,
    },
    "bucket": {
      // Finite: a delete cannot supersede this record without a made-up
      // shape, so a bucket that is gone ages out unless a listing sees it.
      description:
        "A bucket with its versioning, object lock, lifecycle, replication, quota and usage",
      schema: BucketInfo,
      lifetime: "30d",
      garbageCollection: 10,
    },
    "bucket-result": {
      description: "Result of a bucket create, setting change or delete",
      schema: BucketResult,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    "policy": {
      description: "A canned policy and its document",
      schema: PolicyInfo,
      lifetime: "30d",
      garbageCollection: 10,
    },
    "policy-result": {
      description: "Result of a policy set or delete",
      schema: PolicyResult,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    "user": {
      description: "A built-in user, its status and attached policies",
      schema: UserInfo,
      lifetime: "30d",
      garbageCollection: 10,
    },
    "user-result": {
      description:
        "A minted user secret, from user_create or user_rotate_secret (sensitive, vaulted)",
      schema: UserResult,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    "user-change": {
      description:
        "Result of a user delete, status change or policy attach or detach",
      schema: UserChange,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    "remote-target": {
      description: "A replication target of a bucket (credentials omitted)",
      schema: RemoteTarget,
      lifetime: "30d",
      garbageCollection: 10,
    },
    "inventory": {
      description:
        "A bucket's current objects: count, bytes, a digest to compare, and read failures",
      schema: Inventory,
      lifetime: "30d",
      garbageCollection: 10,
    },
    "probe": {
      description: "Outcome of a probe: each step, what was expected and got",
      schema: ProbeResult,
      lifetime: "infinite",
      garbageCollection: 10,
    },
  },
  methods: {
    // ───────────── read ─────────────
    server_info: {
      description: "Read server mode, drives and totals. Read-only.",
      arguments: Empty,
      execute: async (_a, context): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        const raw = asObj(await admin(g, "GET", "info"));
        const handle = await context.writeResource("server", "server", {
          mode: String(raw.mode ?? "unknown"),
          region: typeof raw.region === "string" ? raw.region : undefined,
          servers: asArr(raw.servers).map(asObj).map((s) => ({
            endpoint: String(s.endpoint ?? ""),
            state: String(s.state ?? ""),
            version: typeof s.version === "string" ? s.version : undefined,
            uptimeSeconds: asNum(s.uptime),
            drives: asArr(s.drives).map(asObj).map((d) => ({
              endpoint: String(d.endpoint ?? ""),
              state: String(d.state ?? ""),
              totalBytes: asNum(d.totalspace),
              usedBytes: asNum(d.usedspace),
              availableBytes: asNum(d.availspace),
            })),
          })),
          bucketCount: asNum(asObj(raw.buckets).count),
          objectCount: asNum(asObj(raw.objects).count),
          usageBytes: asNum(asObj(raw.usage).size),
          timestamp: new Date().toISOString(),
        });
        logInfo(context, "Read server info: mode {mode}, {servers} server(s)", {
          mode: String(raw.mode ?? "unknown"),
          servers: asArr(raw.servers).length,
        });
        return { dataHandles: [handle] };
      },
    },

    bucket_list: {
      description:
        "List buckets with their settings and usage (factory: one `bucket` per bucket). Read-only.",
      arguments: Empty,
      execute: async (_a, context): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        const ts = new Date().toISOString();
        const usage = await usageByBucket(g);
        const handles: DataHandle[] = [];
        for (const b of await listBucketNames(g)) {
          handles.push(
            await context.writeResource(
              "bucket",
              dataName("bucket", b.name),
              await readBucket(g, b.name, b.created, usage[b.name], ts),
            ),
          );
        }
        logInfo(context, "Listed {count} buckets", { count: handles.length });
        return { dataHandles: handles };
      },
    },

    bucket_get: {
      description: "Read one bucket's settings and usage. Read-only.",
      arguments: BucketArgs,
      execute: async (rawArgs, context) => {
        const a = BucketArgs.parse(rawArgs);
        const g = context.globalArgs;
        const listed = (await listBucketNames(g)).find((b) =>
          b.name === a.name
        );
        if (!listed) throw new Error(`bucket ${a.name} does not exist`);
        const usage = await usageByBucket(g);
        const handle = await context.writeResource(
          "bucket",
          dataName("bucket", a.name),
          await readBucket(
            g,
            a.name,
            listed.created,
            usage[a.name],
            new Date().toISOString(),
          ),
        );
        logInfo(context, "Read bucket {name}", { name: a.name });
        return { dataHandles: [handle] };
      },
    },

    // ───────────── objects ─────────────
    object_inventory: {
      description:
        "Summarise a bucket's current objects under a prefix: count, total bytes " +
        "and a digest of keys, sizes and ETags, for comparing two deployments " +
        "such as a restore and the live one. Equal digests mean equal keys, " +
        "sizes and ETags; ETags differ with upload part size and server-side " +
        "encryption, so a mismatch can be false. With `read`, stream every " +
        "object back and record each that does not read in full (HTTP error, " +
        "short read, dropped connection or timeout) without stopping. Throws " +
        "only when the listing fails. Read-only.",
      arguments: InventoryArgs,
      execute: async (rawArgs, context) => {
        const a = InventoryArgs.parse(rawArgs);
        const g = context.globalArgs;
        const lines: string[] = [];
        const listed: Array<{ key: string; size: number }> = [];
        let totalBytes = 0;
        let token: string | undefined;
        do {
          const res = await s3Ok(g, "ListObjectsV2", "GET", a.bucket, {
            query: {
              "list-type": "2",
              prefix: a.prefix,
              ...(token ? { "continuation-token": token } : {}),
            },
          });
          const text = dec.decode(res.body);
          for (const c of xmlAll(text, "Contents")) {
            const key = xmlOne(c, "Key");
            if (key === undefined) continue;
            const size = Number(xmlOne(c, "Size") ?? "0");
            lines.push(`${key}\t${size}\t${xmlOne(c, "ETag") ?? ""}`);
            listed.push({ key, size });
            totalBytes += size;
          }
          token = undefined;
          if (xmlOne(text, "IsTruncated") === "true") {
            token = xmlOne(text, "NextContinuationToken");
            if (!token) {
              throw new Error(
                `ListObjectsV2 on ${a.bucket} said the listing is truncated ` +
                  "but gave no continuation token; the inventory would be " +
                  "incomplete",
              );
            }
          }
        } while (token);
        lines.sort();
        const digest = await sha256Hex(enc.encode(lines.join("\n")));
        const readFailures: string[] = [];
        let objectsRead = 0;
        if (a.read) {
          for (const { key, size } of listed) {
            const timeoutMs = a.readTimeoutMs +
              Math.ceil(size / 1048576) * 1000;
            try {
              const got = await http(g, {
                method: "GET",
                path: `/${a.bucket}/${key}`,
                query: {},
                headers: {},
                timeoutMs,
                countBodyOnly: true,
              });
              const n = got.bodyBytes ?? got.body.length;
              if (!ok(got)) readFailures.push(`${key}: HTTP ${got.status}`);
              else if (n !== size) {
                readFailures.push(`${key}: read ${n} of ${size} bytes`);
              } else objectsRead++;
            } catch (e) {
              readFailures.push(`${key}: ${(e as Error).message}`);
            }
          }
        }
        logInfo(
          context,
          "Bucket {bucket}: {objects} objects, {bytes} bytes, {objectsRead} read, {failures} read failures",
          {
            bucket: a.bucket,
            objects: listed.length,
            bytes: totalBytes,
            objectsRead,
            failures: readFailures.length,
          },
        );
        const handle = await context.writeResource(
          "inventory",
          dataName(
            "inventory",
            a.prefix ? `${a.bucket}/${a.prefix}` : a.bucket,
          ),
          {
            bucket: a.bucket,
            prefix: a.prefix,
            objects: listed.length,
            totalBytes,
            digest,
            read: a.read,
            objectsRead,
            readFailures,
            passed: a.read
              ? readFailures.length === 0 && objectsRead === listed.length
              : null,
            timestamp: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    // ───────────── buckets ─────────────
    bucket_create: {
      description:
        "Create a bucket, optionally with object lock or versioning. An existing " +
        "bucket is `unchanged`, or `updated` when this turns its versioning on. " +
        "An existing bucket without object lock that was asked for is an error, " +
        "because object lock can only be set at creation.",
      arguments: BucketCreateArgs,
      execute: async (rawArgs, context) => {
        const a = BucketCreateArgs.parse(rawArgs);
        const g = context.globalArgs;
        const ts = new Date().toISOString();
        let action: "created" | "unchanged" | "updated" = "created";
        let enableVersioning = a.versioning && !a.objectLock;
        if (await bucketExists(g, a.name)) {
          if (a.objectLock) {
            const lock = await optional(g, a.name, "object-lock");
            if (!lock || xmlOne(lock, "ObjectLockEnabled") !== "Enabled") {
              throw new Error(
                `bucket ${a.name} exists without object lock, which can only be ` +
                  "enabled when a bucket is created",
              );
            }
          }
          action = "unchanged";
          if (enableVersioning) {
            const v = await optional(g, a.name, "versioning");
            if (v && xmlOne(v, "Status") === "Enabled") {
              enableVersioning = false;
            } else action = "updated";
          }
        } else {
          await s3Ok(g, `create bucket ${a.name}`, "PUT", a.name, {
            headers: a.objectLock
              ? { "x-amz-bucket-object-lock-enabled": "true" }
              : {},
          });
        }
        if (enableVersioning) {
          const body = enc.encode(
            "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
          );
          await s3Ok(g, "PutBucketVersioning", "PUT", a.name, {
            query: { versioning: "" },
            body,
          });
        }
        logInfo(context, "Bucket {name} {action}", { name: a.name, action });
        const handle = await context.writeResource(
          "bucket-result",
          dataName("bucket-result", a.name),
          {
            name: a.name,
            detail: a.objectLock ? "object lock" : undefined,
            action,
            timestamp: ts,
          },
        );
        return { dataHandles: [handle] };
      },
    },

    bucket_versioning_set: {
      description:
        "Enable or suspend versioning. A bucket cannot go back to unversioned.",
      arguments: VersioningArgs,
      execute: async (rawArgs, context) => {
        const a = VersioningArgs.parse(rawArgs);
        const g = context.globalArgs;
        const body = enc.encode(
          `<VersioningConfiguration><Status>${a.status}</Status></VersioningConfiguration>`,
        );
        await s3Ok(g, "PutBucketVersioning", "PUT", a.name, {
          query: { versioning: "" },
          body,
        });
        logInfo(context, "Bucket {name} versioning {status}", {
          name: a.name,
          status: a.status,
        });
        const handle = await context.writeResource(
          "bucket-result",
          dataName("bucket-result", a.name),
          {
            name: a.name,
            detail: `versioning ${a.status}`,
            action: "updated",
            timestamp: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    bucket_object_lock_set: {
      description:
        "Set a bucket's default retention for new object versions. The bucket " +
        "must have been created with object lock. COMPLIANCE is refused unless " +
        "allowCompliance is true.",
      arguments: ObjectLockArgs,
      execute: async (rawArgs, context) => {
        const a = ObjectLockArgs.parse(rawArgs);
        if (a.mode === "COMPLIANCE" && !a.allowCompliance) {
          throw new Error(
            "COMPLIANCE retention cannot be removed before it ends, even by root; " +
              "pass allowCompliance: true to set it",
          );
        }
        const g = context.globalArgs;
        const body = enc.encode(
          "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>" +
            `<Rule><DefaultRetention><Mode>${a.mode}</Mode><Days>${a.days}</Days>` +
            "</DefaultRetention></Rule></ObjectLockConfiguration>",
        );
        await s3Ok(g, "PutObjectLockConfiguration", "PUT", a.name, {
          query: { "object-lock": "" },
          headers: { "content-md5": await md5Base64(body) },
          body,
        });
        logInfo(context, "Bucket {name} default retention {mode} {days}d", {
          name: a.name,
          mode: a.mode,
          days: a.days,
        });
        const handle = await context.writeResource(
          "bucket-result",
          dataName("bucket-result", a.name),
          {
            name: a.name,
            detail: `default retention ${a.mode} ${a.days}d`,
            action: "updated",
            timestamp: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    bucket_lifecycle_set: {
      description:
        "Replace a bucket's lifecycle rules (expiry, noncurrent-version expiry, " +
        "orphaned delete markers). An empty list removes the configuration. " +
        "Silo has no per-bucket incomplete-upload rule; it removes uploads " +
        "older than its api stale_uploads_expiry (24h by default) everywhere.",
      arguments: LifecycleArgs,
      execute: async (rawArgs, context) => {
        const a = LifecycleArgs.parse(rawArgs);
        const g = context.globalArgs;
        if (a.rules.length === 0) {
          await s3Ok(g, "DeleteBucketLifecycle", "DELETE", a.name, {
            query: { lifecycle: "" },
          });
        } else {
          const body = enc.encode(lifecycleXml(a.rules));
          await s3Ok(g, "PutBucketLifecycle", "PUT", a.name, {
            query: { lifecycle: "" },
            headers: { "content-md5": await md5Base64(body) },
            body,
          });
        }
        logInfo(context, "Bucket {name} lifecycle set to {count} rule(s)", {
          name: a.name,
          count: a.rules.length,
        });
        const handle = await context.writeResource(
          "bucket-result",
          dataName("bucket-result", a.name),
          {
            name: a.name,
            detail: `${a.rules.length} lifecycle rule(s)`,
            action: a.rules.length ? "updated" : "deleted",
            timestamp: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    bucket_quota_set: {
      description: "Set a hard quota on a bucket; 0 removes it.",
      arguments: QuotaArgs,
      execute: async (rawArgs, context) => {
        const a = QuotaArgs.parse(rawArgs);
        const g = context.globalArgs;
        await admin(g, "PUT", "set-bucket-quota", {
          query: { bucket: a.name },
          json: { quota: a.bytes, size: a.bytes, quotatype: "hard" },
        });
        logInfo(context, "Bucket {name} quota set to {bytes} bytes", {
          name: a.name,
          bytes: a.bytes,
        });
        const handle = await context.writeResource(
          "bucket-result",
          dataName("bucket-result", a.name),
          {
            name: a.name,
            detail: a.bytes ? `quota ${a.bytes} bytes` : "quota removed",
            action: "updated",
            timestamp: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    bucket_tags_set: {
      description:
        "Replace a bucket's tags with the given set; an empty set removes them.",
      arguments: TagsArgs,
      execute: async (rawArgs, context) => {
        const a = TagsArgs.parse(rawArgs);
        const g = context.globalArgs;
        const keys = Object.keys(a.tags);
        if (keys.length === 0) {
          await s3Ok(g, "DeleteBucketTagging", "DELETE", a.name, {
            query: { tagging: "" },
          });
        } else {
          const body = enc.encode(tagsXml(a.tags));
          await s3Ok(g, "PutBucketTagging", "PUT", a.name, {
            query: { tagging: "" },
            headers: { "content-md5": await md5Base64(body) },
            body,
          });
        }
        logInfo(context, "Bucket {name} tags set: {count}", {
          name: a.name,
          count: keys.length,
        });
        const handle = await context.writeResource(
          "bucket-result",
          dataName("bucket-result", a.name),
          {
            name: a.name,
            detail: keys.length
              ? `tags ${keys.sort().map((k) => `${k}=${a.tags[k]}`).join(", ")}`
              : "tags removed",
            action: "updated",
            timestamp: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    bucket_delete: {
      description:
        "Delete a bucket. Verifies it holds no object version or delete marker " +
        "first, and refuses otherwise. A bucket that does not exist is recorded " +
        "as `absent`.",
      arguments: BucketArgs,
      execute: async (rawArgs, context) => {
        const a = BucketArgs.parse(rawArgs);
        const g = context.globalArgs;
        let action: "deleted" | "absent" = "absent";
        if (await bucketExists(g, a.name)) {
          const res = await s3Ok(g, "ListObjectVersions", "GET", a.name, {
            query: { versions: "", "max-keys": "1" },
          });
          const text = dec.decode(res.body);
          if (
            xmlAll(text, "Version").length ||
            xmlAll(text, "DeleteMarker").length
          ) {
            throw new Error(
              `bucket ${a.name} is not empty; delete its objects first`,
            );
          }
          await s3Ok(g, `delete bucket ${a.name}`, "DELETE", a.name);
          action = "deleted";
        }
        logInfo(context, "Bucket {name} {action}", { name: a.name, action });
        const handle = await context.writeResource(
          "bucket-result",
          dataName("bucket-result", a.name),
          { name: a.name, action, timestamp: new Date().toISOString() },
        );
        return { dataHandles: [handle] };
      },
    },

    // ───────────── policies ─────────────
    policy_list: {
      description:
        "List canned policies with their documents (factory: one `policy` each). Read-only.",
      arguments: Empty,
      execute: async (_a, context) => {
        const g = context.globalArgs;
        const raw = asObj(await admin(g, "GET", "list-canned-policies"));
        const ts = new Date().toISOString();
        const handles: DataHandle[] = [];
        for (const [name, doc] of Object.entries(raw)) {
          handles.push(
            await context.writeResource("policy", dataName("policy", name), {
              name,
              document: asObj(doc),
              action: "observed",
              timestamp: ts,
            }),
          );
        }
        logInfo(context, "Listed {count} canned policies", {
          count: handles.length,
        });
        return { dataHandles: handles };
      },
    },

    policy_set: {
      description: "Create or replace a canned policy.",
      arguments: PolicySetArgs,
      execute: async (rawArgs, context) => {
        const a = PolicySetArgs.parse(rawArgs);
        const g = context.globalArgs;
        const existing = asObj(await admin(g, "GET", "list-canned-policies"));
        await admin(g, "PUT", "add-canned-policy", {
          query: { name: a.name },
          json: a.document,
        });
        const action = a.name in existing ? "updated" : "created";
        logInfo(context, "Policy {name} {action}", { name: a.name, action });
        const handle = await context.writeResource(
          "policy-result",
          dataName("policy-result", a.name),
          {
            name: a.name,
            action,
            timestamp: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    policy_delete: {
      description:
        "Delete a canned policy; Silo refuses one still attached. A policy " +
        "that does not exist is recorded as `absent`.",
      arguments: PolicyNameArgs,
      execute: async (rawArgs, context) => {
        const a = PolicyNameArgs.parse(rawArgs);
        const g = context.globalArgs;
        const existing = asObj(await admin(g, "GET", "list-canned-policies"));
        let action: "deleted" | "absent" = "absent";
        if (a.name in existing) {
          await admin(g, "DELETE", "remove-canned-policy", {
            query: { name: a.name },
          });
          action = "deleted";
        }
        logInfo(context, "Policy {name} {action}", { name: a.name, action });
        const handle = await context.writeResource(
          "policy-result",
          dataName("policy-result", a.name),
          { name: a.name, action, timestamp: new Date().toISOString() },
        );
        return { dataHandles: [handle] };
      },
    },

    // ───────────── users ─────────────
    user_list: {
      description:
        "List built-in users with status and policies (factory: one `user` each). Read-only.",
      arguments: Empty,
      execute: async (_a, context) => {
        const g = context.globalArgs;
        const ts = new Date().toISOString();
        const handles: DataHandle[] = [];
        for (const [accessKey, v] of Object.entries(await listUsers(g))) {
          const u = asObj(v);
          handles.push(
            await context.writeResource("user", dataName("user", accessKey), {
              accessKey,
              status: String(u.status ?? ""),
              policies: splitPolicies(u.policyName),
              memberOf: asArr(u.memberOf).map(String),
              action: "observed",
              timestamp: ts,
            }),
          );
        }
        logInfo(context, "Listed {count} users", { count: handles.length });
        return { dataHandles: handles };
      },
    },

    user_create: {
      description:
        "Create a built-in user with a generated secret and attach policies. " +
        "Refuses an access key that exists, as that would replace its secret, " +
        "and refuses before creating anything if a policy does not exist. The " +
        "secret is recorded on `user-result` (sensitive, vaulted) as soon as " +
        "the user exists, before policies are attached; the attachment goes to " +
        "`user-change`.",
      arguments: UserCreateArgs,
      execute: async (rawArgs, context) => {
        const a = UserCreateArgs.parse(rawArgs);
        const g = context.globalArgs;
        if (a.user in (await listUsers(g))) {
          throw new Error(`user ${a.user} already exists`);
        }
        if (a.policies.length) {
          const known = asObj(await admin(g, "GET", "list-canned-policies"));
          const missing = a.policies.filter((p) => !(p in known));
          if (missing.length) {
            throw new Error(
              `policy ${missing.join(", ")} does not exist; create it with ` +
                "policy_set first. No user was created.",
            );
          }
        }
        const secretKey = randomSecret(40);
        await admin(g, "PUT", "add-user", {
          query: { accessKey: a.user },
          json: { secretKey, status: "enabled" },
          encrypt: true,
        });
        // Record the secret now: if attaching fails, the user still exists
        // and its secret must not be lost. This relies on the write staying
        // committed when the method then throws, which is swamp's default.
        // This method must NOT set rollbackOnFailure: that would undo the
        // write and lose the only copy of the secret.
        const handles: DataHandle[] = [
          await context.writeResource(
            "user-result",
            userResultName(a.user),
            {
              accessKey: a.user,
              secretKey,
              action: "created",
              timestamp: new Date().toISOString(),
            },
          ),
        ];
        if (a.policies.length) {
          try {
            await admin(g, "POST", "idp/builtin/policy/attach", {
              json: { policies: a.policies, user: a.user },
              encrypt: true,
              decrypt: true,
            });
          } catch (e) {
            throw new Error(
              `user ${a.user} was created and its secret recorded on ` +
                `user-result, but attaching ${a.policies.join(", ")} failed; ` +
                `run policy_attach to finish: ${(e as Error).message}`,
            );
          }
          handles.push(
            await context.writeResource(
              "user-change",
              dataName("user-change", a.user),
              {
                accessKey: a.user,
                status: "enabled",
                policies: a.policies,
                changed: a.policies,
                action: "attached",
                timestamp: new Date().toISOString(),
              },
            ),
          );
        }
        logInfo(context, "User {accessKey} created with policies {policies}", {
          accessKey: a.user,
          policies: a.policies,
        });
        return { dataHandles: handles };
      },
    },

    user_rotate_secret: {
      description:
        "Give an existing built-in user a new generated secret, keeping its " +
        "status and policies. Refuses a user that does not exist. The new " +
        "secret is recorded on `user-result` (sensitive, vaulted); the old one " +
        "stops working at once.",
      arguments: UserArgs,
      execute: async (rawArgs, context) => {
        const a = UserArgs.parse(rawArgs);
        const g = context.globalArgs;
        const users = await listUsers(g);
        if (!(a.user in users)) {
          throw new Error(`user ${a.user} does not exist`);
        }
        const status = String(asObj(users[a.user]).status ?? "") || "enabled";
        const secretKey = randomSecret(40);
        // madmin's SetUser: the same encrypted add-user call, which replaces
        // the secret of an existing user and sets its status.
        await admin(g, "PUT", "add-user", {
          query: { accessKey: a.user },
          json: { secretKey, status },
          encrypt: true,
        });
        const handle = await context.writeResource(
          "user-result",
          userResultName(a.user),
          {
            accessKey: a.user,
            secretKey,
            policies: splitPolicies(asObj(users[a.user]).policyName),
            action: "rotated",
            timestamp: new Date().toISOString(),
          },
        );
        logInfo(context, "User {accessKey} secret rotated", {
          accessKey: a.user,
        });
        return { dataHandles: [handle] };
      },
    },

    user_set_status: {
      description:
        "Enable or disable a built-in user. A user already in that status is " +
        "`unchanged`, and the server is not called. Refuses a user that does " +
        "not exist.",
      arguments: UserStatusArgs,
      execute: async (rawArgs, context) => {
        const a = UserStatusArgs.parse(rawArgs);
        const g = context.globalArgs;
        const users = await listUsers(g);
        if (!(a.user in users)) {
          throw new Error(`user ${a.user} does not exist`);
        }
        const u = asObj(users[a.user]);
        let action: "updated" | "unchanged" = "unchanged";
        if (String(u.status ?? "") !== a.status) {
          await admin(g, "PUT", "set-user-status", {
            query: { accessKey: a.user, status: a.status },
          });
          action = "updated";
        }
        logInfo(context, "User {accessKey} status {status}: {action}", {
          accessKey: a.user,
          status: a.status,
          action,
        });
        const handle = await context.writeResource(
          "user-change",
          dataName("user-change", a.user),
          {
            accessKey: a.user,
            status: a.status,
            policies: splitPolicies(u.policyName),
            action,
            timestamp: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    user_delete: {
      description:
        "Delete a built-in user. A user that does not exist is recorded as " +
        "`absent`.",
      arguments: UserArgs,
      execute: async (rawArgs, context) => {
        const a = UserArgs.parse(rawArgs);
        const g = context.globalArgs;
        let action: "deleted" | "absent" = "absent";
        if (a.user in (await listUsers(g))) {
          await admin(g, "DELETE", "remove-user", {
            query: { accessKey: a.user },
          });
          action = "deleted";
        }
        logInfo(context, "User {accessKey} {action}", {
          accessKey: a.user,
          action,
        });
        const handle = await context.writeResource(
          "user-change",
          dataName("user-change", a.user),
          {
            accessKey: a.user,
            action,
            timestamp: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    policy_attach: {
      description:
        "Attach canned policies to a built-in user. Attaches only those it " +
        "lacks; when it has them all, the result is `unchanged` and the server " +
        "is not asked to change anything.",
      arguments: AttachArgs,
      execute: async (rawArgs, context) =>
        await changePolicies(context, AttachArgs.parse(rawArgs), "attach"),
    },

    policy_detach: {
      description:
        "Detach canned policies from a built-in user. Detaches only those it " +
        "has; when it has none of them, the result is `unchanged` and the " +
        "server is not asked to change anything.",
      arguments: AttachArgs,
      execute: async (rawArgs, context) =>
        await changePolicies(context, AttachArgs.parse(rawArgs), "detach"),
    },

    // ───────────── replication ─────────────
    remote_target_list: {
      description:
        "List a bucket's replication targets (factory: one `remote-target` each). Read-only.",
      arguments: BucketArgs,
      execute: async (rawArgs, context) => {
        const a = BucketArgs.parse(rawArgs);
        const g = context.globalArgs;
        const ts = new Date().toISOString();
        const handles: DataHandle[] = [];
        for (const t of await listTargets(g, a.name)) {
          const shaped = shapeTarget(t, "observed", ts);
          handles.push(
            await context.writeResource(
              "remote-target",
              dataName("remote-target", shaped.arn),
              shaped,
            ),
          );
        }
        logInfo(context, "Listed {count} remote targets of {bucket}", {
          count: handles.length,
          bucket: a.name,
        });
        return { dataHandles: handles };
      },
    },

    remote_target_set: {
      description:
        "Add a replication target to a bucket and return its ARN. When the " +
        "bucket already has a target for the same endpoint and target bucket, " +
        "it is updated in place (credentials, secure) and reported `updated`: " +
        "the stored secret cannot be read back to compare, so the given " +
        "credentials are always applied. The credentials are sent encrypted " +
        "and never recorded.",
      arguments: RemoteTargetSetArgs,
      execute: async (rawArgs, context) => {
        const a = RemoteTargetSetArgs.parse(rawArgs);
        const g = context.globalArgs;
        const ts = new Date().toISOString();
        const existing = (await listTargets(g, a.bucket)).map(asObj).find((t) =>
          t.endpoint === a.endpoint && t.targetbucket === a.targetBucket
        );
        const target: Record<string, unknown> = {
          sourcebucket: a.bucket,
          endpoint: a.endpoint,
          credentials: {
            accessKey: a.targetAccessKey,
            secretKey: a.targetSecretKey,
          },
          targetbucket: a.targetBucket,
          secure: a.secure,
          type: "replication",
          replicationSync: false,
          disableProxy: false,
        };
        let action: "created" | "updated" = "created";
        let query: Record<string, string> = { bucket: a.bucket };
        if (existing) {
          // madmin's UpdateRemoteTarget: the server finds the target by the
          // body's arn, and with creds=true copies credentials, endpoint,
          // target bucket and secure onto it.
          action = "updated";
          target.arn = String(existing.arn ?? "");
          target.replicationSync = existing.replicationSync === true;
          target.disableProxy = existing.disableProxy === true;
          query = { bucket: a.bucket, update: "true", creds: "true" };
        }
        const answer = await admin(g, "PUT", "set-remote-target", {
          query,
          json: target,
          encrypt: true,
        });
        // The server answers with the ARN as a JSON string. On update the
        // ARN is already known; on create, no ARN means no usable target.
        const arn = existing
          ? String(target.arn)
          : typeof answer === "string" && answer
          ? answer
          : "";
        if (!arn) {
          throw new Error(
            `Silo set-remote-target on ${a.bucket} returned no ARN; check ` +
              "remote_target_list before retrying",
          );
        }
        logInfo(context, "Remote target {arn} on {bucket} {action}", {
          bucket: a.bucket,
          arn,
          action,
        });
        const handle = await context.writeResource(
          "remote-target",
          dataName("remote-target", arn),
          {
            arn,
            sourceBucket: a.bucket,
            endpoint: a.endpoint,
            secure: a.secure,
            targetBucket: a.targetBucket,
            action,
            timestamp: ts,
          },
        );
        return { dataHandles: [handle] };
      },
    },

    remote_target_delete: {
      description:
        "Remove a replication target from a bucket, after checking the ARN is " +
        "one of the bucket's targets; Silo refuses one a replication rule " +
        "still uses. An ARN the bucket does not have is recorded as `absent`.",
      arguments: RemoteTargetDeleteArgs,
      execute: async (rawArgs, context) => {
        const a = RemoteTargetDeleteArgs.parse(rawArgs);
        const g = context.globalArgs;
        const ts = new Date().toISOString();
        const found = (await listTargets(g, a.bucket)).map(asObj).find((t) =>
          t.arn === a.arn
        );
        if (found) {
          await admin(g, "DELETE", "remove-remote-target", {
            query: { bucket: a.bucket, arn: a.arn },
          });
        }
        const action = found ? "deleted" : "absent";
        logInfo(context, "Remote target {arn} on {bucket} {action}", {
          bucket: a.bucket,
          arn: a.arn,
          action,
        });
        const handle = await context.writeResource(
          "remote-target",
          dataName("remote-target", a.arn),
          found
            ? shapeTarget(found, "deleted", ts)
            : { arn: a.arn, sourceBucket: a.bucket, action, timestamp: ts },
        );
        return { dataHandles: [handle] };
      },
    },

    bucket_replication_set: {
      description:
        "Replace a bucket's replication rules. Both the bucket and each target " +
        "bucket need versioning. An empty list removes the configuration.",
      arguments: ReplicationSetArgs,
      execute: async (rawArgs, context) => {
        const a = ReplicationSetArgs.parse(rawArgs);
        const g = context.globalArgs;
        if (a.rules.length === 0) {
          await s3Ok(g, "DeleteBucketReplication", "DELETE", a.name, {
            query: { replication: "" },
          });
        } else {
          const body = enc.encode(replicationXml(a.rules));
          await s3Ok(g, "PutBucketReplication", "PUT", a.name, {
            query: { replication: "" },
            headers: { "content-md5": await md5Base64(body) },
            body,
          });
        }
        logInfo(context, "Bucket {name} replication set to {count} rule(s)", {
          name: a.name,
          count: a.rules.length,
        });
        const handle = await context.writeResource(
          "bucket-result",
          dataName("bucket-result", a.name),
          {
            name: a.name,
            detail: `${a.rules.length} replication rule(s)`,
            action: a.rules.length ? "updated" : "deleted",
            timestamp: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    // ───────────── probes ─────────────
    probe_replication_write: {
      description:
        "Write `count` small scratch objects under a new .swamp-probe/replication-… " +
        "prefix, to follow with probe_replication_check here and on the target. " +
        "Leaves them in place; remove them with probe_purge. Refuses a bucket " +
        "with COMPLIANCE default retention, whose objects could not be removed; " +
        "under GOVERNANCE default retention, purge with bypassGovernance.",
      arguments: ReplicationWriteArgs,
      execute: async (rawArgs, context) => {
        const a = ReplicationWriteArgs.parse(rawArgs);
        const g = context.globalArgs;
        if ((await defaultRetentionMode(g, a.bucket)) === "COMPLIANCE") {
          throw new Error(
            `bucket ${a.bucket} has COMPLIANCE default retention, so probe ` +
              "objects written there could not be removed until it ends",
          );
        }
        const ts = new Date().toISOString();
        const prefix = `${PROBE_ROOT}replication-${ts.replace(/[:.]/g, "-")}/`;
        const steps: z.infer<typeof ProbeStep>[] = [];
        for (let i = 0; i < a.count; i++) {
          const res = await s3(g, "PUT", a.bucket, {
            key: `${prefix}${String(i).padStart(4, "0")}`,
            body: enc.encode(`replication probe ${prefix} ${i}`),
          });
          if (!ok(res)) {
            steps.push({
              step: `write object ${i}`,
              expected: "200",
              got: String(res.status),
              ok: false,
            });
          }
        }
        const passed = steps.length === 0;
        if (passed) {
          steps.push({
            step: `write ${a.count} objects`,
            expected: "200 each",
            got: "200 each",
            ok: true,
          });
        }
        const handle = await context.writeResource(
          "probe",
          dataName("probe", `replication-write:${a.bucket}`),
          {
            probe: "replication-write",
            bucket: a.bucket,
            passed,
            steps,
            cleanedUp: false,
            prefix,
            timestamp: ts,
          },
        );
        logInfo(
          context,
          "Wrote {count} replication probe objects under {prefix}",
          {
            count: a.count,
            prefix,
          },
        );
        return { dataHandles: [handle] };
      },
    },

    probe_replication_check: {
      description:
        "Count the objects under a probe prefix by replication status: COMPLETED, " +
        "PENDING or FAILED on a source, REPLICA on a target, NONE without one, " +
        "MISSING for one listed but gone (404) by the time it is read. Any " +
        "other failed read is an error, not a status. Passes when every object " +
        "is COMPLETED or REPLICA. Read-only.",
      arguments: ReplicationCheckArgs,
      execute: async (rawArgs, context) => {
        const a = ReplicationCheckArgs.parse(rawArgs);
        const g = context.globalArgs;
        const counts: Record<string, number> = {};
        let token: string | undefined;
        do {
          const res = await s3Ok(g, "ListObjectsV2", "GET", a.bucket, {
            query: {
              "list-type": "2",
              prefix: a.prefix,
              ...(token ? { "continuation-token": token } : {}),
            },
          });
          const text = dec.decode(res.body);
          for (const c of xmlAll(text, "Contents")) {
            const key = xmlOne(c, "Key");
            if (!key) continue;
            const head = await s3(g, "HEAD", a.bucket, { key });
            let status: string;
            if (head.status === 404) status = "MISSING";
            else if (!ok(head)) throw errorFrom(`HEAD ${key}`, head);
            else status = head.headers["x-amz-replication-status"] ?? "NONE";
            counts[status] = (counts[status] ?? 0) + 1;
          }
          token = xmlOne(text, "IsTruncated") === "true"
            ? xmlOne(text, "NextContinuationToken")
            : undefined;
        } while (token);
        const total = Object.values(counts).reduce((n, c) => n + c, 0);
        const done = (counts.COMPLETED ?? 0) + (counts.REPLICA ?? 0);
        const passed = total > 0 && done === total;
        const handle = await context.writeResource(
          "probe",
          dataName("probe", `replication-check:${a.bucket}`),
          {
            probe: "replication-check",
            bucket: a.bucket,
            passed,
            steps: [{
              step: "every object replicated",
              expected: "all COMPLETED or REPLICA",
              got: JSON.stringify(counts),
              ok: passed,
            }],
            cleanedUp: false,
            prefix: a.prefix,
            counts,
            timestamp: new Date().toISOString(),
          },
        );
        logInfo(
          context,
          "Replication check under {prefix}: {verdict} {counts}",
          {
            prefix: a.prefix,
            verdict: passed ? "passed" : "FAILED",
            counts,
          },
        );
        return { dataHandles: [handle] };
      },
    },

    probe_purge: {
      description:
        "Delete every version and delete marker under a .swamp-probe/ prefix, " +
        "recording how many each pass deleted and why any delete failed. " +
        "Refuses any other prefix. Stops after 50 passes of up to 1000 " +
        "versions; cleanedUp is false if any remain.",
      arguments: PurgeArgs,
      execute: async (rawArgs, context) => {
        const a = PurgeArgs.parse(rawArgs);
        const g = context.globalArgs;
        const steps: z.infer<typeof ProbeStep>[] = [];
        const notes: string[] = [];
        let total = 0;
        let empty = false;
        let failed = false;
        // ListObjectVersions returns at most 1000 entries; repeat until none remain.
        for (let pass = 1; pass <= 50; pass++) {
          const r = await purgePrefix(
            g,
            a.bucket,
            a.prefix,
            a.bypassGovernance,
          );
          if (r.listed === 0) {
            empty = true;
            break;
          }
          total += r.deleted;
          steps.push({
            step: `pass ${pass}: delete listed versions and markers`,
            expected: `${r.listed} deleted`,
            got: `${r.deleted} deleted` +
              (r.failures.length ? `, ${r.failures.length} refused` : ""),
            ok: r.failures.length === 0,
          });
          if (r.failures.length) {
            notes.push(...r.failures);
            failed = true;
            break;
          }
        }
        if (!empty && !failed) {
          notes.push("stopped after 50 passes with versions remaining");
        }
        const cleanedUp = empty;
        steps.push({
          step: "no versions remain under the prefix",
          expected: "none",
          got: cleanedUp ? "none" : "some remain",
          ok: cleanedUp,
        });
        const handle = await context.writeResource(
          "probe",
          dataName("probe", `purge:${a.bucket}`),
          {
            probe: "purge",
            bucket: a.bucket,
            passed: cleanedUp,
            steps,
            cleanedUp,
            prefix: a.prefix,
            notes: notes.length ? notes : undefined,
            timestamp: new Date().toISOString(),
          },
        );
        logInfo(
          context,
          "Purged {deleted} version(s) under {prefix}: {state}",
          {
            deleted: total,
            prefix: a.prefix,
            state: cleanedUp ? "clean" : "versions remain",
          },
        );
        return { dataHandles: [handle] };
      },
    },

    probe_signed_content_length: {
      description:
        "Prove the endpoint accepts a bodyless DELETE whose signature covers " +
        "content-length: 0 when that header does not arrive. AWS SDKs sign it, " +
        "and Traefik drops it from bodyless requests, which Garage rejected. " +
        "Writes a scratch object under .swamp-probe/, deletes it that way, then " +
        "removes every version and delete marker of that key. Refuses a bucket " +
        "with default retention.",
      arguments: ProbeArgs,
      execute: async (rawArgs, context) => {
        const a = ProbeArgs.parse(rawArgs);
        const g = context.globalArgs;
        await refuseDefaultRetention(
          g,
          a.bucket,
          "probe_signed_content_length",
        );
        const key = `${PROBE_ROOT}content-length-${crypto.randomUUID()}`;
        const steps: z.infer<typeof ProbeStep>[] = [];
        let cleanup: { cleanedUp: boolean; notes?: string[] } = {
          cleanedUp: false,
        };
        try {
          const put = await s3(g, "PUT", a.bucket, {
            key,
            body: enc.encode("signed content-length probe"),
          });
          steps.push({
            step: "write a scratch object",
            expected: "200",
            got: String(put.status),
            ok: ok(put),
          });
          if (ok(put)) {
            const res = await http(g, {
              method: "DELETE",
              path: `/${a.bucket}/${key}`,
              query: {},
              headers: {},
              signedNotSent: { "content-length": "0" },
            });
            steps.push({
              step: "DELETE signed with content-length: 0, header not sent",
              expected: "204",
              got: ok(res)
                ? String(res.status)
                : errorFrom("DELETE", res).message.replace(
                  /^Silo DELETE failed /,
                  "",
                ),
              ok: res.status === 204,
            });
          }
        } finally {
          cleanup = await cleanUpScratch(context, g, a.bucket, key, false);
        }
        const passed = steps.every((s) => s.ok);
        const handle = await context.writeResource(
          "probe",
          dataName("probe", `signed-content-length:${a.bucket}`),
          {
            probe: "signed-content-length",
            bucket: a.bucket,
            passed,
            steps,
            cleanedUp: cleanup.cleanedUp,
            notes: cleanup.notes,
            timestamp: new Date().toISOString(),
          },
        );
        logInfo(context, "Probe {probe} on {bucket}: {verdict}", {
          probe: "signed-content-length",
          bucket: a.bucket,
          verdict: passed ? "passed" : "FAILED",
          steps,
        });
        return { dataHandles: [handle] };
      },
    },

    probe_conditional_write: {
      description:
        "Prove If-None-Match and If-Match on PUT: write a scratch object under " +
        ".swamp-probe/, check each precondition is honoured, then delete every " +
        "version it made. Refuses a bucket with default retention, whose " +
        "scratch versions could not be deleted.",
      arguments: ProbeArgs,
      execute: async (rawArgs, context) => {
        const a = ProbeArgs.parse(rawArgs);
        const g = context.globalArgs;
        await refuseDefaultRetention(g, a.bucket, "probe_conditional_write");
        const key = `${PROBE_ROOT}conditional-${crypto.randomUUID()}`;
        const steps: z.infer<typeof ProbeStep>[] = [];
        const put = async (
          step: string,
          headers: Record<string, string>,
          expected: number,
        ) => {
          const res = await s3(g, "PUT", a.bucket, {
            key,
            headers,
            body: enc.encode(step),
          });
          steps.push({
            step,
            expected: String(expected),
            got: String(res.status),
            ok: res.status === expected,
          });
          return res;
        };
        let cleanup: { cleanedUp: boolean; notes?: string[] } = {
          cleanedUp: false,
        };
        try {
          const first = await put(
            "create if absent",
            { "if-none-match": "*" },
            200,
          );
          const etag = first.headers["etag"] ?? "";
          await put("create again if absent", { "if-none-match": "*" }, 412);
          await put("replace with wrong etag", { "if-match": '"0"' }, 412);
          await put("replace with current etag", { "if-match": etag }, 200);
        } finally {
          cleanup = await cleanUpScratch(context, g, a.bucket, key, false);
        }
        const passed = steps.every((s) => s.ok);
        const handle = await context.writeResource(
          "probe",
          dataName("probe", `conditional-write:${a.bucket}`),
          {
            probe: "conditional-write",
            bucket: a.bucket,
            passed,
            steps,
            cleanedUp: cleanup.cleanedUp,
            notes: cleanup.notes,
            timestamp: new Date().toISOString(),
          },
        );
        logInfo(context, "Probe {probe} on {bucket}: {verdict}", {
          probe: "conditional-write",
          bucket: a.bucket,
          verdict: passed ? "passed" : "FAILED",
          steps,
        });
        return { dataHandles: [handle] };
      },
    },

    probe_object_lock: {
      description:
        "Prove object lock: write a scratch object under .swamp-probe/ with " +
        "GOVERNANCE retention for two minutes, check a plain delete of that " +
        "version is refused and a governance-bypass delete succeeds. The bucket " +
        "must have object lock. Retention ends by itself if cleanup fails.",
      arguments: ProbeArgs,
      execute: async (rawArgs, context) => {
        const a = ProbeArgs.parse(rawArgs);
        const g = context.globalArgs;
        const lock = await optional(g, a.bucket, "object-lock");
        if (!lock || xmlOne(lock, "ObjectLockEnabled") !== "Enabled") {
          throw new Error(`bucket ${a.bucket} does not have object lock`);
        }
        const key = `${PROBE_ROOT}object-lock-${crypto.randomUUID()}`;
        const body = enc.encode("object lock probe");
        const until = new Date(Date.now() + 120_000).toISOString().replace(
          /\.\d{3}Z$/,
          "Z",
        );
        const steps: z.infer<typeof ProbeStep>[] = [];
        const step = (s: string, expected: string, got: string, okv: boolean) =>
          steps.push({ step: s, expected, got, ok: okv });
        let cleanup: { cleanedUp: boolean; notes?: string[] } = {
          cleanedUp: false,
        };
        try {
          const putRes = await s3(g, "PUT", a.bucket, {
            key,
            headers: {
              "content-md5": await md5Base64(body),
              "x-amz-object-lock-mode": "GOVERNANCE",
              "x-amz-object-lock-retain-until-date": until,
            },
            body,
          });
          const versionId = putRes.headers["x-amz-version-id"] ?? "";
          step(
            "write with GOVERNANCE retention",
            "200 and a version id",
            `${putRes.status} ${versionId || "no version id"}`,
            putRes.status === 200 && versionId !== "",
          );
          if (versionId) {
            const plain = await s3(g, "DELETE", a.bucket, {
              key,
              query: { versionId },
            });
            // Silo answers 400 InvalidRequest, AWS 403 AccessDenied; both say
            // the version is locked, and only that message proves the lock held.
            const refusal = errorFrom("delete", plain).message;
            step(
              "delete the version without bypass",
              "refused as locked (4xx)",
              refusal.replace(/^Silo delete failed /, ""),
              plain.status >= 400 && plain.status < 500 &&
                /WORM|locked|retention/i.test(refusal),
            );
            const bypass = await s3(g, "DELETE", a.bucket, {
              key,
              query: { versionId },
              headers: { "x-amz-bypass-governance-retention": "true" },
            });
            step(
              "delete the version with governance bypass",
              "204",
              String(bypass.status),
              bypass.status === 204,
            );
          }
        } finally {
          cleanup = await cleanUpScratch(context, g, a.bucket, key, true);
        }
        const passed = steps.every((s) => s.ok);
        const handle = await context.writeResource(
          "probe",
          dataName("probe", `object-lock:${a.bucket}`),
          {
            probe: "object-lock",
            bucket: a.bucket,
            passed,
            steps,
            cleanedUp: cleanup.cleanedUp,
            notes: cleanup.notes,
            timestamp: new Date().toISOString(),
          },
        );
        logInfo(context, "Probe {probe} on {bucket}: {verdict}", {
          probe: "object-lock",
          bucket: a.bucket,
          verdict: passed ? "passed" : "FAILED",
          steps,
        });
        return { dataHandles: [handle] };
      },
    },
  },
} satisfies ModelDefinition<typeof GlobalArgs>;
