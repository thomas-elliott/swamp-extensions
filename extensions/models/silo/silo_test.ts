/**
 * Unit tests for the parts of `@thomas/silo` where an unnoticed bug would be
 * costly: SigV4 signing, madmin body encryption, the create and delete guards
 * (including an already-absent target), the COMPLIANCE refusal, keeping minted
 * secrets out of logs and recorded, idempotent user and target changes, and
 * the probes' verdicts and cleanup. No live server; the transport is faked via
 * __setSiloHttp.
 */
import {
  __setSiloHttp,
  canonicalQuery,
  type HttpFn,
  type HttpRequest,
  type HttpResponse,
  lifecycleXml,
  madminDecrypt,
  madminEncrypt,
  model,
  parseLifecycle,
  parseTags,
  replicationXml,
  signV4,
  tagsXml,
  userResultName,
} from "./silo.ts";

function assertEquals(actual: unknown, expected: unknown, msg?: string): void {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  if (a !== e) {
    throw new Error(
      `assertEquals failed${
        msg ? ` (${msg})` : ""
      }\n  actual:   ${a}\n  expected: ${e}`,
    );
  }
}
function assert(cond: unknown, msg?: string): void {
  if (!cond) throw new Error(`assert failed${msg ? `: ${msg}` : ""}`);
}
async function rejects(fn: () => Promise<unknown>, re: RegExp): Promise<void> {
  try {
    await fn();
  } catch (e) {
    assert(
      re.test((e as Error).message),
      `expected /${re.source}/, got: ${(e as Error).message}`,
    );
    return;
  }
  throw new Error(`expected rejection matching /${re.source}/`);
}

const enc = new TextEncoder();
const dec = new TextDecoder();

const GLOBALS = {
  endpoint: "http://silo:9000",
  accessKey: "root",
  secretKey: "test-secret-key",
  region: "us-east-1",
  timeoutMs: 30000,
};

function res(status: number, body = "", headers: Record<string, string> = {}) {
  return { status, headers, body: enc.encode(body) } as HttpResponse;
}

// What Silo answers for a bucket without an object-lock configuration.
const NO_LOCK = res(
  404,
  "<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>",
);

/** An admin response encrypted as madmin does, from a JSON value. */
async function encRes(value: unknown): Promise<HttpResponse> {
  return {
    status: 200,
    headers: {},
    body: await madminEncrypt(
      GLOBALS.secretKey,
      enc.encode(JSON.stringify(value)),
    ),
  };
}

async function decBody(r: HttpRequest): Promise<Record<string, unknown>> {
  return JSON.parse(
    dec.decode(await madminDecrypt(GLOBALS.secretKey, r.body!)),
  );
}

function makeFake(
  respond: (req: HttpRequest) => HttpResponse | Promise<HttpResponse>,
) {
  const calls: HttpRequest[] = [];
  const fn: HttpFn = async (_g, req) => {
    calls.push(req);
    return await respond(req);
  };
  return { fn, calls };
}

function makeContext() {
  const written: Array<
    { spec: string; name: string; data: Record<string, unknown> }
  > = [];
  const logs: string[] = [];
  return {
    written,
    logs,
    ctx: {
      globalArgs: GLOBALS,
      logger: {
        info: (m: string, p?: unknown) =>
          logs.push(m + JSON.stringify(p ?? {})),
        warn: () => {},
        error: () => {},
        debug: () => {},
      },
      writeResource: (
        spec: string,
        name: string,
        data: Record<string, unknown>,
      ) => {
        written.push({ spec, name, data });
        return Promise.resolve({ name } as unknown);
      },
    },
  };
}

// deno-lint-ignore no-explicit-any
type AnyMethod = { execute: (a: unknown, c: any) => Promise<unknown> };
function method(name: keyof typeof model.methods): AnyMethod {
  return model.methods[name] as unknown as AnyMethod;
}

Deno.test("signV4 matches the AWS S3 GET Object reference example", async () => {
  // https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
  const headers = await signV4(
    {
      method: "GET",
      path: "/test.txt",
      query: {},
      headers: {
        range: "bytes=0-9",
        "x-amz-content-sha256":
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      },
    },
    {
      host: "examplebucket.s3.amazonaws.com",
      accessKey: "AKIAIOSFODNN7EXAMPLE",
      secretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      region: "us-east-1",
      date: new Date("2013-05-24T00:00:00Z"),
    },
  );
  assertEquals(
    headers.authorization,
    "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, " +
      "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, " +
      "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
  );
});

Deno.test("madminDecrypt reads madmin's argon2id/AES-GCM output", async () => {
  // Made with madmin-go v3.0.110's EncryptData path (argon2id, AES-GCM, sio).
  const vector =
    "zPnrsk67c1t91VN+DkAHHIjdgcTE57gn7SabWLoeVM8AKf3uyRLWkD7WWe6a1qMdaY8icFaocKuafaTNpibROgNt42JMTUR1Wim3X3pH2X60mAlptWppeCofJ3UlLCU=";
  const data = Uint8Array.from(atob(vector), (c) => c.charCodeAt(0));
  const out = await madminDecrypt("test-secret-key", data);
  assertEquals(dec.decode(out), '{"secretKey":"abc","status":"enabled"}');
  await rejects(() => madminDecrypt("wrong", data), /did not decrypt/);
});

Deno.test("madminEncrypt round-trips across sio fragment boundaries", async () => {
  for (const n of [0, 1, 16384, 16385, 40000]) {
    const p = new Uint8Array(n).map((_, i) => i % 251);
    const c = await madminEncrypt("pw", p);
    assertEquals(c[32], 0x02, "PBKDF2/AES-GCM id");
    const out = await madminDecrypt("pw", c);
    assertEquals(out.length, n);
    assert(out.every((b, i) => b === i % 251), `content at length ${n}`);
  }
});

Deno.test("lifecycle rules survive a round trip through XML", () => {
  const rules = [
    { id: "tmp", enabled: true, prefix: "tmp/", expirationDays: 7 },
    {
      id: "old-versions",
      enabled: true,
      noncurrentVersionExpirationDays: 30,
      expiredObjectDeleteMarker: true,
    },
  ];
  assertEquals(parseLifecycle(lifecycleXml(rules)), rules);
});

Deno.test("bucket_create refuses object lock on an existing bucket without it", async () => {
  const fake = makeFake((r) => {
    if (r.method === "HEAD") return res(200);
    if ("object-lock" in r.query) {
      return res(
        404,
        "<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>",
      );
    }
    return res(500);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx } = makeContext();
    await rejects(
      () =>
        method("bucket_create").execute(
          { name: "backups", objectLock: true },
          ctx,
        ),
      /only be enabled when a bucket is created/,
    );
    assert(!fake.calls.some((c) => c.method === "PUT"), "no PUT sent");
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("bucket_create sends the object-lock header for a new bucket", async () => {
  const fake = makeFake((r) => (r.method === "HEAD" ? res(404) : res(200)));
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written } = makeContext();
    await method("bucket_create").execute(
      { name: "backups", objectLock: true },
      ctx,
    );
    const put = fake.calls.find((c) => c.method === "PUT")!;
    assertEquals(put.headers["x-amz-bucket-object-lock-enabled"], "true");
    assertEquals(written[0].data.action, "created");
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("bucket_delete refuses a bucket that holds a delete marker", async () => {
  const fake = makeFake((r) => {
    if (r.method === "HEAD") return res(200);
    if ("versions" in r.query) {
      return res(
        200,
        "<ListVersionsResult><DeleteMarker><Key>a</Key><VersionId>v1</VersionId></DeleteMarker></ListVersionsResult>",
      );
    }
    return res(204);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx } = makeContext();
    await rejects(
      () => method("bucket_delete").execute({ name: "data" }, ctx),
      /not empty/,
    );
    assert(!fake.calls.some((c) => c.method === "DELETE"), "no DELETE sent");
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("bucket_object_lock_set refuses COMPLIANCE unless allowed", async () => {
  const fake = makeFake(() => res(200));
  __setSiloHttp(fake.fn);
  try {
    const { ctx } = makeContext();
    await rejects(
      () =>
        method("bucket_object_lock_set").execute(
          { name: "backups", mode: "COMPLIANCE", days: 30 },
          ctx,
        ),
      /allowCompliance/,
    );
    assertEquals(fake.calls.length, 0);
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("user_create encrypts the secret, records it once and never logs it", async () => {
  let sentSecret = "";
  const fake = makeFake(async (r) => {
    if (r.path.endsWith("/list-users")) {
      return {
        status: 200,
        headers: {},
        body: await madminEncrypt(GLOBALS.secretKey, enc.encode("{}")),
      };
    }
    if (r.path.endsWith("/add-user")) {
      const plain = JSON.parse(
        dec.decode(await madminDecrypt(GLOBALS.secretKey, r.body!)),
      );
      sentSecret = plain.secretKey;
      return res(200);
    }
    if (r.path.endsWith("/list-canned-policies")) return res(200, '{"p":{}}');
    if (r.path.endsWith("/policy/attach")) {
      return {
        status: 200,
        headers: {},
        body: await madminEncrypt(
          GLOBALS.secretKey,
          enc.encode('{"policiesAttached":["p"]}'),
        ),
      };
    }
    return res(500);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written, logs } = makeContext();
    await method("user_create").execute({ user: "app", policies: ["p"] }, ctx);
    assertEquals(sentSecret.length, 40);
    assertEquals(written[0].data.secretKey, sentSecret);
    assert(!logs.some((l) => l.includes(sentSecret)), "secret not logged");
    assert(
      !dec.decode(fake.calls.find((c) => c.path.endsWith("/add-user"))!.body!)
        .includes(sentSecret),
      "body is encrypted",
    );
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("probe_conditional_write fails when If-None-Match is ignored, and cleans up", async () => {
  const deleted: string[] = [];
  const fake = makeFake((r) => {
    if ("object-lock" in r.query) return NO_LOCK;
    if (r.method === "PUT") return res(200, "", { etag: '"e1"' });
    if ("versions" in r.query) {
      return res(
        200,
        `<ListVersionsResult><Version><Key>${r.query.prefix}</Key><VersionId>v1</VersionId></Version></ListVersionsResult>`,
      );
    }
    if (r.method === "DELETE") {
      deleted.push(r.query.versionId);
      return res(204);
    }
    return res(500);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written } = makeContext();
    await method("probe_conditional_write").execute({ bucket: "probe" }, ctx);
    assertEquals(written[0].data.passed, false);
    assertEquals(written[0].data.cleanedUp, true);
    assertEquals(deleted, ["v1"]);
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("remote_target_set sends target credentials encrypted and never records them", async () => {
  let sentSecret = "";
  const fake = makeFake(async (r) => {
    if (r.path.endsWith("/list-remote-targets")) return res(200, "[]");
    if (r.path.endsWith("/set-remote-target")) {
      const plain = JSON.parse(
        dec.decode(await madminDecrypt(GLOBALS.secretKey, r.body!)),
      );
      sentSecret = plain.credentials.secretKey;
      return res(200, '"arn:minio:replication::id:target"');
    }
    return res(500);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written } = makeContext();
    await method("remote_target_set").execute({
      bucket: "src",
      endpoint: "replica:9000",
      secure: false,
      targetBucket: "dst",
      targetAccessKey: "repl",
      targetSecretKey: "target-secret-value",
    }, ctx);
    assertEquals(sentSecret, "target-secret-value");
    assertEquals(written[0].data.arn, "arn:minio:replication::id:target");
    assert(
      !JSON.stringify(written).includes("target-secret-value"),
      "secret not recorded",
    );
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("probe_purge refuses a prefix outside .swamp-probe/", async () => {
  const fake = makeFake(() =>
    res(200, "<ListVersionsResult></ListVersionsResult>")
  );
  __setSiloHttp(fake.fn);
  try {
    const { ctx } = makeContext();
    await rejects(
      () => method("probe_purge").execute({ bucket: "data", prefix: "" }, ctx),
      /swamp-probe/,
    );
    assertEquals(fake.calls.length, 0);
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("webIdentityToken: exchanged once, unsigned; later calls use the temporary credentials", async () => {
  const TOKEN = "eyJ.test-web-identity-token.sig";
  let encryptedWith = "";
  const fake = makeFake(async (r) => {
    if (r.method === "POST" && r.path === "/") {
      const form = new URLSearchParams(dec.decode(r.body!));
      assertEquals(r.unsigned, true);
      assertEquals(form.get("Action"), "AssumeRoleWithWebIdentity");
      assertEquals(form.get("WebIdentityToken"), TOKEN);
      assertEquals(form.get("RoleArn"), "arn:minio:iam:us-east-1::role/abc");
      return res(
        200,
        "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>" +
          "<AccessKeyId>TMPKEY</AccessKeyId><SecretAccessKey>tmp-secret</SecretAccessKey>" +
          "<SessionToken>tmp-session</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration>" +
          "</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>",
      );
    }
    assertEquals(r.headers["x-amz-security-token"], "tmp-session");
    assert(!dec.decode(r.body ?? new Uint8Array()).includes(TOKEN));
    if (r.path.endsWith("/list-users")) return res(200, "");
    if (r.path.endsWith("/add-user")) {
      await madminDecrypt("tmp-secret", r.body!);
      encryptedWith = "tmp-secret";
      return res(200, "");
    }
    return res(200, "");
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written, logs } = makeContext();
    ctx.globalArgs = {
      endpoint: "http://silo:9000",
      webIdentityToken: TOKEN,
      roleArn: "arn:minio:iam:us-east-1::role/abc",
      region: "us-east-1",
      timeoutMs: 30000,
    } as unknown as typeof GLOBALS;
    await method("user_create").execute({ user: "app", policies: [] }, ctx);
    assertEquals(encryptedWith, "tmp-secret");
    assertEquals(fake.calls.filter((c) => c.unsigned).length, 1);
    assert(
      !JSON.stringify({ written, logs }).includes(TOKEN),
      "token not recorded",
    );
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("bucket tags round-trip, escaped, and an empty set deletes them", async () => {
  // The backup-class check reads these tags, so a value with XML characters
  // must come back as written.
  const tags = { "backup-class": "offsite", note: "a&b <c>" };
  assertEquals(parseTags(tagsXml(tags)), tags);

  const fake = makeFake(() => res(200));
  __setSiloHttp(fake.fn);
  const { ctx } = makeContext();
  await method("bucket_tags_set").execute({ name: "media", tags }, ctx);
  await method("bucket_tags_set").execute({ name: "media", tags: {} }, ctx);
  __setSiloHttp(null);

  const [put, del] = fake.calls;
  assertEquals([put.method, del.method], ["PUT", "DELETE"]);
  assert(
    "tagging" in put.query && "tagging" in del.query,
    "tagging sub-resource",
  );
  assert(put.headers?.["content-md5"], "PutBucketTagging needs Content-MD5");
  assertEquals(parseTags(dec.decode(put.body)), tags);
  // Silo parses the body as XML, so the characters must go out escaped.
  assert(
    dec.decode(put.body).includes("a&amp;b &lt;c&gt;"),
    "value escaped on the wire",
  );
});

Deno.test("object_inventory: the digest ignores paging, and read finds a short object", async () => {
  const objs = [
    { key: "a/1", size: 3, etag: '"e1"' },
    { key: "a/2", size: 5, etag: '"e2"' },
    { key: "b &amp; c", size: 2, etag: '"e3"' },
  ];
  const listXml = (items: typeof objs, next?: string) =>
    `<ListBucketResult>${
      items.map((o) =>
        `<Contents><Key>${o.key}</Key><Size>${o.size}</Size><ETag>${
          o.etag.replaceAll('"', "&quot;")
        }</ETag></Contents>`
      ).join("")
    }<IsTruncated>${next ? "true" : "false"}</IsTruncated>${
      next ? `<NextContinuationToken>${next}</NextContinuationToken>` : ""
    }</ListBucketResult>`;
  // One server answers in one page, the other in two; "a/2" reads short.
  const inventory = async (paged: boolean, read: boolean) => {
    const fake = makeFake((req) => {
      if (req.query["list-type"] === "2") {
        if (!paged) return res(200, listXml(objs));
        return req.query["continuation-token"] === "t2"
          ? res(200, listXml(objs.slice(2)))
          : res(200, listXml(objs.slice(0, 2), "t2"));
      }
      const key = decodeURIComponent(req.path.split("/").slice(2).join("/"));
      const o = objs.find((x) => x.key.replace("&amp;", "&") === key)!;
      return res(200, "x".repeat(key === "a/2" ? 4 : o.size));
    });
    __setSiloHttp(fake.fn);
    try {
      const { ctx, written } = makeContext();
      await method("object_inventory").execute({ bucket: "data", read }, ctx);
      return { data: written[0].data, calls: fake.calls };
    } finally {
      __setSiloHttp(null);
    }
  };
  const one = await inventory(false, false);
  const two = await inventory(true, true);
  assertEquals(one.data.objects, 3);
  assertEquals(one.data.totalBytes, 10);
  assertEquals(two.data.digest, one.data.digest);
  assertEquals(one.calls.filter((c) => c.method === "GET").length, 1);
  assertEquals(two.data.readFailures, ["a/2: read 4 of 5 bytes"]);
  assertEquals(two.data.passed, false);
  assertEquals(one.data.passed, null, "not passed when nothing was read");
  assertEquals(two.data.objectsRead, 2);
});

Deno.test("signV4 matches the AWS S3 ListObjects reference example (query string)", async () => {
  // https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
  const headers = await signV4(
    {
      method: "GET",
      path: "/",
      query: { "max-keys": "2", prefix: "J" },
      headers: {
        "x-amz-content-sha256":
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      },
    },
    {
      host: "examplebucket.s3.amazonaws.com",
      accessKey: "AKIAIOSFODNN7EXAMPLE",
      secretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      region: "us-east-1",
      date: new Date("2013-05-24T00:00:00Z"),
    },
  );
  assert(
    headers.authorization.endsWith(
      "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
    ),
    headers.authorization,
  );
});

Deno.test("canonicalQuery encodes reserved characters and sorts by encoded name", () => {
  assertEquals(
    canonicalQuery({
      versions: "",
      prefix: "a b/c",
      "continuation-token": "x+y=",
      "k~": "!*'()",
      "max-keys": "1",
      "list-type": "2",
    }),
    "continuation-token=x%2By%3D&k~=%21%2A%27%28%29&list-type=2&max-keys=1" +
      "&prefix=a%20b%2Fc&versions=",
  );
});

Deno.test("replicationXml defaults deletes off and carries the target ARN", () => {
  const xml = replicationXml([
    { id: "r1", targetArn: "arn:minio:replication::id:dst", prefix: "a&b" },
  ]);
  assert(xml.startsWith("<ReplicationConfiguration><Role></Role><Rule>"), xml);
  assert(xml.includes("<ID>r1</ID><Status>Enabled</Status>"), xml);
  assert(xml.includes("<Priority>1</Priority>"), xml);
  assert(
    xml.includes(
      "<DeleteMarkerReplication><Status>Disabled</Status></DeleteMarkerReplication>",
    ),
    xml,
  );
  assert(
    xml.includes(
      "<DeleteReplication><Status>Disabled</Status></DeleteReplication>",
    ),
    xml,
  );
  assert(xml.includes("<Filter><Prefix>a&amp;b</Prefix></Filter>"), xml);
  assert(
    xml.includes(
      "<Destination><Bucket>arn:minio:replication::id:dst</Bucket></Destination>",
    ),
    xml,
  );
  assert(
    xml.includes(
      "<ExistingObjectReplication><Status>Enabled</Status></ExistingObjectReplication>",
    ),
    xml,
  );
});

Deno.test("probe_signed_content_length deletes a written scratch key and purges its versions", async () => {
  let written = "";
  const purged: string[] = [];
  const fake = makeFake((r) => {
    if ("object-lock" in r.query) return NO_LOCK;
    if (r.method === "PUT") {
      written = r.path;
      return res(200);
    }
    if ("versions" in r.query) {
      const key = r.query.prefix;
      return res(
        200,
        `<ListVersionsResult><Version><Key>${key}</Key><VersionId>v1</VersionId></Version>` +
          `<DeleteMarker><Key>${key}</Key><VersionId>m1</VersionId></DeleteMarker></ListVersionsResult>`,
      );
    }
    if (r.method === "DELETE") {
      if (r.query.versionId) purged.push(r.query.versionId);
      return res(204);
    }
    return res(500);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written: out } = makeContext();
    await method("probe_signed_content_length").execute({
      bucket: "probe-bucket",
    }, ctx);
    const underTest = fake.calls.find((c) =>
      c.method === "DELETE" && !c.query.versionId
    )!;
    assertEquals(underTest.path, written, "deletes the key it wrote");
    assert(written.startsWith("/probe-bucket/.swamp-probe/"), written);
    assertEquals(underTest.signedNotSent, { "content-length": "0" });
    assertEquals(purged, ["v1", "m1"]);
    assertEquals(out[0].data.passed, true);
    assertEquals(out[0].data.cleanedUp, true);
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("probe_conditional_write refuses a bucket with default retention", async () => {
  const fake = makeFake((r) => {
    if ("object-lock" in r.query) {
      return res(
        200,
        "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>" +
          "<Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days>" +
          "</DefaultRetention></Rule></ObjectLockConfiguration>",
      );
    }
    return res(200);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written } = makeContext();
    await rejects(
      () =>
        method("probe_conditional_write").execute(
          { bucket: "probe-bucket" },
          ctx,
        ),
      /GOVERNANCE default retention/,
    );
    assert(!fake.calls.some((c) => c.method === "PUT"), "nothing written");
    assertEquals(written.length, 0);
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("probe_purge records what each pass deleted and why cleanup failed", async () => {
  let listings = 0;
  const fake = makeFake((r) => {
    if ("versions" in r.query) {
      listings++;
      return res(
        200,
        "<ListVersionsResult>" +
          "<Version><Key>.swamp-probe/x/1</Key><VersionId>v1</VersionId></Version>" +
          "<Version><Key>.swamp-probe/x/2</Key><VersionId>v2</VersionId></Version>" +
          "</ListVersionsResult>",
      );
    }
    if (r.method === "DELETE") {
      return r.query.versionId === "v2"
        ? res(403, "<Error><Code>AccessDenied</Code></Error>")
        : res(204);
    }
    return res(500);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written } = makeContext();
    await method("probe_purge").execute(
      { bucket: "probe-bucket", prefix: ".swamp-probe/x/" },
      ctx,
    );
    const d = written[0].data as {
      cleanedUp: boolean;
      steps: Array<{ got: string; ok: boolean }>;
      notes: string[];
    };
    assertEquals(listings, 1, "stops at the first refusal");
    assertEquals(d.cleanedUp, false);
    assertEquals(d.steps[0].got, "1 deleted, 1 refused");
    assertEquals(d.notes, [".swamp-probe/x/2@v2: HTTP 403 AccessDenied"]);
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("probe_purge is clean once a listing comes back empty", async () => {
  let listings = 0;
  const fake = makeFake((r) => {
    if ("versions" in r.query) {
      listings++;
      return res(
        200,
        listings === 1
          ? "<ListVersionsResult><Version><Key>.swamp-probe/x/1</Key><VersionId>v1</VersionId></Version></ListVersionsResult>"
          : "<ListVersionsResult></ListVersionsResult>",
      );
    }
    return res(204);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written } = makeContext();
    await method("probe_purge").execute(
      { bucket: "probe-bucket", prefix: ".swamp-probe/x/" },
      ctx,
    );
    assertEquals(written[0].data.cleanedUp, true);
    assertEquals(
      (written[0].data.steps as Array<{ got: string }>)[0].got,
      "1 deleted",
    );
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("delete methods record an absent target as absent and delete nothing", async () => {
  const fake = makeFake(async (r) => {
    if (r.method === "HEAD") return res(404);
    if (r.path.endsWith("/list-canned-policies")) return res(200, "{}");
    if (r.path.endsWith("/list-users")) return await encRes({});
    if (r.path.endsWith("/list-remote-targets")) return res(200, "[]");
    return res(500);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written, logs } = makeContext();
    await method("bucket_delete").execute({ name: "gone" }, ctx);
    await method("policy_delete").execute({ name: "gone" }, ctx);
    await method("user_delete").execute({ user: "gone" }, ctx);
    await method("remote_target_delete").execute(
      { bucket: "src", arn: "arn:gone" },
      ctx,
    );
    assertEquals(
      written.map((w) => [w.spec, w.data.action]),
      [
        ["bucket-result", "absent"],
        ["policy-result", "absent"],
        ["user-change", "absent"],
        ["remote-target", "absent"],
      ],
    );
    assert(!fake.calls.some((c) => c.method === "DELETE"), "no DELETE sent");
    assertEquals(logs.length, 4, "one log line each");
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("delete methods delete a target that exists", async () => {
  const fake = makeFake(async (r) => {
    if (r.method === "HEAD") return res(200);
    if ("versions" in r.query) {
      return res(200, "<ListVersionsResult></ListVersionsResult>");
    }
    if (r.path.endsWith("/list-canned-policies")) return res(200, '{"p":{}}');
    if (r.path.endsWith("/list-users")) return await encRes({ app: {} });
    if (r.path.endsWith("/list-remote-targets")) {
      return res(200, '[{"arn":"arn:t","sourcebucket":"src"}]');
    }
    return res(r.method === "DELETE" ? 204 : 500);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written } = makeContext();
    await method("bucket_delete").execute({ name: "data" }, ctx);
    await method("policy_delete").execute({ name: "p" }, ctx);
    await method("user_delete").execute({ user: "app" }, ctx);
    await method("remote_target_delete").execute(
      { bucket: "src", arn: "arn:t" },
      ctx,
    );
    assert(written.every((w) => w.data.action === "deleted"));
    assertEquals(fake.calls.filter((c) => c.method === "DELETE").length, 4);
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("user_create refuses a missing policy before creating the user", async () => {
  const fake = makeFake(async (r) => {
    if (r.path.endsWith("/list-users")) return await encRes({});
    if (r.path.endsWith("/list-canned-policies")) return res(200, '{"a":{}}');
    return res(200);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written } = makeContext();
    await rejects(
      () =>
        method("user_create").execute(
          { user: "app", policies: ["a", "b"] },
          ctx,
        ),
      /policy b does not exist/,
    );
    assert(!fake.calls.some((c) => c.path.endsWith("/add-user")), "no user");
    assertEquals(written.length, 0);
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("user_create records the secret even when attaching fails", async () => {
  const fake = makeFake(async (r) => {
    if (r.path.endsWith("/list-users")) return await encRes({});
    if (r.path.endsWith("/list-canned-policies")) return res(200, '{"p":{}}');
    if (r.path.endsWith("/add-user")) return res(200);
    return res(500, '{"Code":"XMinioAdminInternal"}');
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written } = makeContext();
    await rejects(
      () =>
        method("user_create").execute({ user: "app", policies: ["p"] }, ctx),
      /secret recorded on user-result/,
    );
    assertEquals(written.map((w) => w.spec), ["user-result"]);
    assertEquals((written[0].data.secretKey as string).length, 40);
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("user_rotate_secret keeps the status, records the new secret and never logs it", async () => {
  let sent: Record<string, unknown> = {};
  const fake = makeFake(async (r) => {
    if (r.path.endsWith("/list-users")) {
      return await encRes({ app: { status: "disabled", policyName: "p" } });
    }
    if (r.path.endsWith("/add-user")) {
      assertEquals(r.query.accessKey, "app");
      sent = await decBody(r);
      return res(200);
    }
    return res(500);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written, logs } = makeContext();
    await method("user_rotate_secret").execute({ user: "app" }, ctx);
    const secret = sent.secretKey as string;
    assertEquals(secret.length, 40);
    assertEquals(sent.status, "disabled");
    assertEquals(written[0].spec, "user-result");
    assertEquals(written[0].data.secretKey, secret);
    assertEquals(written[0].data.action, "rotated");
    assertEquals(logs.length, 1);
    assert(!logs.some((l) => l.includes(secret)), "secret not logged");

    await rejects(
      () => method("user_rotate_secret").execute({ user: "nobody" }, ctx),
      /does not exist/,
    );
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("user_set_status is unchanged without a call when already so, and sets it otherwise", async () => {
  const fake = makeFake(async (r) => {
    if (r.path.endsWith("/list-users")) {
      return await encRes({ app: { status: "enabled" } });
    }
    return res(200);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written } = makeContext();
    await method("user_set_status").execute(
      { user: "app", status: "enabled" },
      ctx,
    );
    assertEquals(written[0].spec, "user-change");
    assertEquals(written[0].data.action, "unchanged");
    assert(
      !fake.calls.some((c) => c.path.endsWith("/set-user-status")),
      "no call",
    );

    await method("user_set_status").execute(
      { user: "app", status: "disabled" },
      ctx,
    );
    const call = fake.calls.find((c) => c.path.endsWith("/set-user-status"))!;
    assertEquals(call.query, { accessKey: "app", status: "disabled" });
    assertEquals(written[1].data.action, "updated");
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("policy_attach attaches only missing policies and is unchanged when none are", async () => {
  const attached: unknown[] = [];
  const fake = makeFake(async (r) => {
    if (r.path.endsWith("/list-users")) {
      return await encRes({ app: { status: "enabled", policyName: "a,b" } });
    }
    if (r.path.endsWith("/policy/attach")) {
      attached.push((await decBody(r)).policies);
      return await encRes({});
    }
    return res(500);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written } = makeContext();
    await method("policy_attach").execute(
      { user: "app", policies: ["a", "b"] },
      ctx,
    );
    assertEquals(attached, [], "nothing to attach");
    assertEquals(written[0].data.action, "unchanged");
    assertEquals(written[0].spec, "user-change");

    await method("policy_attach").execute(
      { user: "app", policies: ["b", "c"] },
      ctx,
    );
    assertEquals(attached, [["c"]]);
    assertEquals(written[1].data.policies, ["a", "b", "c"]);
    assertEquals(written[1].data.action, "attached");
    assert(
      !written.some((w) => w.spec === "user-result"),
      "the vaulted secret's spec is not superseded",
    );
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("remote_target_set updates an existing target in place with the creds update", async () => {
  let body: Record<string, unknown> = {};
  const fake = makeFake(async (r) => {
    if (r.path.endsWith("/list-remote-targets")) {
      return res(
        200,
        '[{"arn":"arn:t","sourcebucket":"src","endpoint":"replica:9000",' +
          '"targetbucket":"dst","secure":false,"replicationSync":false}]',
      );
    }
    if (r.path.endsWith("/set-remote-target")) {
      body = await decBody(r);
      return res(200, '"arn:t"');
    }
    return res(500);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written } = makeContext();
    await method("remote_target_set").execute({
      bucket: "src",
      endpoint: "replica:9000",
      secure: true,
      targetBucket: "dst",
      targetAccessKey: "repl",
      targetSecretKey: "new-target-secret",
    }, ctx);
    const call = fake.calls.find((c) => c.path.endsWith("/set-remote-target"))!;
    assertEquals(call.query, { bucket: "src", update: "true", creds: "true" });
    assertEquals(body.arn, "arn:t");
    assertEquals(body.secure, true);
    assertEquals(
      (body.credentials as Record<string, string>).secretKey,
      "new-target-secret",
    );
    assertEquals(written[0].data.action, "updated");
    assertEquals(written[0].data.secure, true);
    assert(!JSON.stringify(written).includes("new-target-secret"));
  } finally {
    __setSiloHttp(null);
  }
});

// swamp's sanitizeVaultKey, as the swamp binary has it: vault keys are built
// from the instance name and passed through this.
function sanitizeVaultKey(key: string): string {
  return key.replace(/@/g, "").replace(/[/\\]/g, "-").replace(/\.\./g, ".")
    .replace(/\0/g, "");
}

Deno.test("userResultName is distinct for users the vault key used to merge, and survives the sanitiser", () => {
  const users = ["a@b", "ab", "App", "app", "a-b", "a.b", "a..b", "a/b", "a:b"];
  const names = users.map(userResultName);
  assertEquals(new Set(names).size, users.length, "all distinct");
  for (const n of names) {
    assert(!n.includes(":"), `${n} has no colon`);
    assertEquals(sanitizeVaultKey(n), n, "unchanged by the sanitiser");
    assert(/^user-result-[a-z0-9-]+$/.test(n), n);
  }
  assertEquals(userResultName("backup-app"), "user-result-backup-2dapp");
  assertEquals(userResultName("a@b"), "user-result-a-40b");
});

Deno.test("user_create and user_rotate_secret write user-result under the safe name", async () => {
  const fake = makeFake(async (r) => {
    if (r.path.endsWith("/list-users")) return await encRes({ "a@b": {} });
    return res(200);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written } = makeContext();
    await method("user_rotate_secret").execute({ user: "a@b" }, ctx);
    assertEquals(written[0].spec, "user-result");
    assertEquals(written[0].name, "user-result-a-40b");
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("probe_replication_check counts a 404 as MISSING and throws on any other error", async () => {
  const listing = res(
    200,
    "<ListBucketResult><Contents><Key>.swamp-probe/r/1</Key></Contents>" +
      "<Contents><Key>.swamp-probe/r/2</Key></Contents>" +
      "<IsTruncated>false</IsTruncated></ListBucketResult>",
  );
  let other = 200;
  const fake = makeFake((r) => {
    if (r.query["list-type"] === "2") return listing;
    if (r.path.endsWith("/1")) return res(404);
    return res(other, "", { "x-amz-replication-status": "COMPLETED" });
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written } = makeContext();
    const args = { bucket: "src-bucket", prefix: ".swamp-probe/r/" };
    await method("probe_replication_check").execute(args, ctx);
    assertEquals(written[0].data.counts, { MISSING: 1, COMPLETED: 1 });
    assertEquals(written[0].data.passed, false);
    other = 403;
    await rejects(
      () => method("probe_replication_check").execute(args, ctx),
      /HTTP 403/,
    );
    assertEquals(written.length, 1, "no record from the failed run");
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("probe_replication_write refuses a bucket with COMPLIANCE default retention", async () => {
  const fake = makeFake((r) => {
    if ("object-lock" in r.query) {
      return res(
        200,
        "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>" +
          "<Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>1</Days>" +
          "</DefaultRetention></Rule></ObjectLockConfiguration>",
      );
    }
    return res(200);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx } = makeContext();
    await rejects(
      () =>
        method("probe_replication_write").execute(
          { bucket: "src-bucket", count: 2 },
          ctx,
        ),
      /COMPLIANCE default retention/,
    );
    assert(!fake.calls.some((c) => c.method === "PUT"), "nothing written");
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("bucket_create reports updated when it turns versioning on for an existing bucket", async () => {
  const fake = makeFake((r) => {
    if (r.method === "HEAD") return res(200);
    if (r.method === "GET" && "versioning" in r.query) {
      return res(200, "<VersioningConfiguration></VersioningConfiguration>");
    }
    return res(200);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written } = makeContext();
    await method("bucket_create").execute(
      { name: "backups", versioning: true },
      ctx,
    );
    const puts = fake.calls.filter((c) => c.method === "PUT");
    assertEquals(puts.length, 1);
    assert("versioning" in puts[0].query, "PutBucketVersioning");
    assertEquals(written[0].data.action, "updated");
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("bucket_list writes each bucket's name and tags", async () => {
  const fake = makeFake((r) => {
    if (r.path.endsWith("/datausageinfo")) {
      return res(
        200,
        '{"bucketsUsageInfo":{"media":{"size":5,"objectsCount":1}}}',
      );
    }
    if (r.path.endsWith("/get-bucket-quota")) return res(200, "{}");
    if (r.path === "/") {
      return res(
        200,
        "<ListAllMyBucketsResult><Buckets><Bucket><Name>media</Name>" +
          "<CreationDate>2026-01-01T00:00:00Z</CreationDate></Bucket>" +
          "</Buckets></ListAllMyBucketsResult>",
      );
    }
    if ("tagging" in r.query) {
      return res(200, tagsXml({ "backup-class": "offsite" }));
    }
    return res(404, "<Error><Code>NoSuchConfiguration</Code></Error>");
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written } = makeContext();
    await method("bucket_list").execute({}, ctx);
    assertEquals(written.length, 1);
    assertEquals(written[0].spec, "bucket");
    assertEquals(written[0].data.name, "media");
    assertEquals(written[0].data.tags, { "backup-class": "offsite" });
    assertEquals(written[0].data.sizeBytes, 5);
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("the STS exchange is cached per endpoint and role, not per token alone", async () => {
  const TOKEN = "eyJ.cache-test-token.sig";
  const fake = makeFake((r) => {
    if (r.unsigned) {
      return res(
        200,
        "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>" +
          "<AccessKeyId>K</AccessKeyId><SecretAccessKey>S</SecretAccessKey>" +
          "<SessionToken>T</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration>" +
          "</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>",
      );
    }
    return res(200, "{}");
  });
  __setSiloHttp(fake.fn);
  try {
    const run = async (endpoint: string, roleArn: string) => {
      const { ctx } = makeContext();
      ctx.globalArgs = {
        endpoint,
        webIdentityToken: TOKEN,
        roleArn,
        region: "us-east-1",
        timeoutMs: 30000,
      } as unknown as typeof GLOBALS;
      await method("server_info").execute({}, ctx);
    };
    const exchanges = () => fake.calls.filter((c) => c.unsigned).length;
    await run("http://one:9000", "arn:r1");
    await run("http://one:9000", "arn:r1");
    assertEquals(exchanges(), 1, "same endpoint and role: cached");
    await run("http://two:9000", "arn:r1");
    assertEquals(exchanges(), 2, "another endpoint: exchanged again");
    await run("http://one:9000", "arn:r2");
    assertEquals(exchanges(), 3, "another role: exchanged again");
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("probe_object_lock: a plain delete is refused as locked and a bypass delete succeeds", async () => {
  const fake = makeFake((r) => {
    if ("object-lock" in r.query) {
      return res(
        200,
        "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>",
      );
    }
    if (r.method === "PUT") return res(200, "", { "x-amz-version-id": "v1" });
    if ("versions" in r.query) {
      return res(200, "<ListVersionsResult></ListVersionsResult>");
    }
    if (r.method === "DELETE") {
      return r.headers["x-amz-bypass-governance-retention"] === "true"
        ? res(204)
        : res(
          400,
          "<Error><Code>InvalidRequest</Code><Message>Object is WORM " +
            "protected and cannot be overwritten</Message></Error>",
        );
    }
    return res(500);
  });
  __setSiloHttp(fake.fn);
  try {
    const { ctx, written } = makeContext();
    await method("probe_object_lock").execute({ bucket: "backups" }, ctx);
    const put = fake.calls.find((c) => c.method === "PUT")!;
    assertEquals(put.headers["x-amz-object-lock-mode"], "GOVERNANCE");
    assert(put.path.startsWith("/backups/.swamp-probe/object-lock-"));
    assertEquals(
      (written[0].data.steps as Array<{ ok: boolean }>).map((s) => s.ok),
      [true, true, true],
    );
    assertEquals(written[0].data.passed, true);
    assertEquals(written[0].data.cleanedUp, true);
  } finally {
    __setSiloHttp(null);
  }
});

Deno.test("object_inventory throws when the listing fails or is truncated without a token", async () => {
  for (
    const [answer, re] of [
      [res(500, "<Error><Code>InternalError</Code></Error>"), /HTTP 500/],
      [
        res(
          200,
          "<ListBucketResult><Contents><Key>k</Key><Size>1</Size></Contents>" +
            "<IsTruncated>true</IsTruncated></ListBucketResult>",
        ),
        /no continuation token/,
      ],
    ] as const
  ) {
    const fake = makeFake(() => answer);
    __setSiloHttp(fake.fn);
    try {
      const { ctx, written } = makeContext();
      await rejects(
        () => method("object_inventory").execute({ bucket: "data" }, ctx),
        re,
      );
      assertEquals(written.length, 0);
    } finally {
      __setSiloHttp(null);
    }
  }
});

Deno.test({
  name:
    "object_inventory streams reads: a dropped body and a timeout become read failures and the record is still written",
  // The stalled response is cancelled by the client's abort; the server's
  // side of it may outlive the test by a tick.
  sanitizeOps: false,
  sanitizeResources: false,
  fn: async () => {
    const objects = [
      { key: "good", size: 4 },
      { key: "cut", size: 10 },
      { key: "slow", size: 0 },
    ];
    const listing = "<ListBucketResult>" +
      objects.map((o) =>
        `<Contents><Key>${o.key}</Key><Size>${o.size}</Size><ETag>"e"</ETag></Contents>`
      ).join("") + "<IsTruncated>false</IsTruncated></ListBucketResult>";
    const stop = new AbortController();
    const server = Deno.serve(
      {
        hostname: "127.0.0.1",
        port: 0,
        signal: stop.signal,
        onListen: () => {},
      },
      (req) => {
        const url = new URL(req.url);
        if (url.searchParams.get("list-type") === "2") {
          return new Response(listing);
        }
        const key = url.pathname.split("/").slice(2).join("/");
        if (key === "good") return new Response("abcd");
        if (key === "cut") {
          // Silo on bitrot: 200 sent, then the connection drops mid-body.
          return new Response(
            new ReadableStream({
              start(c) {
                c.enqueue(new TextEncoder().encode("abc"));
                c.error(new Error("bitrot"));
              },
            }),
            { headers: { "content-length": "10" } },
          );
        }
        // "slow": headers, then a body that never finishes.
        return new Response(
          new ReadableStream({
            start(c) {
              c.enqueue(new TextEncoder().encode("x"));
            },
          }),
        );
      },
    );
    try {
      const { ctx, written } = makeContext();
      ctx.globalArgs = {
        ...GLOBALS,
        endpoint: `http://127.0.0.1:${server.addr.port}`,
      };
      await method("object_inventory").execute(
        { bucket: "data", read: true, readTimeoutMs: 300 },
        ctx,
      );
      const d = written[0].data as {
        objectsRead: number;
        readFailures: string[];
        passed: boolean;
      };
      assertEquals(d.objectsRead, 1);
      assertEquals(d.passed, false);
      assertEquals(d.readFailures.length, 2, JSON.stringify(d.readFailures));
      assert(d.readFailures[0].startsWith("cut: "), d.readFailures[0]);
      assert(
        /^slow: .*timed out after 300 ms/.test(d.readFailures[1]),
        d.readFailures[1],
      );
    } finally {
      stop.abort();
      await server.finished;
    }
  },
});
