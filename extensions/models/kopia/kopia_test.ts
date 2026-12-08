/**
 * Unit tests for the parts of `@thomas/kopia` where an unnoticed bug would be
 * costly: a policy change that drops the rest of the policy (PUT replaces it
 * whole), a source call that reaches every source (an empty filter matches
 * all), the CSRF session, and a restore that could overwrite. No live server;
 * the transport is faked via __setKopiaHttp.
 */
import {
  __setKopiaHttp,
  applyPolicyChanges,
  authHeader,
  type HttpFn,
  type HttpRequest,
  type HttpResponse,
  type Json,
  KopiaTimeoutError,
  model,
  normalisePath,
} from "./kopia.ts";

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

const GLOBALS = {
  apiUrl: "http://kopia:51515",
  username: "ui",
  password: "pw",
  timeoutMs: 60000,
  writeTimeoutMs: 600000,
  changeWaitMs: 30000,
};

const INDEX =
  '<html><head><meta name="kopia-csrf-token" content="tok1" /></head></html>';

function res(status: number, body: unknown = "", headers = {}): HttpResponse {
  return {
    status,
    headers,
    body: typeof body === "string" ? body : JSON.stringify(body),
  };
}

const ME = { userName: "root", host: "kopia-host" };

function sourcesBody(paths: string[]) {
  return {
    localUsername: ME.userName,
    localHost: ME.host,
    sources: [
      ...paths.map((path) => ({
        source: { ...ME, path },
        status: "IDLE",
        schedule: {},
      })),
      // Another client's source in the same repository.
      {
        source: { userName: "x", host: "laptop", path: "/data/remote" },
        status: "REMOTE",
        schedule: {},
      },
    ],
  };
}

/** A fake server: `GET /` opens a session; `routes` answers the API calls. */
function fakeServer(
  routes: (req: HttpRequest) => HttpResponse | undefined,
) {
  const calls: HttpRequest[] = [];
  const fn: HttpFn = (_g, req) => {
    calls.push(req);
    if (req.method === "GET" && req.path === "/") {
      return Promise.resolve(
        res(200, INDEX, { "set-cookie": "Kopia-Session-Cookie=s1; Path=/" }),
      );
    }
    return Promise.resolve(routes(req) ?? res(500, "unexpected call"));
  };
  return { fn, calls };
}

/** Log lines from the last `run`, as `level: message`. */
const logged: string[] = [];

function makeContext() {
  const written: Array<{ spec: string; data: Record<string, unknown> }> = [];
  logged.length = 0;
  const log = (level: string) => (msg: string, props: Json = {}) =>
    logged.push(
      `${level}: ${
        msg.replace(/\{(\w+)\}/g, (_m, k: string) => String(props[k]))
      }`,
    );
  return {
    written,
    context: {
      globalArgs: GLOBALS,
      logger: { info: log("info"), warn: log("warn") },
      writeResource: (
        spec: string,
        _name: string,
        data: Record<string, unknown>,
      ) => {
        written.push({ spec, data });
        return Promise.resolve({ name: _name } as unknown);
      },
    },
  };
}

// deno-lint-ignore no-explicit-any
async function run(method: string, args: unknown, fn: HttpFn): Promise<any> {
  __setKopiaHttp(fn);
  const { context, written } = makeContext();
  try {
    // deno-lint-ignore no-explicit-any
    await (model.methods as any)[method].execute(args, context);
  } finally {
    __setKopiaHttp(null);
  }
  return written;
}

Deno.test("authHeader prefers the gateway token, else Basic", () => {
  assertEquals(authHeader({ ...GLOBALS, token: "jwt" }), "Bearer jwt");
  assertEquals(authHeader(GLOBALS), `Basic ${btoa("ui:pw")}`);
});

Deno.test("applyPolicyChanges keeps the rest of the policy", () => {
  const before = {
    retention: { keepDaily: 14 },
    files: { ignore: ["*.tmp"], oneFileSystem: true },
    scheduling: { intervalSeconds: 3600 },
  };
  assertEquals(
    applyPolicyChanges(before, { ignore: [], manual: true }),
    {
      retention: { keepDaily: 14 },
      files: { oneFileSystem: true },
      scheduling: { intervalSeconds: 3600, manual: true },
    },
  );
  assertEquals(applyPolicyChanges(before, {}), before, "nothing given");
  assertEquals(before.files.ignore, ["*.tmp"], "input not mutated");
});

Deno.test("source_ensure updates an existing source by read-modify-write, with full source keys", async () => {
  const path = "/data/projects/site";
  const existing = {
    retention: { keepDaily: 14 },
    files: { ignore: ["old"] },
  };
  const { fn, calls } = fakeServer((req) => {
    if (req.path === "/api/v1/sources" && req.method === "GET") {
      return res(200, sourcesBody([path]));
    }
    if (req.path === "/api/v1/policy" && req.method === "GET") {
      return res(200, existing);
    }
    if (req.path === "/api/v1/policy" && req.method === "PUT") {
      return res(200, {});
    }
    if (req.path === "/api/v1/sources/upload") {
      return res(200, { sources: { x: { success: true } } });
    }
  });
  const written = await run(
    "source_ensure",
    { sources: [{ path: `${path}/`, ignore: ["new"] }], snapshotNow: true },
    fn,
  );
  const put = calls.find((c) => c.method === "PUT")!;
  assertEquals(JSON.parse(put.body!), {
    retention: { keepDaily: 14 },
    files: { ignore: ["new"] },
  });
  for (
    const c of calls.filter((c) =>
      c.path !== "/" && c.path !== "/api/v1/sources"
    )
  ) {
    assertEquals(c.query, { ...ME, path }, `${c.method} ${c.path} query`);
  }
  assert(
    calls.some((c) => c.path === "/api/v1/sources/upload"),
    "snapshot started",
  );
  for (const c of calls.filter((c) => c.path !== "/")) {
    assertEquals(c.headers.cookie, "Kopia-Session-Cookie=s1");
    assertEquals(c.headers["x-kopia-csrf-token"], "tok1");
  }
  assertEquals(written[0].data.action, "updated");
  // Reads wait timeoutMs; source_ensure waits changeWaitMs for a change.
  for (const c of calls) {
    const want = c.method === "GET" ? 60000 : 30000;
    assertEquals(c.timeoutMs, want, `${c.method} ${c.path} timeout`);
  }
});

Deno.test("source_ensure leaves an unchanged source alone and creates a missing one", async () => {
  const { fn, calls } = fakeServer((req) => {
    if (req.path === "/api/v1/sources" && req.method === "GET") {
      return res(200, sourcesBody(["/data/a"]));
    }
    if (req.path === "/api/v1/policy" && req.method === "GET") {
      return res(400, { code: "NOT_FOUND", error: "policy not found" });
    }
    if (req.path === "/api/v1/sources" && req.method === "POST") {
      return res(200, { snapshotted: false });
    }
  });
  const written = await run(
    "source_ensure",
    { sources: [{ path: "/data/a" }, { path: "/data/b", manual: true }] },
    fn,
  );
  assert(
    !calls.some((c) => c.method === "PUT"),
    "no PUT for an unchanged source",
  );
  const post = calls.find((c) => c.method === "POST")!;
  assertEquals(JSON.parse(post.body!), {
    path: "/data/b",
    createSnapshot: false,
    policy: { scheduling: { manual: true } },
  });
  assertEquals(
    written.map((w: { data: { action: string } }) => w.data.action),
    [
      "unchanged",
      "created",
    ],
  );
});

Deno.test("snapshot_start refuses an unknown source rather than send a wider filter", async () => {
  const { fn, calls } = fakeServer((req) => {
    if (req.path === "/api/v1/sources") {
      return res(200, sourcesBody(["/data/a"]));
    }
  });
  await rejects(
    () => run("snapshot_start", { path: "/data/remote" }, fn),
    /no source/,
  );
  assert(!calls.some((c) => c.path === "/api/v1/sources/upload"));
});

Deno.test("a stale CSRF session is replaced once", async () => {
  let rejected = 0;
  const { fn, calls } = fakeServer((req) => {
    if (req.path === "/api/v1/sources") {
      if (rejected++ === 0) return res(401, "Invalid or missing CSRF token.\n");
      return res(200, sourcesBody([]));
    }
    if (req.path === "/api/v1/policies") return res(200, { policies: [] });
  });
  await run("source_list", {}, fn);
  assertEquals(
    calls.filter((c) => c.path === "/").length,
    2,
    "new session opened",
  );
});

Deno.test("restore_start never overwrites and restores a subpath of the newest snapshot", async () => {
  const path = "/data/projects";
  const { fn, calls } = fakeServer((req) => {
    if (req.path === "/api/v1/sources") return res(200, sourcesBody([path]));
    if (req.path === "/api/v1/snapshots") {
      return res(200, {
        snapshots: [
          { id: "old", startTime: "2026-12-01T00:00:00Z", rootID: "kold" },
          { id: "new", startTime: "2026-12-07T00:00:00Z", rootID: "knew" },
        ],
      });
    }
    if (req.path === "/api/v1/restore") {
      return res(200, { id: "t1", kind: "Restore", status: "RUNNING" });
    }
  });
  await rejects(
    () => run("restore_start", { path, targetPath: `${path}/x` }, fn),
    /inside the source/,
  );
  await rejects(
    () =>
      run("restore_start", {
        path,
        subpath: "../etc",
        targetPath: "/repository/r",
      }, fn),
    /\.\./,
  );
  const written = await run(
    "restore_start",
    { path, subpath: "/matrix/", targetPath: "/repository/r" },
    fn,
  );
  const body = JSON.parse(
    calls.find((c) => c.path === "/api/v1/restore")!.body!,
  );
  assertEquals(body.root, "knew/matrix");
  assertEquals(
    [
      body.fsOutput.overwriteFiles,
      body.fsOutput.overwriteDirectories,
      body.fsOutput.overwriteSymlinks,
    ],
    [false, false, false],
  );
  // Kopia restores at depth 0 and below as `.kopia-entry` placeholders, so an
  // unset depth (0) restores no file at all. Its own server tests send MaxInt32.
  assertEquals(body.options.restoreDirEntryAtDepth, 2147483647);
  assertEquals(written[0].data.id, "t1");
});

Deno.test("source_list reports the newest snapshot, not the status's stale one", async () => {
  const path = "/data/a";
  const { fn, calls } = fakeServer((req) => {
    if (req.path === "/api/v1/sources") {
      const body = sourcesBody([path]);
      // The status still names the previous snapshot.
      Object.assign(body.sources[0], {
        lastSnapshot: { startTime: "2026-12-08T01:00:00Z" },
      });
      return res(200, body);
    }
    if (req.path === "/api/v1/policies") return res(200, { policies: [] });
    if (req.path === "/api/v1/snapshots") {
      return res(200, {
        snapshots: [
          {
            id: "a",
            startTime: "2026-12-08T01:00:00Z",
            endTime: "x",
            rootID: "k1",
          },
          {
            id: "b",
            startTime: "2026-12-08T03:02:00Z",
            endTime: "2026-12-08T03:02:02Z",
            rootID: "k1",
            summary: { files: 34, size: 9, numFailed: 0 },
          },
        ],
      });
    }
  });
  const written = await run("source_list", {}, fn);
  assertEquals(written[0].data.lastSnapshotStart, "2026-12-08T03:02:00Z");
  assertEquals(written[0].data.lastSnapshotFiles, 34);
  // Without `all`, Kopia folds same-content snapshots into the oldest.
  assertEquals(
    calls.find((c) => c.path === "/api/v1/snapshots")!.query.all,
    "1",
  );
});

Deno.test("normalisePath cleans a path and refuses ..", async () => {
  assertEquals(normalisePath("/data//projects/./site/"), "/data/projects/site");
  assertEquals(normalisePath("/"), "/");
  await rejects(() => Promise.resolve(normalisePath("data/x")), /absolute/);
  await rejects(
    () => Promise.resolve(normalisePath("/restore/../data/projects")),
    /\.\./,
  );
});

Deno.test("authHeader refuses missing credentials", async () => {
  await rejects(
    () => Promise.resolve(authHeader({ apiUrl: "http://k" })),
    /token, or username and password/,
  );
});

Deno.test("source_ensure finds an existing source from an unclean path, so never re-adds it", async () => {
  const { fn, calls } = fakeServer((req) => {
    if (req.path === "/api/v1/sources" && req.method === "GET") {
      return res(200, sourcesBody(["/data/projects"]));
    }
    if (req.path === "/api/v1/policy" && req.method === "GET") {
      return res(200, { retention: { keepDaily: 14 } });
    }
  });
  const written = await run(
    "source_ensure",
    { sources: [{ path: "/data//./projects/" }] },
    fn,
  );
  assert(!calls.some((c) => c.method === "POST"), "no POST /sources");
  assertEquals(written[0].data.action, "unchanged");
});

Deno.test("source_ensure adding a source keeps a policy that already exists", async () => {
  const { fn, calls } = fakeServer((req) => {
    if (req.path === "/api/v1/sources" && req.method === "GET") {
      return res(200, sourcesBody([]));
    }
    if (req.path === "/api/v1/policy" && req.method === "GET") {
      return res(200, { retention: { keepDaily: 14 } });
    }
    if (req.path === "/api/v1/sources" && req.method === "POST") {
      return res(200, { snapshotted: false });
    }
  });
  await run(
    "source_ensure",
    { sources: [{ path: "/data/b", manual: true }] },
    fn,
  );
  const post = calls.find((c) => c.method === "POST")!;
  assertEquals(JSON.parse(post.body!).policy, {
    retention: { keepDaily: 14 },
    scheduling: { manual: true },
  });
});

Deno.test("a 404 that is not Kopia's NOT_FOUND is an error, not an empty policy", async () => {
  const { fn, calls } = fakeServer((req) => {
    if (req.path === "/api/v1/sources" && req.method === "GET") {
      return res(200, sourcesBody(["/data/a"]));
    }
    if (req.path === "/api/v1/policy" && req.method === "GET") {
      return res(404, "404 page not found\n");
    }
  });
  await rejects(
    () =>
      run(
        "source_ensure",
        { sources: [{ path: "/data/a", ignore: ["x"] }] },
        fn,
      ),
    /HTTP 404/,
  );
  assert(!calls.some((c) => c.method === "PUT"), "no PUT");
});

Deno.test("a 2xx that is not JSON names the call", async () => {
  const { fn } = fakeServer((req) => {
    if (req.path === "/api/v1/sources") return res(200, "<html>login</html>");
  });
  await rejects(
    () => run("source_list", {}, fn),
    /GET \/api\/v1\/sources answered HTTP 200 with a body that is not JSON/,
  );
});

Deno.test("a missing policy is empty whether Kopia answers 400 or 404, but another 400 is an error", async () => {
  // Kopia's server answers a missing policy with HTTP 400 and code NOT_FOUND;
  // treating only 404 as missing made every new path fail.
  for (const status of [400, 404]) {
    const { fn, calls } = fakeServer((req) => {
      if (req.path === "/api/v1/sources" && req.method === "GET") {
        return res(200, sourcesBody([]));
      }
      if (req.path === "/api/v1/policy" && req.method === "GET") {
        return res(status, { code: "NOT_FOUND", error: "policy not found" });
      }
      if (req.path === "/api/v1/sources" && req.method === "POST") {
        return res(200, { snapshotted: false });
      }
    });
    await run("source_ensure", { sources: [{ path: "/data/new" }] }, fn);
    assert(calls.some((c) => c.method === "POST"), `source added on ${status}`);
  }
  const { fn, calls } = fakeServer((req) => {
    if (req.path === "/api/v1/sources" && req.method === "GET") {
      return res(200, sourcesBody([]));
    }
    if (req.path === "/api/v1/policy" && req.method === "GET") {
      return res(400, { code: "MALFORMED_REQUEST", error: "bad target" });
    }
  });
  await rejects(
    () => run("source_ensure", { sources: [{ path: "/data/new" }] }, fn),
    /HTTP 400\): MALFORMED_REQUEST/,
  );
  assert(!calls.some((c) => c.method === "POST"), "no POST after an error");
});

Deno.test("source_ensure stops on a null policy rather than overwrite it", async () => {
  // Kopia answers 200 null when it fails to read a policy for a reason other
  // than not-found; an existing source must keep its policy.
  for (const existing of [true, false]) {
    const { fn, calls } = fakeServer((req) => {
      if (req.path === "/api/v1/sources" && req.method === "GET") {
        return res(200, sourcesBody(existing ? ["/data/a"] : []));
      }
      if (req.path === "/api/v1/policy" && req.method === "GET") {
        return res(200, null);
      }
      return res(200, {});
    });
    await rejects(
      () =>
        run(
          "source_ensure",
          { sources: [{ path: "/data/a", ignore: ["x"] }] },
          fn,
        ),
      /no policy for \/data\/a/,
    );
    assert(
      !calls.some((c) => c.method === "PUT" || c.method === "POST"),
      `nothing written (existing=${existing})`,
    );
  }
});

Deno.test("NOT_FOUND from a call that does not expect it is an error", async () => {
  // Only the policy read treats NOT_FOUND as empty; a missing task must fail,
  // whichever status Kopia sends it with.
  for (const status of [400, 404]) {
    const { fn } = fakeServer((req) => {
      if (req.path.startsWith("/api/v1/tasks/")) {
        return res(status, { code: "NOT_FOUND", error: "task not found" });
      }
    });
    await rejects(
      () => run("task_get", { id: "t1" }, fn),
      new RegExp(`HTTP ${status}\\): NOT_FOUND`),
    );
  }
});

Deno.test("Kopia's error code and message pass through", async () => {
  const { fn } = fakeServer((req) => {
    if (req.path === "/api/v1/sources" && req.method === "GET") {
      return res(200, sourcesBody([]));
    }
    if (req.path === "/api/v1/policy") {
      return res(400, { code: "NOT_FOUND", error: "policy not found" });
    }
    if (req.path === "/api/v1/sources" && req.method === "POST") {
      return res(400, {
        code: "MALFORMED_REQUEST",
        error: "path does not exist",
      });
    }
  });
  await rejects(
    () => run("source_ensure", { sources: [{ path: "/data/none" }] }, fn),
    /HTTP 400\): MALFORMED_REQUEST: path does not exist/,
  );
});

Deno.test("a sources reply without the server's user and host is an error", async () => {
  const { fn } = fakeServer((req) => {
    if (req.path === "/api/v1/sources") return res(200, { sources: [] });
  });
  await rejects(() => run("source_list", {}, fn), /no localUsername/);
});

Deno.test("a CSRF rejection after a new session is not retried again", async () => {
  const { fn, calls } = fakeServer((req) => {
    if (req.path === "/api/v1/sources") {
      return res(401, "Invalid or missing CSRF token.\n");
    }
  });
  await rejects(() => run("source_list", {}, fn), /HTTP 401/);
  assertEquals(calls.filter((c) => c.path === "/api/v1/sources").length, 2);
});

Deno.test("snapshotNow records a snapshot Kopia declined to start", async () => {
  const { fn } = fakeServer((req) => {
    if (req.path === "/api/v1/sources" && req.method === "GET") {
      return res(200, sourcesBody(["/data/a"]));
    }
    if (req.path === "/api/v1/policy") return res(200, {});
    if (req.path === "/api/v1/sources/upload") {
      return res(200, { sources: { x: { success: false } } });
    }
  });
  const written = await run(
    "source_ensure",
    { sources: [{ path: "/data/a" }], snapshotNow: true },
    fn,
  );
  assertEquals(written[0].data.snapshotStarted, false);
  assert(/did not start/.test(written[0].data.detail), "detail says so");
  assert(
    logged.includes("warn: /data/a: Kopia did not start a snapshot"),
    `warning logged: ${logged}`,
  );
  await rejects(
    () => run("snapshot_start", { path: "/data/a" }, fn),
    /did not start a snapshot/,
  );
});

Deno.test("restore_start refuses a missing snapshot and a target inside any source", async () => {
  const { fn, calls } = fakeServer((req) => {
    if (req.path === "/api/v1/sources") {
      return res(200, sourcesBody(["/data/a", "/data/b"]));
    }
    if (req.path === "/api/v1/snapshots") {
      return res(200, {
        snapshots: [{
          id: "s1",
          startTime: "2026-12-01T00:00:00Z",
          rootID: "k",
        }],
      });
    }
  });
  await rejects(
    () =>
      run("restore_start", {
        path: "/data/a",
        snapshotId: "nope",
        targetPath: "/restore/x",
      }, fn),
    /no snapshot nope/,
  );
  await rejects(
    () =>
      run("restore_start", { path: "/data/a", targetPath: "/data/b/x" }, fn),
    /inside the source \/data\/b/,
  );
  await rejects(
    () =>
      run("restore_start", {
        path: "/data/a",
        targetPath: "/restore/../data/b/x",
      }, fn),
    /\.\./,
  );
  assert(!calls.some((c) => c.path === "/api/v1/restore"), "no restore sent");
});

Deno.test("task_get waits while the task runs, then records the result", async () => {
  let polls = 0;
  const { fn } = fakeServer((req) => {
    if (req.path === "/api/v1/tasks/t1") {
      return res(200, {
        id: "t1",
        kind: "Restore",
        status: polls++ < 1 ? "RUNNING" : "SUCCESS",
      });
    }
  });
  const realSetTimeout = globalThis.setTimeout;
  // Run the 5-second wait at once.
  // deno-lint-ignore no-explicit-any
  (globalThis as any).setTimeout = (f: () => void) => realSetTimeout(f, 0);
  try {
    const written = await run("task_get", { id: "t1", waitSeconds: 60 }, fn);
    assertEquals(written[0].data.status, "SUCCESS");
    assertEquals(polls, 2);
  } finally {
    globalThis.setTimeout = realSetTimeout;
  }
});

Deno.test("a task without an id is an error", async () => {
  const { fn } = fakeServer((req) => {
    if (req.path === "/api/v1/tasks/t1") return res(200, { status: "SUCCESS" });
  });
  await rejects(() => run("task_get", { id: "t1" }, fn), /no id/);
});

Deno.test("source_list maps each source's own ignore rules from /policies", async () => {
  const { fn } = fakeServer((req) => {
    if (req.path === "/api/v1/sources") {
      return res(200, sourcesBody(["/data/a", "/data/b"]));
    }
    if (req.path === "/api/v1/policies") {
      return res(200, {
        policies: [
          { target: { ...ME }, policy: { files: { ignore: ["global"] } } },
          {
            target: { ...ME, path: "/data/b" },
            policy: { files: { ignore: ["*.tmp", "cache/"] } },
          },
        ],
      });
    }
    if (req.path === "/api/v1/snapshots") return res(200, { snapshots: [] });
  });
  const written = await run("source_list", {}, fn);
  assertEquals(
    written.map((w: { data: { path: string; ignore: string[] } }) => [
      w.data.path,
      w.data.ignore,
    ]),
    [["/data/a", []], ["/data/b", ["*.tmp", "cache/"]]],
  );
  assertEquals(logged, ["info: 2 sources"]);
});

Deno.test("snapshot_list records newest first and refuses an entry with no root id", async () => {
  let rootless = false;
  const { fn } = fakeServer((req) => {
    if (req.path === "/api/v1/sources") {
      return res(200, sourcesBody(["/data/a"]));
    }
    if (req.path === "/api/v1/snapshots") {
      return res(200, {
        snapshots: [
          { id: "old", startTime: "2026-12-01T00:00:00Z", rootID: "k1" },
          {
            id: "new",
            startTime: "2026-12-07T00:00:00Z",
            ...(rootless ? {} : { rootID: "k2" }),
          },
        ],
      });
    }
  });
  const written = await run("snapshot_list", { path: "/data/a" }, fn);
  assertEquals(
    written[0].data.snapshots.map((s: { id: string }) => s.id),
    ["new", "old"],
  );
  assertEquals(logged, ["info: /data/a: 2 snapshots"]);
  rootless = true;
  await rejects(
    () => run("snapshot_list", { path: "/data/a" }, fn),
    /no id or root id/,
  );
});

Deno.test("restore_start restores a named older snapshot", async () => {
  const { fn, calls } = fakeServer((req) => {
    if (req.path === "/api/v1/sources") {
      return res(200, sourcesBody(["/data/a"]));
    }
    if (req.path === "/api/v1/snapshots") {
      return res(200, {
        snapshots: [
          { id: "old", startTime: "2026-12-01T00:00:00Z", rootID: "kold" },
          { id: "new", startTime: "2026-12-07T00:00:00Z", rootID: "knew" },
        ],
      });
    }
    if (req.path === "/api/v1/restore") {
      return res(200, { id: "t2", kind: "Restore", status: "RUNNING" });
    }
  });
  await run("restore_start", {
    path: "/data/a",
    snapshotId: "old",
    targetPath: "/restore/a",
  }, fn);
  const body = JSON.parse(
    calls.find((c) => c.path === "/api/v1/restore")!.body!,
  );
  assertEquals(body.root, "kold");
  assertEquals(body.fsOutput.targetPath, "/restore/a");
});

Deno.test("the reachable check passes only when Kopia has a repository", async () => {
  let connected = true;
  const { fn } = fakeServer((req) => {
    if (req.path === "/api/v1/repo/status") return res(200, { connected });
  });
  __setKopiaHttp(fn);
  try {
    const check = model.checks.reachable;
    assertEquals(await check.execute({ globalArgs: GLOBALS }), { pass: true });
    connected = false;
    const r = await check.execute({ globalArgs: GLOBALS });
    assertEquals(r.pass, false);
    assert(/not connected/.test(String(r.errors)), String(r.errors));
  } finally {
    __setKopiaHttp(null);
  }
});

/** Answers like fakeServer, but `stall` requests time out as Kopia's would. */
function stallingServer(
  routes: (req: HttpRequest) => HttpResponse | undefined,
  stall: (req: HttpRequest) => boolean,
) {
  const inner = fakeServer(routes);
  const fn: HttpFn = (g, req) => {
    if (stall(req)) {
      inner.calls.push(req);
      return Promise.reject(
        new KopiaTimeoutError(`Kopia ${req.method} ${req.path} timed out`),
      );
    }
    return inner.fn(g, req);
  };
  return { fn, calls: inner.calls };
}

const missingPolicy = (req: HttpRequest) => {
  if (req.path === "/api/v1/sources" && req.method === "GET") {
    return res(200, sourcesBody(["/data/a"]));
  }
  if (req.path === "/api/v1/policy" && req.method === "GET") {
    return res(400, { code: "NOT_FOUND", error: "policy not found" });
  }
  if (req.path === "/api/v1/sources" && req.method === "POST") {
    return res(200, { snapshotted: true });
  }
  if (req.path === "/api/v1/sources/upload") {
    return res(200, { sources: { x: { success: true } } });
  }
};

Deno.test("an unanswered add is pending, and nothing more is sent while Kopia is busy", async () => {
  const { fn, calls } = stallingServer(
    missingPolicy,
    (r) => r.method === "POST" && r.path === "/api/v1/sources",
  );
  const written = await run(
    "source_ensure",
    {
      sources: [{ path: "/data/b" }, { path: "/data/c" }, { path: "/data/a" }],
      snapshotNow: true,
    },
    fn,
  );
  assertEquals(
    written.map((w: { data: { action: string } }) => w.data.action),
    ["pending", "skipped", "skipped"],
  );
  assertEquals(written[0].data.snapshotStarted, false);
  assert(
    /snapshot requested with it/.test(written[0].data.detail) &&
      /source_list/.test(written[0].data.detail),
    written[0].data.detail,
  );
  assert(
    /busy with adding \/data\/b/.test(written[1].data.detail),
    written[1].data.detail,
  );
  const post = calls.filter((c) => c.method === "POST");
  assertEquals(post.length, 1, "one change sent");
  assertEquals(
    post[0].timeoutMs,
    30000,
    "waits changeWaitMs, not writeTimeoutMs",
  );
  assert(
    !calls.some((c) =>
      c.query.path === "/data/c" || c.query.path === "/data/a"
    ),
    "no call about a skipped source",
  );
  assert(
    !logged.some((l) => /did not start/.test(l)),
    `no 'did not start' for a pending add: ${logged}`,
  );
});

Deno.test("an unanswered snapshot start leaves the source as it was and skips the rest", async () => {
  const { fn, calls } = stallingServer(
    missingPolicy,
    (r) => r.path === "/api/v1/sources/upload",
  );
  const written = await run(
    "source_ensure",
    { sources: [{ path: "/data/a" }, { path: "/data/b" }], snapshotNow: true },
    fn,
  );
  assertEquals(
    written.map((w: { data: { action: string } }) => w.data.action),
    ["unchanged", "skipped"],
  );
  assert(
    /snapshot requested; Kopia had not answered/.test(
      written[0].data.detail,
    ),
    written[0].data.detail,
  );
  assert(
    !calls.some((c) => c.method === "POST" && c.path === "/api/v1/sources"),
  );
});

Deno.test("an unanswered policy change is pending and asks for no snapshot", async () => {
  const { fn, calls } = stallingServer(
    (req) => {
      if (req.path === "/api/v1/sources" && req.method === "GET") {
        return res(200, sourcesBody(["/data/a"]));
      }
      if (req.path === "/api/v1/policy" && req.method === "GET") {
        return res(200, {});
      }
    },
    (r) => r.method === "PUT",
  );
  const written = await run(
    "source_ensure",
    { sources: [{ path: "/data/a", manual: true }], snapshotNow: true },
    fn,
  );
  assertEquals(written[0].data.action, "pending");
  assert(/not requested while Kopia is busy/.test(written[0].data.detail));
  assert(!calls.some((c) => c.path === "/api/v1/sources/upload"));
});

Deno.test("a read Kopia does not answer is still an error, as is a failed change", async () => {
  await rejects(
    () =>
      run(
        "source_ensure",
        { sources: [{ path: "/data/b" }] },
        stallingServer(missingPolicy, (r) => r.path === "/api/v1/policy").fn,
      ),
    /timed out/,
  );
  const broken: HttpFn = (g, req) =>
    req.method === "POST"
      ? Promise.reject(new Error("Kopia POST /api/v1/sources failed: reset"))
      : fakeServer(missingPolicy).fn(g, req);
  await rejects(
    () => run("source_ensure", { sources: [{ path: "/data/b" }] }, broken),
    /reset/,
  );
});

Deno.test("a CSRF retry whose new session times out is an error, not pending", async () => {
  let opened = 0;
  const fn: HttpFn = (_g, req) => {
    if (req.method === "GET" && req.path === "/") {
      opened++;
      if (opened > 1) {
        return Promise.reject(new KopiaTimeoutError("Kopia GET / timed out"));
      }
      return Promise.resolve(
        res(200, INDEX, { "set-cookie": "Kopia-Session-Cookie=s1; Path=/" }),
      );
    }
    if (req.method === "POST") {
      return Promise.resolve(res(401, "invalid CSRF token"));
    }
    return Promise.resolve(missingPolicy(req) ?? res(500, "unexpected call"));
  };
  await rejects(
    () => run("source_ensure", { sources: [{ path: "/data/b" }] }, fn),
    /GET \/ timed out/,
  );
});
