import { z } from "npm:zod@4";
// Type-only imports, erased at compile time and never bundled. The
// `satisfies ModelDefinition<typeof GlobalArgs>` clause uses them so each method's
// `execute` is contextually typed without an explicit `any`.
import type {
  DataHandle,
  MethodContext,
  ModelDefinition,
} from "jsr:@systeminit/swamp-testing@0.20260521.16";

/**
 * `@thomas/kopia`: snapshot sources of a Kopia server (`kopia server start
 * --ui`) through the API its web UI uses.
 *
 * SCOPE: lists sources with their last snapshot; adds a source or changes its
 * ignore rules and whether it is scheduled; starts a snapshot; lists a
 * source's snapshots; restores a snapshot, or a directory inside one, to a new
 * path; reads a task. Nothing deletes a snapshot, a source or a policy. To
 * stop backing a source up, set `manual: true`: its snapshots are kept.
 * A restore never overwrites: every overwrite option is off, and a target
 * inside one of the server's sources is refused.
 *
 * Auth: the UI user, by HTTP Basic auth (`username`, `password`), or a bearer
 * `token` for a gateway that swaps it for the Basic credential. Every UI call
 * also needs a CSRF token: `GET /` sets the session cookie and embeds the token
 * in `<meta name="kopia-csrf-token">`, and later calls send both.
 *
 * Sources are keyed `userName@host:path`. The methods take the path and use
 * the server's own user and host, from `GET /api/v1/sources`.
 */

// ─────────────────────────── global arguments ───────────────────────────

const GlobalArgs = z.object({
  apiUrl: z.string().describe(
    "Base URL of the Kopia server or of a gateway route to it, e.g. " +
      "http://kopia.example.com:51515 or https://gateway.example.com/kopia",
  ),
  username: z.string().optional().describe(
    "The server's UI user (--server-username). Leave out when using token.",
  ),
  password: z.string().meta({ sensitive: true }).optional().describe(
    "The UI user's password. Supply via vault. Leave out when using token.",
  ),
  token: z.string().meta({ sensitive: true }).optional().describe(
    "A bearer token for a gateway that replaces it with the UI user's Basic " +
      "credential, such as an OIDC access token. Supply via vault.",
  ),
  timeoutMs: z.coerce.number().int().positive().default(60000).describe(
    "Per-request timeout in milliseconds for reads",
  ),
  writeTimeoutMs: z.coerce.number().int().positive().default(600000).describe(
    "Timeout in milliseconds for calls that change something. Kopia answers " +
      "adding a source or changing a policy only after writing to its " +
      "repository, which takes minutes over SFTP just after a restart.",
  ),
  changeWaitMs: z.coerce.number().int().positive().default(30000).describe(
    "How long source_ensure waits for Kopia to answer a change before leaving " +
      "it to finish on its own. Kopia carries on with a change after the " +
      "caller stops waiting, and while it is busy it answers nothing, " +
      "sometimes for many minutes.",
  ),
});

// Resolved global-argument shape. Kept internal: `z.infer` is a "slow type", so
// it must not appear on the public API. The exported seams use {@link Json}.
type GlobalArgsT = z.infer<typeof GlobalArgs>;

const Action = z.enum([
  "created",
  "updated",
  "unchanged",
  "started",
  "observed",
  "pending",
  "skipped",
]);

/** `<spec>:<key>`, with the characters swamp rejects in a data name escaped. */
function dataName(spec: string, key: string): string {
  const safeKey = key
    .replaceAll("%", "%25")
    .replaceAll("/", "%2F")
    .replaceAll("\\", "%5C")
    .replaceAll("\0", "%00")
    .replaceAll("..", ".%2E");
  return `${spec}:${safeKey}`;
}

// ─────────────────────────── resource schemas ───────────────────────────

const SourceInfo = z.object({
  path: z.string(),
  userName: z.string(),
  host: z.string(),
  status: z.string().describe(
    "IDLE | PENDING | UPLOADING | PAUSED | FAILED | REMOTE",
  ),
  manual: z.boolean().describe("True when the source is not scheduled"),
  ignore: z.array(z.string()).describe(
    "Ignore rules set on this source's own policy",
  ),
  lastSnapshotStart: z.string().optional(),
  lastSnapshotEnd: z.string().optional(),
  lastSnapshotFiles: z.number().optional(),
  lastSnapshotBytes: z.number().optional(),
  lastSnapshotErrors: z.number().optional(),
  lastSnapshotIncomplete: z.string().optional(),
  nextSnapshotTime: z.string().optional(),
  currentTask: z.string().optional(),
  action: Action,
  timestamp: z.string(),
});

const SourceResult = z.object({
  path: z.string(),
  action: Action,
  detail: z.string(),
  snapshotStarted: z.boolean(),
  timestamp: z.string(),
});

const SnapshotEntry = z.object({
  id: z.string(),
  startTime: z.string(),
  endTime: z.string(),
  rootId: z.string(),
  files: z.number().optional(),
  dirs: z.number().optional(),
  bytes: z.number().optional(),
  errors: z.number().optional(),
  incomplete: z.string().optional(),
  retention: z.array(z.string()),
  pins: z.array(z.string()),
});

const SnapshotList = z.object({
  path: z.string(),
  snapshots: z.array(SnapshotEntry).describe("Newest first"),
  action: Action,
  timestamp: z.string(),
});

const TaskInfo = z.object({
  id: z.string(),
  kind: z.string(),
  description: z.string(),
  status: z.string().describe(
    "RUNNING | CANCELING | CANCELED | SUCCESS | FAILED",
  ),
  startTime: z.string(),
  endTime: z.string().optional(),
  errorMessage: z.string().optional(),
  counters: z.record(z.string(), z.number()),
  action: Action,
  timestamp: z.string(),
});

// ─────────────────────────── transport seam ───────────────────────────

/** A JSON object: the resolved global args or a request body. */
export type Json = Record<string, unknown>;

/** One HTTP request. */
export interface HttpRequest {
  /** HTTP method. */
  method: string;
  /** Path from the server root, starting with `/`. */
  path: string;
  /** Query parameters. */
  query: Record<string, string>;
  /** Headers to send. */
  headers: Record<string, string>;
  /** JSON request body, already serialised. */
  body?: string;
  /** Timeout in milliseconds for this request. */
  timeoutMs: number;
}

/** One HTTP response. */
export interface HttpResponse {
  /** HTTP status code. */
  status: number;
  /** Response headers, names lowercased. `set-cookie` values joined by `\n`. */
  headers: Record<string, string>;
  /** Response body as text. */
  body: string;
}

/**
 * Transport seam: sends one request and returns the response whatever its
 * status. `g` is typed loosely as {@link Json} so this exported type carries
 * no zod-inferred type. The real transport adds the Authorization header.
 */
export type HttpFn = (g: Json, req: HttpRequest) => Promise<HttpResponse>;

/**
 * Thrown by the transport when Kopia does not answer within the request's
 * timeout. The request may still have reached Kopia, which then carries on
 * with it.
 */
export class KopiaTimeoutError extends Error {}

let _httpOverride: HttpFn | null = null;

/** Test-only seam: substitute the transport. Pass `null` to restore the real one. */
export function __setKopiaHttp(fn: HttpFn | null): void {
  _httpOverride = fn;
  sessions.clear();
}

/** The Authorization header value for these global args. */
export function authHeader(g: Json): string {
  if (typeof g.token === "string" && g.token) return `Bearer ${g.token}`;
  if (typeof g.username === "string" && typeof g.password === "string") {
    return `Basic ${btoa(`${g.username}:${g.password}`)}`;
  }
  throw new Error("set either token, or username and password");
}

async function realHttp(
  g: GlobalArgsT,
  req: HttpRequest,
): Promise<HttpResponse> {
  const base = g.apiUrl.replace(/\/+$/, "");
  const qs = new URLSearchParams(req.query).toString();
  const url = `${base}${req.path}${qs ? `?${qs}` : ""}`;
  const timeoutMs = req.timeoutMs;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: req.method,
      headers: { ...req.headers, authorization: authHeader(g) },
      body: req.body,
      redirect: "manual",
      signal: ctrl.signal,
    });
    const body = await res.text();
    const h: Record<string, string> = {};
    res.headers.forEach((v, k) => (h[k.toLowerCase()] = v));
    const cookies = res.headers.getSetCookie();
    if (cookies.length) h["set-cookie"] = cookies.join("\n");
    return { status: res.status, headers: h, body };
  } catch (e) {
    if (ctrl.signal.aborted) {
      throw new KopiaTimeoutError(
        `Kopia ${req.method} ${req.path} failed: timed out after ${timeoutMs} ms`,
      );
    }
    throw new Error(
      `Kopia ${req.method} ${req.path} failed: ${(e as Error).message}`,
    );
  } finally {
    clearTimeout(timer);
  }
}

function transport(g: GlobalArgsT, req: HttpRequest): Promise<HttpResponse> {
  return (_httpOverride ?? realHttp as HttpFn)(g, req);
}

// ─────────────────────────── session and API calls ───────────────────────────

const SESSION_COOKIE = "Kopia-Session-Cookie";

/** A Kopia UI session: the session cookie and its CSRF token. */
export interface Session {
  /** The `Kopia-Session-Cookie=<value>` pair, sent back as the Cookie header. */
  cookie: string;
  /** The CSRF token from the UI page, sent as `X-Kopia-Csrf-Token`. */
  csrf: string;
}

const sessions = new Map<string, Session>();

/** Sessions are per server and per credential, so two instances never share one. */
function sessionKey(g: GlobalArgsT): string {
  return `${g.apiUrl}\n${authHeader(g)}`;
}

/** The session cookie and the CSRF token in a `GET /` response. */
export function parseSession(res: HttpResponse): Session {
  const cookieLine = (res.headers["set-cookie"] ?? "").split("\n")
    .find((c) => c.startsWith(`${SESSION_COOKIE}=`));
  const cookie = cookieLine?.split(";")[0];
  const m = res.body.match(
    /<meta\s+name="kopia-csrf-token"\s+content="([^"]+)"/,
  );
  if (!cookie || !m) {
    throw new Error(
      `Kopia GET / returned no ${
        cookie ? "CSRF token" : "session cookie"
      } (HTTP ${res.status}): is the server started with --ui?`,
    );
  }
  return { cookie, csrf: m[1] };
}

async function session(g: GlobalArgsT): Promise<Session> {
  const cached = sessions.get(sessionKey(g));
  if (cached) return cached;
  const res = await transport(g, {
    method: "GET",
    path: "/",
    query: {},
    headers: {},
    timeoutMs: g.timeoutMs,
  });
  if (res.status !== 200) throw errorFrom("GET /", res);
  const s = parseSession(res);
  sessions.set(sessionKey(g), s);
  return s;
}

class KopiaError extends Error {
  constructor(message: string, readonly status: number, readonly code: string) {
    super(message);
  }
}

function errorFrom(what: string, res: HttpResponse): KopiaError {
  let code = "";
  let message = res.body.trim().slice(0, 300) || "no body";
  try {
    const j = JSON.parse(res.body) as { code?: string; error?: string };
    code = j.code ?? "";
    message = [code, j.error].filter(Boolean).join(": ") || message;
  } catch { /* plain text, e.g. a 401 */ }
  return new KopiaError(
    `Kopia ${what} failed (HTTP ${res.status}): ${message}`,
    res.status,
    code,
  );
}

/** What {@link api} returns when Kopia has not answered a change in time. */
const PENDING = Symbol("pending");

/**
 * A UI API call. Returns the parsed JSON, or `undefined` when `allowNotFound`
 * and Kopia answers with its NOT_FOUND code. Kopia's server sends that code
 * with HTTP 400 (a missing policy, for one), so the code decides, not the
 * status. A 404 without it, such as a gateway route that does not pass the
 * call on, is an error. With `pendingAfter`, a call Kopia has not answered
 * within that many milliseconds returns {@link PENDING} instead of failing.
 */
async function api(
  g: GlobalArgsT,
  method: string,
  path: string,
  opts: {
    query?: Record<string, string>;
    body?: unknown;
    allowNotFound?: boolean;
    pendingAfter?: number;
  } = {},
): Promise<unknown> {
  // Only the change's own request may end as PENDING. A timeout while opening
  // a session means nothing was sent, so it stays an error.
  const send = async (): Promise<HttpResponse | typeof PENDING> => {
    const s = await session(g);
    const headers: Record<string, string> = {
      cookie: s.cookie,
      "x-kopia-csrf-token": s.csrf,
    };
    if (opts.body !== undefined) headers["content-type"] = "application/json";
    try {
      return await transport(g, {
        method,
        path: `/api/v1/${path}`,
        query: opts.query ?? {},
        headers,
        body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
        timeoutMs: opts.pendingAfter ??
          (method === "GET" ? g.timeoutMs : g.writeTimeoutMs),
      });
    } catch (e) {
      if (opts.pendingAfter !== undefined && e instanceof KopiaTimeoutError) {
        return PENDING;
      }
      throw e;
    }
  };
  let res = await send();
  // A restarted server signs CSRF tokens with a new key, so a cached session
  // stops working. Start a new one once.
  if (res !== PENDING && res.status === 401 && /CSRF/i.test(res.body)) {
    sessions.delete(sessionKey(g));
    res = await send();
  }
  if (res === PENDING) return PENDING;
  const what = `${method} /api/v1/${path}`;
  if (res.status < 200 || res.status >= 300) {
    const err = errorFrom(what, res);
    if (
      (res.status === 400 || res.status === 404) && opts.allowNotFound &&
      err.code === "NOT_FOUND"
    ) {
      return undefined;
    }
    throw err;
  }
  if (!res.body) return {};
  try {
    return JSON.parse(res.body);
  } catch {
    throw new Error(
      `Kopia ${what} answered HTTP ${res.status} with a body that is not ` +
        `JSON: ${res.body.trim().slice(0, 100)}`,
    );
  }
}

// ─────────────────────────── shaping ───────────────────────────

type Ctx = MethodContext<GlobalArgsT>;

function asObj(v: unknown): Record<string, unknown> {
  return v && typeof v === "object" ? v as Record<string, unknown> : {};
}
function asArr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}
function asNum(v: unknown): number | undefined {
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
}
function asStr(v: unknown): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

/**
 * A path as Kopia stores it: absolute and clean, with no empty or `.` segment
 * and no trailing slash. Refuses `..`, which would name a different path than
 * it appears to.
 */
export function normalisePath(p: string): string {
  if (!p.startsWith("/")) throw new Error(`path must be absolute: ${p}`);
  const parts = p.split("/").filter((seg) => seg !== "" && seg !== ".");
  if (parts.includes("..")) throw new Error(`path must not contain ..: ${p}`);
  return `/${parts.join("/")}`;
}

interface Sources {
  userName: string;
  host: string;
  byPath: Map<string, Record<string, unknown>>;
}

async function listSources(g: GlobalArgsT): Promise<Sources> {
  const r = asObj(await api(g, "GET", "sources"));
  const userName = asStr(r.localUsername);
  const host = asStr(r.localHost);
  if (!userName || !host) {
    throw new Error(
      "Kopia GET /api/v1/sources gave no localUsername or localHost",
    );
  }
  const byPath = new Map<string, Record<string, unknown>>();
  for (const s of asArr(r.sources)) {
    const src = asObj(asObj(s).source);
    if (typeof src.path !== "string") {
      throw new Error("Kopia GET /api/v1/sources listed a source with no path");
    }
    // Sources other users or hosts wrote to the repository are listed as
    // REMOTE; this model manages only the server's own.
    if (src.userName === userName && src.host === host) {
      byPath.set(String(src.path), asObj(s));
    }
  }
  return { userName, host, byPath };
}

function sourceQuery(srcs: Sources, path: string): Record<string, string> {
  return { userName: srcs.userName, host: srcs.host, path };
}

/** Asks Kopia to snapshot one source now; true if it says it started. */
async function startSnapshot(
  g: GlobalArgsT,
  srcs: Sources,
  path: string,
  pendingAfter?: number,
): Promise<boolean | typeof PENDING> {
  const r = await api(g, "POST", "sources/upload", {
    query: sourceQuery(srcs, path),
    pendingAfter,
  });
  if (r === PENDING) return PENDING;
  return Object.values(asObj(asObj(r).sources)).some((v) =>
    asObj(v).success === true
  );
}

function shapeSource(
  s: Record<string, unknown>,
  ignore: string[],
  last: z.infer<typeof SnapshotEntry> | undefined,
): z.infer<typeof SourceInfo> {
  const src = asObj(s.source);
  return {
    path: String(src.path),
    userName: String(src.userName),
    host: String(src.host),
    status: String(s.status ?? "UNKNOWN"),
    manual: asObj(s.schedule).manual === true,
    ignore,
    lastSnapshotStart: last?.startTime,
    lastSnapshotEnd: last?.endTime,
    lastSnapshotFiles: last?.files,
    lastSnapshotBytes: last?.bytes,
    lastSnapshotErrors: last?.errors,
    lastSnapshotIncomplete: last?.incomplete,
    nextSnapshotTime: asStr(s.nextSnapshotTime),
    currentTask: asStr(s.currentTask),
    action: "observed",
    timestamp: new Date().toISOString(),
  };
}

/**
 * The policy with `ignore` and `manual` applied. Each is left alone when
 * undefined; an empty ignore list and `manual: false` remove the setting.
 */
export function applyPolicyChanges(
  policy: Json,
  change: { ignore?: string[]; manual?: boolean },
): Json {
  const out: Json = structuredClone(policy);
  if (change.ignore !== undefined) {
    const files = asObj(out.files);
    if (change.ignore.length) files.ignore = [...change.ignore];
    else delete files.ignore;
    if (Object.keys(files).length) out.files = files;
    else delete out.files;
  }
  if (change.manual !== undefined) {
    const sched = asObj(out.scheduling);
    if (change.manual) sched.manual = true;
    else delete sched.manual;
    if (Object.keys(sched).length) out.scheduling = sched;
    else delete out.scheduling;
  }
  return out;
}

function describeChange(
  before: Json,
  after: Json,
): string[] {
  const out: string[] = [];
  const bi = asArr(asObj(before.files).ignore).map(String);
  const ai = asArr(asObj(after.files).ignore).map(String);
  if (JSON.stringify(bi) !== JSON.stringify(ai)) {
    out.push(ai.length ? `ignore ${ai.join(", ")}` : "ignore rules removed");
  }
  const bm = asObj(before.scheduling).manual === true;
  const am = asObj(after.scheduling).manual === true;
  if (bm !== am) out.push(am ? "manual only" : "scheduled");
  return out;
}

function shapeTask(t: Record<string, unknown>): z.infer<typeof TaskInfo> {
  const counters: Record<string, number> = {};
  for (const [k, v] of Object.entries(asObj(t.counters))) {
    const n = asNum(asObj(v).value);
    if (n !== undefined) counters[k] = n;
  }
  const id = asStr(t.id);
  if (!id) throw new Error("Kopia returned a task with no id");
  return {
    id,
    kind: String(t.kind ?? ""),
    description: String(t.description ?? ""),
    status: String(t.status ?? "UNKNOWN"),
    startTime: String(t.startTime ?? ""),
    endTime: asStr(t.endTime),
    errorMessage: asStr(t.errorMessage),
    counters,
    action: "observed",
    timestamp: new Date().toISOString(),
  };
}

// ─────────────────────────── method arguments ───────────────────────────

const SourcePath = z.string().min(1).describe(
  "Absolute path as the Kopia server sees it, e.g. /data/projects",
);

const SourceSpec = z.object({
  path: SourcePath,
  ignore: z.array(z.string().min(1)).optional().describe(
    "Ignore rules (.kopiaignore syntax) for this source's own policy. Replaces " +
      "the existing list; an empty list removes it. Leave out to keep it.",
  ),
  manual: z.boolean().optional().describe(
    "True stops scheduled snapshots and keeps the existing ones; false " +
      "schedules the source again. Leave out to keep the current setting.",
  ),
});

const EnsureArgs = z.object({
  sources: z.array(SourceSpec).min(1).describe(
    "Sources to add or update, each by path",
  ),
  snapshotNow: z.boolean().default(false).describe(
    "Start a snapshot of each source, new or existing, after the change",
  ),
});

const PathArgs = z.object({ path: SourcePath });

const RestoreArgs = z.object({
  path: SourcePath.describe("The source whose snapshot to restore"),
  snapshotId: z.string().optional().describe(
    "Snapshot manifest id, from snapshot_list. Leave out for the newest.",
  ),
  subpath: z.string().optional().describe(
    "A directory or file inside the snapshot to restore alone, relative to " +
      "the source, e.g. site",
  ),
  targetPath: z.string().min(2).describe(
    "Where to restore, as the Kopia server sees it, outside every source. " +
      "Nothing already there is overwritten.",
  ),
});

const TaskArgs = z.object({
  id: z.string().min(1),
  waitSeconds: z.coerce.number().int().min(0).max(3600).default(0).describe(
    "Wait up to this long for the task to finish, checking every 5 seconds",
  ),
});

// ─────────────────────────── model ───────────────────────────

/** The `@thomas/kopia` model definition. */
export const model = {
  type: "@thomas/kopia",
  version: "2026.12.09.1",
  globalArguments: GlobalArgs,
  upgrades: [
    {
      toVersion: "2026.12.08.2",
      description:
        "A policy Kopia reports missing with HTTP 400 is treated as empty, and a null policy stops source_ensure. Global arguments are unchanged.",
      upgradeAttributes: (
        old: Record<string, unknown>,
      ): Record<string, unknown> => old,
    },
    {
      toVersion: "2026.12.09.1",
      description:
        "source_ensure stops waiting on a change after changeWaitMs (new, default 30000) and records it as pending; later sources are skipped while Kopia is busy. Existing global arguments are unchanged.",
      upgradeAttributes: (
        old: Record<string, unknown>,
      ): Record<string, unknown> => old,
    },
  ],
  checks: {
    "reachable": {
      description:
        "Verify the UI API answers with these credentials (GET /api/v1/repo/status)",
      labels: ["live"],
      execute: async (context: Pick<Ctx, "globalArgs">) => {
        const parsed = GlobalArgs.safeParse(context.globalArgs);
        if (!parsed.success) {
          return { pass: false, errors: [z.prettifyError(parsed.error)] };
        }
        const g = parsed.data;
        try {
          const st = asObj(await api(g, "GET", "repo/status"));
          if (st.connected !== true) {
            return {
              pass: false,
              errors: [`Kopia at ${g.apiUrl} is not connected to a repository`],
            };
          }
          return { pass: true };
        } catch (e) {
          return {
            pass: false,
            errors: [
              `Cannot reach Kopia at ${g.apiUrl}: ${(e as Error).message}`,
            ],
          };
        }
      },
    },
  },
  resources: {
    "source": {
      description:
        "A snapshot source, its schedule, ignore rules and last snapshot",
      schema: SourceInfo,
      // An observation: a source removed in the UI is no longer listed, so its
      // last record must not look current for ever.
      lifetime: "7d",
      garbageCollection: 10,
    },
    "source-result": {
      description: "Result of adding or changing a source",
      schema: SourceResult,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    "snapshots": {
      description: "A source's snapshots, newest first",
      schema: SnapshotList,
      lifetime: "1d",
      garbageCollection: 5,
    },
    "task": {
      description: "A server task such as a restore, and its counters",
      schema: TaskInfo,
      lifetime: "7d",
      garbageCollection: 10,
    },
  },
  methods: {
    source_list: {
      description:
        "List the server's own snapshot sources with their status, schedule, " +
        "ignore rules and last snapshot.",
      arguments: z.object({}),
      execute: async (_rawArgs, context) => {
        const g = context.globalArgs;
        const srcs = await listSources(g);
        const pols = asObj(
          await api(g, "GET", "policies", {
            query: { userName: srcs.userName, host: srcs.host },
          }),
        );
        const ignoreByPath = new Map<string, string[]>();
        for (const p of asArr(pols.policies)) {
          const t = asObj(asObj(p).target);
          if (t.path) {
            ignoreByPath.set(
              String(t.path),
              asArr(asObj(asObj(asObj(p).policy).files).ignore).map(String),
            );
          }
        }
        const handles: DataHandle[] = [];
        for (const [path, s] of [...srcs.byPath].sort()) {
          handles.push(
            await context.writeResource(
              "source",
              dataName("source", path),
              // The source status's own last snapshot can lag a finished
              // snapshot, so read the newest from the snapshot list.
              shapeSource(
                s,
                ignoreByPath.get(path) ?? [],
                (await snapshots(g, srcs, path))[0],
              ),
            ),
          );
        }
        context.logger?.info?.("{count} sources", { count: handles.length });
        return { dataHandles: handles };
      },
    },

    source_ensure: {
      description:
        "Add each source that is missing, or set its ignore rules and " +
        "scheduling. Idempotent: an unchanged source is left alone. Reads " +
        "each policy and writes it back changed, so other settings stay. " +
        "Kopia refuses a new path that does not exist on the server. A " +
        "change Kopia has not answered within changeWaitMs is recorded as " +
        "pending, as Kopia usually finishes it on its own, and the sources after it " +
        "are skipped while Kopia is busy: run again to send them.",
      arguments: EnsureArgs,
      execute: async (rawArgs, context) => {
        const a = EnsureArgs.parse(rawArgs);
        const g = context.globalArgs;
        const wait = g.changeWaitMs;
        const specs = a.sources.map((s) => ({
          ...s,
          path: normalisePath(s.path),
        }));
        const seen = new Set<string>();
        for (const s of specs) {
          if (seen.has(s.path)) throw new Error(`source ${s.path} given twice`);
          seen.add(s.path);
        }
        const srcs = await listSources(g);
        const handles: DataHandle[] = [];
        const pendingNote = (what: string) =>
          `${what}; Kopia had not answered after ${wait} ms. It carries on ` +
          "with a change it received, so confirm with source_list";
        // Set once Kopia leaves a change unanswered. While it works on that
        // change it answers nothing else, so no further call is sent.
        let busyWith: string | undefined;
        for (const s of specs) {
          let action: z.infer<typeof Action>;
          let detail: string;
          let started = false;
          if (busyWith) {
            action = "skipped";
            detail = `not sent: Kopia was still busy with ${busyWith}; ` +
              "run again once source_list answers";
          } else {
            const q = sourceQuery(srcs, s.path);
            // Adding a source sets its whole policy, and a policy can exist
            // before its source does, so both paths start from the stored one.
            const stored = await api(g, "GET", "policy", {
              query: q,
              allowNotFound: true,
            });
            // Kopia answers 200 with `null` when reading a policy fails for
            // any reason but "not found". Building on that as if it were empty
            // would replace the source's retention and schedule, so stop.
            if (stored === null) {
              throw new Error(
                `Kopia returned no policy for ${s.path} without saying it is ` +
                  "missing; not changing it",
              );
            }
            const before = asObj(stored);
            if (!srcs.byPath.has(s.path)) {
              const policy = applyPolicyChanges(before, s);
              const r = await api(g, "POST", "sources", {
                body: { path: s.path, createSnapshot: a.snapshotNow, policy },
                pendingAfter: wait,
              });
              const changes = describeChange(before, policy);
              if (r === PENDING) {
                action = "pending";
                busyWith = `adding ${s.path}`;
                detail = pendingNote(
                  [
                    "source sent",
                    ...changes,
                    ...(a.snapshotNow ? ["snapshot requested with it"] : []),
                  ].join("; "),
                );
              } else {
                started = asObj(r).snapshotted === true;
                action = "created";
                detail = ["source added", ...changes].join("; ");
              }
            } else {
              const after = applyPolicyChanges(before, s);
              const changes = describeChange(before, after);
              if (changes.length) {
                const r = await api(g, "PUT", "policy", {
                  query: q,
                  body: after,
                  pendingAfter: wait,
                });
                if (r === PENDING) {
                  action = "pending";
                  busyWith = `the policy of ${s.path}`;
                  detail = pendingNote(`policy sent: ${changes.join("; ")}`);
                } else {
                  action = "updated";
                  detail = changes.join("; ");
                }
              } else {
                action = "unchanged";
                detail = "no change";
              }
              if (a.snapshotNow && !busyWith) {
                const r = await startSnapshot(g, srcs, s.path, wait);
                if (r === PENDING) {
                  busyWith = `a snapshot of ${s.path}`;
                  detail += "; " + pendingNote("snapshot requested");
                } else {
                  started = r;
                }
              } else if (a.snapshotNow) {
                detail += "; snapshot not requested while Kopia is busy";
              }
            }
            if (a.snapshotNow && !started && !busyWith) {
              detail += "; Kopia did not start a snapshot";
              context.logger?.warn?.("{path}: Kopia did not start a snapshot", {
                path: s.path,
              });
            }
          }
          if (action === "pending" || action === "skipped" || busyWith) {
            context.logger?.warn?.("{path}: {detail}", {
              path: s.path,
              detail,
            });
          } else {
            context.logger?.info?.("{path}: {detail}", {
              path: s.path,
              detail,
            });
          }
          handles.push(
            await context.writeResource(
              "source-result",
              dataName("source-result", s.path),
              {
                path: s.path,
                action,
                detail,
                snapshotStarted: started,
                timestamp: new Date().toISOString(),
              },
            ),
          );
        }
        return { dataHandles: handles };
      },
    },

    snapshot_start: {
      description: "Start a snapshot of one existing source now.",
      arguments: PathArgs,
      execute: async (rawArgs, context) => {
        const a = PathArgs.parse(rawArgs);
        const g = context.globalArgs;
        const path = normalisePath(a.path);
        const srcs = await listSources(g);
        if (!srcs.byPath.has(path)) throw new Error(`no source ${path}`);
        if (!(await startSnapshot(g, srcs, path))) {
          throw new Error(`Kopia did not start a snapshot of ${path}`);
        }
        context.logger?.info?.("snapshot of {path} started", { path });
        const handle = await context.writeResource(
          "source-result",
          dataName("source-result", path),
          {
            path,
            action: "started",
            detail: "snapshot started",
            snapshotStarted: true,
            timestamp: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    snapshot_list: {
      description:
        "List one source's snapshots, newest first, with their root ids for restore.",
      arguments: PathArgs,
      execute: async (rawArgs, context) => {
        const a = PathArgs.parse(rawArgs);
        const g = context.globalArgs;
        const path = normalisePath(a.path);
        const srcs = await listSources(g);
        if (!srcs.byPath.has(path)) throw new Error(`no source ${path}`);
        const list = await snapshots(g, srcs, path);
        context.logger?.info?.("{path}: {count} snapshots", {
          path,
          count: list.length,
        });
        const handle = await context.writeResource(
          "snapshots",
          dataName("snapshots", path),
          {
            path,
            snapshots: list,
            action: "observed",
            timestamp: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    restore_start: {
      description:
        "Restore a snapshot, or one directory or file in it, to a path " +
        "outside every source. Never overwrites. Returns the restore task; " +
        "follow it with task_get.",
      arguments: RestoreArgs,
      execute: async (rawArgs, context) => {
        const a = RestoreArgs.parse(rawArgs);
        const g = context.globalArgs;
        const path = normalisePath(a.path);
        const target = normalisePath(a.targetPath);
        const srcs = await listSources(g);
        if (!srcs.byPath.has(path)) throw new Error(`no source ${path}`);
        // Restoring into a source would put the restored files in its next
        // snapshot.
        for (const src of srcs.byPath.keys()) {
          if (target === src || src === "/" || target.startsWith(`${src}/`)) {
            throw new Error(`targetPath ${target} is inside the source ${src}`);
          }
        }
        const all = await snapshots(g, srcs, path);
        const snap = a.snapshotId
          ? all.find((s) => s.id === a.snapshotId)
          : all[0];
        if (!snap) {
          throw new Error(
            a.snapshotId
              ? `no snapshot ${a.snapshotId} of ${path}`
              : `${path} has no snapshots`,
          );
        }
        const sub = (a.subpath ?? "").replace(/^\/+|\/+$/g, "");
        if (sub.split("/").includes("..")) {
          throw new Error(`subpath must not contain ..: ${a.subpath}`);
        }
        const root = sub ? `${snap.rootId}/${sub}` : snap.rootId;
        const r = asObj(
          await api(g, "POST", "restore", {
            body: {
              root,
              fsOutput: {
                targetPath: target,
                overwriteFiles: false,
                overwriteDirectories: false,
                overwriteSymlinks: false,
                ignorePermissionErrors: true,
                writeFilesAtomically: true,
              },
              // Kopia writes `.kopia-entry` placeholders from this depth down, and
              // the zero value restores no file at all; MaxInt32 restores everything.
              options: {
                incremental: false,
                ignoreErrors: false,
                restoreDirEntryAtDepth: 2147483647,
              },
            },
          }),
        );
        const task = shapeTask(r);
        context.logger?.info?.(
          "restore of {path}{sub} from {snap} to {target}: task {id}",
          {
            path,
            sub: sub ? `/${sub}` : "",
            snap: snap.id,
            target,
            id: task.id,
          },
        );
        const handle = await context.writeResource(
          "task",
          dataName("task", task.id),
          { ...task, action: "started" },
        );
        return { dataHandles: [handle] };
      },
    },

    task_get: {
      description:
        "Read a task, such as a restore, optionally waiting for it to finish.",
      arguments: TaskArgs,
      execute: async (rawArgs, context) => {
        const a = TaskArgs.parse(rawArgs);
        const g = context.globalArgs;
        const deadline = Date.now() + a.waitSeconds * 1000;
        let t = asObj(await api(g, "GET", `tasks/${encodeURIComponent(a.id)}`));
        if (
          (t.status === "RUNNING" || t.status === "CANCELING") &&
          a.waitSeconds >= 5
        ) {
          context.logger?.info?.("waiting up to {seconds}s for task {id}", {
            seconds: a.waitSeconds,
            id: a.id,
          });
        }
        while (
          (t.status === "RUNNING" || t.status === "CANCELING") &&
          Date.now() + 5000 <= deadline
        ) {
          await new Promise((r) => setTimeout(r, 5000));
          t = asObj(await api(g, "GET", `tasks/${encodeURIComponent(a.id)}`));
        }
        const task = shapeTask(t);
        context.logger?.info?.("task {id}: {status}", {
          id: task.id,
          status: task.status,
        });
        const handle = await context.writeResource(
          "task",
          dataName("task", a.id),
          task,
        );
        return { dataHandles: [handle] };
      },
    },
  },
} satisfies ModelDefinition<typeof GlobalArgs>;

async function snapshots(
  g: GlobalArgsT,
  srcs: Sources,
  path: string,
): Promise<z.infer<typeof SnapshotEntry>[]> {
  // `all` lists every snapshot. Without it Kopia merges snapshots with the
  // same content into the oldest of them, hiding the newest one's time.
  const r = asObj(
    await api(g, "GET", "snapshots", {
      query: { ...sourceQuery(srcs, path), all: "1" },
    }),
  );
  return asArr(r.snapshots).map((v) => {
    const s = asObj(v);
    const sum = asObj(s.summary);
    const id = asStr(s.id);
    const rootId = asStr(s.rootID);
    if (!id || !rootId) {
      throw new Error(
        `Kopia listed a snapshot of ${path} with no id or root id`,
      );
    }
    return {
      id,
      startTime: String(s.startTime ?? ""),
      endTime: String(s.endTime ?? ""),
      rootId,
      files: asNum(sum.files),
      dirs: asNum(sum.dirs),
      bytes: asNum(sum.size),
      errors: asNum(sum.numFailed),
      incomplete: asStr(s.incomplete),
      retention: asArr(s.retention).map(String),
      pins: asArr(s.pins).map(String),
    };
  }).sort((x, y) => y.startTime.localeCompare(x.startTime));
}
