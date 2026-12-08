# `@thomas/kopia`

Manage the snapshot sources of a [Kopia](https://kopia.io) server from swamp,
through the API the server's web UI uses (`kopia server start --ui`). Kopia does
not document this API, so the model is written against its source.

Nothing deletes a snapshot, a source or a policy. To stop backing a source up,
set `manual: true`: its snapshots stay. A restore never overwrites anything at
its target, and refuses a target inside one of the server's sources.

## Configuration

```yaml
type: "@thomas/kopia"
globalArguments:
  apiUrl: http://kopia-host:51515
  username: ${{ vault.get(<vault>, kopia/ui_username) }}
  password: ${{ vault.get(<vault>, kopia/ui_password) }}
  timeoutMs: 60000 # reads
  writeTimeoutMs: 600000 # Kopia answers a change only after writing to its repository
  changeWaitMs: 30000 # how long source_ensure waits before leaving a change pending
```

Kopia is slow to write to its repository, and while it does it answers no call
at all, sometimes for many minutes. It carries on with a change after the caller
stops waiting, as its handlers ignore a dropped connection. `source_ensure`
therefore waits `changeWaitMs` for each change. A change still unanswered then
is recorded as `pending`: Kopia usually finishes it on its own, and
`source_list` shows when it has. The sources after it are recorded as `skipped`,
with nothing sent, since Kopia would answer nothing until it is done. Run
`source_ensure` again to send them; sources already added are left alone. The
run still succeeds with `pending` or `skipped` records, so a step that needs the
source to exist should check `source_list` first. A `pending` change is not
certain to land: if the request never reached Kopia, nothing happens, and the
next run sends it again.

Behind a gateway that swaps a bearer token for the UI user's Basic credential,
give `token` in place of `username` and `password`. Kopia accepts only the one
UI user (`--server-username`) on these calls; the server-control user is
refused.

Every call also needs a CSRF token. The model opens a session with `GET /`,
reads the token from the page, and sends it with the session cookie. If the
server has restarted since, it opens a new session once. Sessions are kept per
server and credential.

## Methods

| Method           | What it does                                                                                                                                                                                                                                                              |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `source_list`    | The server's own sources, with status, schedule, ignore rules and last snapshot. Sources other clients wrote are left out.                                                                                                                                                |
| `source_ensure`  | Add each missing source, or set its `ignore` rules and `manual` flag. Reads the policy and writes it back changed, so other settings stay. Unchanged sources are left alone. `snapshotNow` starts a snapshot of each. A change Kopia is slow to answer is left `pending`. |
| `snapshot_start` | Start a snapshot of one source.                                                                                                                                                                                                                                           |
| `snapshot_list`  | A source's snapshots, newest first, with root ids.                                                                                                                                                                                                                        |
| `restore_start`  | Restore the newest (or a named) snapshot, or one `subpath` in it, to a `targetPath` outside every source. Returns the task.                                                                                                                                               |
| `task_get`       | Read a task; `waitSeconds` waits for it to finish.                                                                                                                                                                                                                        |

Paths are as the server sees them, and are cleaned before use (`//`, `.` and a
trailing slash removed); a path containing `..` is refused. Kopia refuses a new
source whose path does not exist on the server.

`source_ensure` reads a policy and writes it back changed. The two calls are not
atomic, so a change made in the UI between them is lost. Adding a source also
starts from any policy already stored for its path, since Kopia sets the new
source's whole policy.

`source` records expire after seven days: a source removed in the UI is no
longer listed, so its last record would otherwise look current.

## Example

Back up one directory, ignoring a cache, and take the first snapshot now:

```sh
swamp behavior run kopia source_ensure --input 'sources:json=[
  {"path": "/data/projects", "ignore": ["node_modules/"]}]' \
  --input snapshotNow=true
```

Restore one directory from the newest snapshot and wait for it:

```sh
swamp behavior run kopia restore_start --input path=/data/projects \
  --input subpath=site --input targetPath=/restore/site
swamp behavior run kopia task_get --input id=<task id> --input waitSeconds=600
```
