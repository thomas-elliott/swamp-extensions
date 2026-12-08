# `@thomas/silo`

Administration of a [Silo](https://github.com/pgsty/silo) (the maintained MinIO
fork) or MinIO deployment from swamp, through its S3 API and its admin API
(`/minio/admin/v3`). Both are signed with AWS Signature V4; there is no bearer
token. Admin calls that carry credentials are encrypted with the caller's secret
key, as `madmin` does, so a stolen request body does not reveal them.

It covers buckets and their settings, replication targets, canned policies and
built-in users. `object_inventory` lists a bucket's objects and can read them
back. The probes write scratch objects under `.swamp-probe/`: most delete every
version they made, and the replication probes leave theirs for `probe_purge`. No
other method reads or writes object data.

Delete methods check their target first. A target that is already gone is
recorded with action `absent` rather than failing, so a delete can be re-run.

A minted secret (from `user_create` or `user_rotate_secret`) is written to the
`user-result` spec and nothing else writes there, so its latest record always
holds the vault reference. Other user changes are recorded on `user-change`.
Each user's record is named `user-result-<user>`, with every character outside
`a-z0-9` written as `-` and its UTF-8 bytes in hex (`backup-app` becomes
`user-result-backup-2dapp`). The vault key is built from that name, so it holds
no `:` and nothing swamp's vault-key sanitiser would change, and no two users
share one.

The observed `bucket`, `policy`, `user` and `remote-target` records expire after
30 days, so one for a deleted target does not stay forever.

## Configuration

```yaml
type: "@thomas/silo"
globalArguments:
  endpoint: http://silo-host:9000 # S3 API base URL; the admin API is on the same port
  accessKey: ${{ vault.get(<vault>, silo/root_user) }}
  secretKey: ${{ vault.get(<vault>, silo/root_password) }}
  region: us-east-1 # must match the server's region, which Silo enforces
  timeoutMs: 30000
resources:
  user-result:
    vaultName: <vault for minted secrets>
```

## Example

Create a bucket for backups that refuses deletes for 30 days, prove the lock
holds, and give an app a user limited to it:

```sh
swamp behavior run silo bucket_create --input name=backups --input objectLock=true
swamp behavior run silo bucket_object_lock_set --input name=backups \
  --input mode=GOVERNANCE --input days=30
swamp behavior run silo probe_object_lock --input bucket=backups
swamp behavior run silo policy_set --input name=backups-rw --input 'document:json={
  "Version": "2012-10-17",
  "Statement": [{ "Effect": "Allow",
    "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
    "Resource": ["arn:aws:s3:::backups", "arn:aws:s3:::backups/*"] }]}'
swamp behavior run silo user_create --input user=backup-app \
  --input 'policies:json=["backups-rw"]'
```

## Signing in with OpenID (STS)

Instead of `accessKey` and `secretKey`, give `webIdentityToken` (a JWT whose
`aud` or `azp` holds the client ID Silo's OpenID provider is configured with)
and `roleArn`. The model exchanges the token with `AssumeRoleWithWebIdentity`
once per run and signs with the temporary credentials; admin bodies are
encrypted with the temporary secret. No Silo secret is stored.

```yaml
globalArguments:
  endpoint: https://silo.example.com
  webIdentityToken: ${{ vault.get(my-oidc-vault, token) }}
  roleArn: arn:minio:iam:us-east-1::role/<id>
```

## Methods

| Method                        | Purpose                                                                                                                                                                                                 |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `server_info`                 | Mode, drives and totals.                                                                                                                                                                                |
| `bucket_list`                 | Every bucket with versioning, object lock, lifecycle rules, replication, quota and usage.                                                                                                               |
| `bucket_get`                  | One bucket, the same fields.                                                                                                                                                                            |
| `object_inventory`            | Count, bytes and a digest of keys, sizes and ETags under a prefix (a mismatch can be false: ETags vary with upload and encryption). `read` streams every object back; failures are recorded per object. |
| `bucket_create`               | Create a bucket, optionally with object lock (only possible at creation) or versioning. Idempotent.                                                                                                     |
| `bucket_versioning_set`       | Enable or suspend versioning.                                                                                                                                                                           |
| `bucket_object_lock_set`      | Default retention for new versions. COMPLIANCE needs `allowCompliance: true`: not even root can undo it.                                                                                                |
| `bucket_lifecycle_set`        | Replace the lifecycle rules; an empty list removes them.                                                                                                                                                |
| `bucket_quota_set`            | Hard quota in bytes; 0 removes it.                                                                                                                                                                      |
| `bucket_tags_set`             | Replace the bucket's tags; an empty set removes them. `bucket_list` and `bucket_get` return them.                                                                                                       |
| `bucket_delete`               | Refuses a bucket holding any object version or delete marker; a missing bucket is `absent`.                                                                                                             |
| `policy_list`                 | Canned policies and their documents.                                                                                                                                                                    |
| `policy_set`                  | Create or replace a canned policy.                                                                                                                                                                      |
| `policy_delete`               | Delete a canned policy; a missing one is `absent`.                                                                                                                                                      |
| `user_list`                   | Built-in users, status and policies.                                                                                                                                                                    |
| `user_create`                 | Create a user with a generated 40-character secret on `user-result` (sensitive, vaulted). Refuses missing policies.                                                                                     |
| `user_rotate_secret`          | Give an existing user a new generated secret, keeping its status and policies; recorded on `user-result`.                                                                                               |
| `user_set_status`             | Enable or disable a user; `unchanged` without a call when it already is.                                                                                                                                |
| `user_delete`                 | Delete a user; a missing one is `absent`.                                                                                                                                                               |
| `policy_attach`               | Attach the canned policies a user lacks; `unchanged` when it has them all.                                                                                                                              |
| `policy_detach`               | Detach the canned policies a user has; `unchanged` when it has none of them.                                                                                                                            |
| `remote_target_list`          | A bucket's replication targets (credentials omitted).                                                                                                                                                   |
| `remote_target_set`           | Add a target, or update the one for that endpoint and bucket in place (always `updated`: secrets can't be compared).                                                                                    |
| `remote_target_delete`        | Remove a target, after checking it belongs to the bucket; a missing one is `absent`.                                                                                                                    |
| `bucket_replication_set`      | Replace replication rules (deletes and delete markers off unless asked); an empty list removes them.                                                                                                    |
| `probe_replication_write`     | Write N scratch objects under a new `.swamp-probe/replication-…/` prefix.                                                                                                                               |
| `probe_replication_check`     | Count objects under a probe prefix by replication status; passes when all are COMPLETED or REPLICA.                                                                                                     |
| `probe_purge`                 | Delete every version under a `.swamp-probe/` prefix, recording counts and refusals; refuses any other prefix.                                                                                           |
| `probe_conditional_write`     | Prove `If-None-Match: *` and `If-Match` on PUT are honoured. Refuses a bucket with default retention.                                                                                                   |
| `probe_signed_content_length` | Prove a bodyless DELETE signed with `content-length: 0` is accepted when a proxy drops that header, as Traefik does.                                                                                    |
| `probe_object_lock`           | Prove a GOVERNANCE-retained version refuses a plain delete and accepts a bypass delete (2-minute retention).                                                                                            |

## Limits

- Admin responses encrypted with ChaCha20-Poly1305 are not decrypted. A server
  uses it only when its CPU lacks AES hardware.
- Silo has no per-bucket `AbortIncompleteMultipartUpload` rule and drops it
  silently, so `bucket_lifecycle_set` does not offer one. Silo removes
  incomplete uploads older than its `api stale_uploads_expiry` (24 hours by
  default) in every bucket.
- Replication status and backlog come from the probes, per object; Silo's
  `replication-metrics` endpoint is not read.
