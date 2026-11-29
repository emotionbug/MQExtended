# Storage encryption with AWS KMS

The `storage_kms` setting encrypts the data a broker keeps on disk: the saved state of a standalone broker, or a cluster node's Raft snapshots and WAL entry payloads. The broker encrypts with its own data key and stores that key wrapped by an AWS KMS key you choose.

Some things are not covered. Raft indices, votes, node identity, file names and sizes stay readable. Logs, your configuration files, process memory, swap and anything sent to external services are outside this setting. It does not create AWS IAM roles and does not implement the AWS `UpdateEncryptionConfiguration` API.

## Configure

```json
{
  "persistence": true,
  "persistence_location": "/var/lib/mqextended/data",
  "storage_kms": {
    "region": "us-east-1",
    "key_arn": "arn:aws:kms:us-east-1:123456789012:key/01234567-89ab-cdef-0123-456789abcdef",
    "origin": "https://kms.us-east-1.amazonaws.com",
    "envelope_file": "/var/lib/mqextended/keys/standalone.json",
    "credentials": {
      "access_key_id_env": "MQX_KMS_ACCESS_KEY_ID",
      "secret_access_key_env": "MQX_KMS_SECRET_ACCESS_KEY",
      "session_token_env": "MQX_KMS_SESSION_TOKEN"
    }
  }
}
```

Precreate the storage directory and a separate private envelope directory (mode `0700`, owned by the broker user). Start with empty storage; this is **not** an in-place migration of plaintext data. Grant the outbound principal `kms:GenerateDataKey` and `kms:Decrypt` on the exact symmetric key. An optional absolute `ca_file` pins a private HTTPS trust root. Omit `session_token_env` for credentials without a session token. `--test-config` validates the settings without contacting KMS. A normal start contacts the configured origin; the example real AWS origin is not a test fixture.

To restrict a KMS grant further, require `kms:EncryptionContext:purpose` to equal `mqextended-storage-at-rest-v1` and `kms:EncryptionContext:store` to equal that node's absolute `envelope_file`. Use distinct envelope paths when sharing a KMS principal across stores. Credentials need not be able to create, rotate or delete KMS keys.

Before accepting clients, a new standalone broker writes an authenticated empty snapshot; it does not wait for the first autosave to record the encryption mode. If initialization is interrupted after staging begins, restart with the original envelope. On reload, the broker refuses to switch to a destination containing an existing native or Mosquitto database; restart to load that database instead.

## Keys and backups

On first start the broker durably saves only the KMS-wrapped data key in `envelope_file`. On restart KMS must unwrap it before the service can run. Back up that file with the encrypted storage and restore it to the **same absolute path**: the encryption context includes the path. Do not delete the envelope, change its KMS key ARN or lose permission to decrypt it. Deleting the KMS key can make backups permanently unreadable. Removing `storage_kms` does not decrypt an existing store.

The broker keeps the unwrapped data key in process memory while it is running. Revoking KMS access prevents a subsequent start; it does not erase an already running broker's key. Bind credential/key changes by restarting. Authenticated encryption detects modification, not replacement with an older complete backup. Protect backup versions, envelope files and credentials against rollback independently.

## In a cluster

For Raft, configure `storage_kms` on **each** node, set root [`auto_recover`](cluster.md#automatic-recovery) to `false`, leave standalone `persistence` disabled, and give each node its own envelope. The encrypted data key stays local: configure [peer mTLS](cluster.md#configuration) independently to protect traffic.

