# Authentication statistics and payload logging (authentication-service)

Optional, off by default. Replaces the earlier `nira_decrypted_payload_log` writer (removed; an existing table and its data are left in the database).

## Switches (read at startup; restart to change)

| Property | Default | Effect |
|---|---|---|
| `nira.logging.auth-stats.enabled` | `false` | Writes `auth_request_detail`, `auth_request_bio`, `auth_biosdk_call`. |
| `nira.logging.auth-payload.enabled` | `false` | Also writes the masked raw request/response to `auth_request_payload`. Only works when the stats switch is on. |

| stats | payload | result |
|---|---|---|
| off | off | nothing written |
| off | on | nothing written (payload cannot work alone) |
| on | off | statistics only |
| on | on | statistics and raw payload |

## All properties

| Property | Default | Meaning |
|---|---|---|
| `nira.logging.auth-stats.enabled` | `false` | Statistics tables on or off. |
| `nira.logging.auth-payload.enabled` | `false` | Raw payload table. Only works when the stats switch is on. |
| `nira.logging.auth-payload.masked-fields` | `bioValue,requestSessionKey,sessionKey,requestHMAC,otp,pin,password` | JSON field names (any depth, case-insensitive) replaced with `****`. Falls back to the old `nira.logging.decrypted-payload.masked-fields`. |
| `nira.logging.auth-payload.partially-masked-fields` | `individualId` | Fields that keep only their last 4 characters (`****7890`). Falls back to the old `nira.logging.decrypted-payload.partially-masked-fields`. |
| `nira.logging.auth-payload.retention-days` | `7` | Sets `expires_dtimes` on payload rows (minimum 1). |
| `nira.logging.auth-stats.ref-id-salt` | empty | Salt for the SHA-256 hash of the individual id in `auth_request_detail`. Set it. |
| `nira.logging.auth-stats.async.pool-size` | `2` | Writer threads. |
| `nira.logging.auth-stats.async.queue-capacity` | `1000` | Pending writes; when full, new records are dropped with a warning. |

The old `nira.logging.decrypted-payload.enabled` and `...async.*` keys are no longer read.

## Masking and storing an unmasked request

There is no separate "unmasked" switch. Masking is always applied to `auth_request_payload`; what is masked is controlled by the two field lists above.

- To see `individualId` in full, set `nira.logging.auth-payload.partially-masked-fields` to an empty value.
- To see a fully masked field (for example `otp` or `pin`), remove it from `nira.logging.auth-payload.masked-fields`.
- Keep `bioValue`, `requestSessionKey`, `sessionKey` and `requestHMAC` masked: they are large, sensitive and not needed to diagnose failures.
- A body that is not valid JSON is never stored; the placeholder `[PAYLOAD NOT LOGGED: NOT VALID JSON]` is stored instead.
- The statistics tables never hold a raw individual id, only the salted hash. No property changes that.

Example for a troubleshooting environment:
```yaml
nira:
  logging:
    auth-stats:
      enabled: true
      ref-id-salt: <set from your secret store, do not commit>
    auth-payload:
      enabled: true
      retention-days: 3
      masked-fields: bioValue,requestSessionKey,sessionKey,requestHMAC,otp,pin,password
      partially-masked-fields:
```
Production / default: leave both `enabled` keys unset (`false`).

## What is stored
- `auth_request_detail`: one row per request (shape, outcome, error code, failure stage, timing). Endpoint is stored without the licence key and API key; the individual id only as a salted SHA-256 hash.
- `auth_request_bio`: one row per biometric item with device make/model/provider. No biometric data.
- `auth_biosdk_call`: one row per BioSDK `verify()` call from `BioMatcherUtil`: modality, segment counts, sizes, result, latency, exception.
- `auth_request_payload`: masked decrypted request and plaintext response (before signing).

`auth_biosdk_call.call_status`: `MATCHED`, `NOT_MATCHED`, `EXCEPTION`, `SKIPPED_NO_PROBE_DATA`. The last means the probe had no biometric data (or fewer bytes than `ida.biosdk.min-bdb-bytes`, default 1; the Tech5 SDK ignores segments of 10 bytes or fewer, so 11 stops those too), so the SDK was not called and the modality counts as not matched.

`failure_stage`: `REQUEST_REJECTED`, `UNHANDLED_EXCEPTION` (IDA-MLC-007 from an unhandled exception; `exception_class` holds the cause), `BIOSDK_EXCEPTION`, `BIO_NOT_MATCHED`, `BUSINESS_FAILURE`; null on success.

## Database
- New installs: `db_scripts/mosip_ida/ddl/ida-auth_stats.sql` (included from `ddl.sql`).
- Existing DBs: `db_upgrade_scripts/mosip_ida/sql/NIRA_to_NIRA-B1_upgrade.sql`; rollback `NIRA-B1_to_NIRA_rollback.sql`.
- No purge job exists. Delete expired payloads on a schedule: `DELETE FROM ida.auth_request_payload WHERE expires_dtimes < now() at time zone 'utc';`. Prune the other tables by `request_dtimes` / `call_dtimes`.
