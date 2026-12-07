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

Other properties: `nira.logging.auth-payload.retention-days` (7, sets `expires_dtimes`), `nira.logging.auth-stats.ref-id-salt` (salt for the individual id hash; set it), `nira.logging.auth-payload.masked-fields` and `...partially-masked-fields` (fall back to the old `nira.logging.decrypted-payload.*` names, then to `bioValue,requestSessionKey,sessionKey,requestHMAC,otp,pin,password` / `individualId`), `nira.logging.auth-stats.async.pool-size` (2) and `...queue-capacity` (1000; when full, records are dropped with a warning).

## What is stored
- `auth_request_detail`: one row per request (shape, outcome, error code, failure stage, timing). Endpoint is stored without the licence key and API key; the individual id only as a salted SHA-256 hash.
- `auth_request_bio`: one row per biometric item with device make/model/provider. No biometric data.
- `auth_biosdk_call`: one row per BioSDK `verify()` call from `BioMatcherUtil`: modality, segment counts, sizes, result, latency, exception.
- `auth_request_payload`: masked decrypted request and plaintext response (before signing).

`failure_stage`: `REQUEST_REJECTED`, `UNHANDLED_EXCEPTION` (IDA-MLC-007 from an unhandled exception; `exception_class` holds the cause), `BIOSDK_EXCEPTION`, `BIO_NOT_MATCHED`, `BUSINESS_FAILURE`; null on success.

## Database
- New installs: `db_scripts/mosip_ida/ddl/ida-auth_stats.sql` (included from `ddl.sql`).
- Existing DBs: `db_upgrade_scripts/mosip_ida/sql/NIRA_to_NIRA-B1_upgrade.sql`; rollback `NIRA-B1_to_NIRA_rollback.sql`.
- No purge job exists. Delete expired payloads on a schedule: `DELETE FROM ida.auth_request_payload WHERE expires_dtimes < now() at time zone 'utc';`. Prune the other tables by `request_dtimes` / `call_dtimes`.
