# Bio SDK call logging (authentication-service)

Optional, off by default. When on, each biometric match call IDA makes to the Bio SDK is recorded on the existing payload-log row of the same API request, in two extra columns of `ida.nira_decrypted_payload_log`: `bio_sdk_request` (what was sent) and `bio_sdk_response` (what came back, or the exception raised). There is no separate table.

It was added to diagnose `Cannot construct instance of io.mosip.biosdk.client.dto.ErrorDto`, where the SDK replies with a plain list such as `["INVALID_INPUT_PARAMETER"]` that the client library cannot parse.

## It needs the payload log
The SDK calls are attached to the row written by the decrypted-payload log, so both switches must be on:

| Property | Default | Meaning |
|---|---|---|
| `nira.logging.decrypted-payload.enabled` | `false` | Existing switch; writes one row per API request. |
| `nira.logging.bio-sdk.enabled` | `false` | Adds the SDK request and response to that row. Read at startup; restart to change. |
| `nira.logging.bio-sdk.include-biometric-data` | `false` | When `true`, the base64 biometric data (`bdb`) of each sample and record entry is stored too. Raw biometric data in a database table: enable only for a short, controlled investigation, then purge. |

```yaml
nira:
  logging:
    decrypted-payload:
      enabled: true
    bio-sdk:
      enabled: true
      include-biometric-data: false
```

Persistence, the writer thread pool and the queue limit are those of the payload log (`nira.logging.decrypted-payload.async.*`); nothing extra is written on the authentication thread except building the small JSON text.

## Where it records
The call is recorded in `BioMatcherUtil` around `bioProvider.verify(...)`, that is, at the boundary between IDA and the Bio SDK provider. The HTTP request and response inside the SDK client library are not visible from this code. When the library fails to parse the SDK reply, the reply text is recovered from the exception message (Jackson prints it as `[Source: (String)"..."; line: ...]`; long text is truncated by Jackson). If you need the exact wire-level request and response, capture them at the SDK service itself or enable HTTP logging in the client library.

Exceptions are recorded and then rethrown unchanged, so authentication behaves as before.

Limits:
- Only calls made on the thread that serves the HTTP request are attached. A call made on another thread has no request to attach to and is skipped silently.
- Only `authentication-service` writes payload-log rows, so only it records SDK calls. The internal authentication service does not.
- At most 20 SDK calls are recorded per request.

## What is stored
Both columns hold a JSON array with one element per SDK call (one per matched modality), in order. An element of each array carries `seq` and `modality`, so the request and the response of the same call can be paired. Both columns are null when no call was recorded.

`bio_sdk_request` element: `seq`, `modality`, `sdkProvider` (provider class), `requestTimestamp`, `flags` (e.g. `uniqueRefID`), `biometricDataIncluded`, and `sample` / `record` lists. Each list entry has `type`, `subtype`, `formatType`, `bdbLength`, `bdbSha256` and, only with include-biometric-data, `bdb`.

`bio_sdk_response` element: `seq`, `modality`, `outcome` (`MATCH`, `NO_MATCH` or `EXCEPTION`), `responseTimestamp`, `processingTimeMs`, then `result` (true/false) for a normal return, or for an exception `sdkReply` (the SDK reply recovered from the exception, when present), `errorClass` and `errorMessage` (with up to four causes).

The API endpoint, status, timings and the (masked) decrypted request and response are the existing columns of the same row.

## Database
- New installs: `db_scripts/mosip_ida/ddl/ida-nira_decrypted_payload_log.sql` now includes the two columns.
- Existing databases: run `db_upgrade_scripts/mosip_ida/sql/NIRA-B1_to_NIRA-B2_upgrade.sql` (two `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`, safe to run twice); rollback `NIRA-B2_to_NIRA-B1_rollback.sql`. The version names `NIRA-B1` and `NIRA-B2` follow the existing script naming; rename the files if your versions are different.
- Run the upgrade before deploying the code: the entity maps both columns, so a missing column makes the payload-log insert fail (the failed record is dropped and logged; authentication is not affected).
- Purging is the same as for the payload log, for example `DELETE FROM ida.nira_decrypted_payload_log WHERE created_date < now() - interval '7 days'` (`created_date` is indexed).

## Useful queries
```sql
-- requests with an SDK exception, and the SDK reply
SELECT created_date, endpoint, r->>'modality' AS modality, r->>'sdkReply' AS sdk_reply, r->>'errorClass' AS error_class
FROM ida.nira_decrypted_payload_log,
     LATERAL jsonb_array_elements(bio_sdk_response::jsonb) r
WHERE bio_sdk_response IS NOT NULL AND r->>'outcome' = 'EXCEPTION'
ORDER BY created_date DESC;

-- request and response of one call, paired by seq
SELECT q->>'modality' AS modality, q->'sample' AS sample, p->>'outcome' AS outcome, p->>'sdkReply' AS sdk_reply
FROM ida.nira_decrypted_payload_log l,
     LATERAL jsonb_array_elements(l.bio_sdk_request::jsonb) q
LEFT JOIN LATERAL jsonb_array_elements(l.bio_sdk_response::jsonb) p ON p->>'seq' = q->>'seq'
WHERE l.id = '<row id>';
```

## Security and performance
- Default: no biometric content is stored, only lengths and SHA-256 values. Restrict access to the table and purge regularly in any case.
- Off: one boolean check per SDK call.
- Note: the existing `endpoint` column stores the request path as received. For the auth APIs the path contains the MISP licence key and the API key, so treat the table as sensitive.
- `BioMatcherUtil` can write the raw probe and gallery biometric data of every match to `bio-verify-<id>.json` in `java.io.tmpdir` (never deleted). This is OFF by default and only happens when `nira.logging.bio-verify-file.enabled=true`. It contains raw biometric data; do not enable it in production.
