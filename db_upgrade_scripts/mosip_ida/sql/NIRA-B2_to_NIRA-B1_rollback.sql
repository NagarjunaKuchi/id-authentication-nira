\c mosip_ida

ALTER TABLE ida.nira_decrypted_payload_log DROP COLUMN IF EXISTS bio_sdk_request;
ALTER TABLE ida.nira_decrypted_payload_log DROP COLUMN IF EXISTS bio_sdk_response;
