\c mosip_ida

----------------------------------------------Bio SDK call log columns-------------------------------------------------------
-- Used only when nira.logging.bio-sdk.enabled=true together with nira.logging.decrypted-payload.enabled=true;
-- the columns stay empty (null) otherwise. Run before deploying the code: the entity maps both columns.
ALTER TABLE ida.nira_decrypted_payload_log ADD COLUMN IF NOT EXISTS bio_sdk_request text;
ALTER TABLE ida.nira_decrypted_payload_log ADD COLUMN IF NOT EXISTS bio_sdk_response text;

COMMENT ON COLUMN ida.nira_decrypted_payload_log.bio_sdk_request IS 'Bio SDK Request: JSON array, one element per Bio SDK call made while serving the request (modality, flags, sample and record descriptions). Biometric data is not stored unless nira.logging.bio-sdk.include-biometric-data=true. Null when no SDK call was recorded.';
COMMENT ON COLUMN ida.nira_decrypted_payload_log.bio_sdk_response IS 'Bio SDK Response: JSON array, one element per Bio SDK call, paired with bio_sdk_request by seq (outcome MATCH, NO_MATCH or EXCEPTION, result, SDK reply and error text on failure). Null when no SDK call was recorded.';
