\c mosip_ida

----------------------------------------------Decrypted payload log table-------------------------------------------------------
-- Used only when nira.logging.decrypted-payload.enabled=true; the table is harmless (empty) otherwise.
CREATE TABLE IF NOT EXISTS ida.nira_decrypted_payload_log(
	id character varying(36) NOT NULL,
	endpoint character varying(512),
	http_method character varying(10),
	decrypted_request text,
	decrypted_response text,
	response_status character varying(64),
	error_message character varying(4000),
	request_timestamp timestamp NOT NULL,
	response_timestamp timestamp,
	processing_time_ms bigint,
	created_date timestamp NOT NULL,
	CONSTRAINT pk_nira_dpl_id PRIMARY KEY (id)
);

CREATE INDEX IF NOT EXISTS idx_nira_dpl_created_date ON ida.nira_decrypted_payload_log (created_date);

COMMENT ON TABLE ida.nira_decrypted_payload_log IS 'nira_decrypted_payload_log: Optional diagnostic log of decrypted requests and plaintext responses (before signing); sensitive fields are masked.';
COMMENT ON COLUMN ida.nira_decrypted_payload_log.id IS 'ID: System generated unique id of the log record; one record per request.';
COMMENT ON COLUMN ida.nira_decrypted_payload_log.endpoint IS 'Endpoint: Request URI of the API call.';
COMMENT ON COLUMN ida.nira_decrypted_payload_log.http_method IS 'HTTP Method: HTTP method of the API call.';
COMMENT ON COLUMN ida.nira_decrypted_payload_log.decrypted_request IS 'Decrypted Request: JSON of the request after decryption, with sensitive fields masked. Null if decryption failed or the call has no body.';
COMMENT ON COLUMN ida.nira_decrypted_payload_log.decrypted_response IS 'Decrypted Response: Plaintext JSON response before signing, with sensitive fields masked.';
COMMENT ON COLUMN ida.nira_decrypted_payload_log.response_status IS 'Response Status: HTTP status and business outcome, e.g. 200/SUCCESS, 200/FAILED, 200/ERROR.';
COMMENT ON COLUMN ida.nira_decrypted_payload_log.error_message IS 'Error Message: Error code and text when the request failed with an exception.';
COMMENT ON COLUMN ida.nira_decrypted_payload_log.request_timestamp IS 'Request Timestamp: UTC time at which the request was received.';
COMMENT ON COLUMN ida.nira_decrypted_payload_log.response_timestamp IS 'Response Timestamp: UTC time at which the response was generated.';
COMMENT ON COLUMN ida.nira_decrypted_payload_log.processing_time_ms IS 'Processing Time: Total processing time in milliseconds.';
COMMENT ON COLUMN ida.nira_decrypted_payload_log.created_date IS 'Created Date: UTC time at which this record was created.';

GRANT SELECT, INSERT, TRUNCATE, REFERENCES, UPDATE, DELETE ON ida.nira_decrypted_payload_log TO idauser;
GRANT ALL PRIVILEGES ON ida.nira_decrypted_payload_log TO postgres;

----------------------------------------------Authentication statistics tables--------------------------------------------------
-- 1. auth_request_detail : one row per authentication request
-- ---------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ida.auth_request_detail(
	id character varying(36) NOT NULL,
	request_trn_id character varying(64),
	endpoint character varying(512),
	requested_entity_id character varying(36),
	ref_id_type character varying(36),
	ref_id_hash character varying(64),
	is_bio_requested boolean NOT NULL DEFAULT FALSE,
	is_otp_requested boolean NOT NULL DEFAULT FALSE,
	is_demo_requested boolean NOT NULL DEFAULT FALSE,
	bio_modalities character varying(64),
	bio_item_count smallint,
	finger_count smallint,
	iris_count smallint,
	face_count smallint,
	http_status smallint,
	response_status character varying(64),
	error_code character varying(36),
	error_message character varying(4000),
	failure_stage character varying(36),
	exception_class character varying(256),
	request_dtimes timestamp NOT NULL,
	response_dtimes timestamp,
	processing_time_ms bigint,
	cr_by character varying(256) NOT NULL,
	cr_dtimes timestamp NOT NULL,
	upd_by character varying(256),
	upd_dtimes timestamp,
	is_deleted boolean NOT NULL DEFAULT FALSE,
	del_dtimes timestamp,
	CONSTRAINT pk_authreqdtl_id PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ind_authreqdtl_reqdtimes ON ida.auth_request_detail (request_dtimes);
CREATE INDEX IF NOT EXISTS ind_authreqdtl_trnid ON ida.auth_request_detail (request_trn_id, request_dtimes);
CREATE INDEX IF NOT EXISTS ind_authreqdtl_errcode_dtimes ON ida.auth_request_detail (error_code, request_dtimes);
CREATE INDEX IF NOT EXISTS ind_authreqdtl_refidhash ON ida.auth_request_detail (ref_id_hash, request_dtimes);

COMMENT ON TABLE ida.auth_request_detail IS 'Authentication Request Detail : One record per authentication request with its shape (auth types, biometric counts), outcome, failure stage and timing, for statistics and diagnostics. Complements auth_transaction.';
COMMENT ON COLUMN ida.auth_request_detail.id IS 'ID : Unique id of the record; same value as the id of the matching raw payload log record.';
COMMENT ON COLUMN ida.auth_request_detail.request_trn_id IS 'Request Transaction Id : transactionID sent by the client system in the authentication request.';
COMMENT ON COLUMN ida.auth_request_detail.endpoint IS 'Endpoint : Request URI of the authentication API call.';
COMMENT ON COLUMN ida.auth_request_detail.requested_entity_id IS 'Requested Entity Id : ID of the partner through which the authentication request was initiated.';
COMMENT ON COLUMN ida.auth_request_detail.ref_id_type IS 'Reference Id Type : Type of the individual id in the request, for ex., UIN, VID, USERID.';
COMMENT ON COLUMN ida.auth_request_detail.ref_id_hash IS 'Reference Id Hash : Hash of the individual id, so requests of one individual can be grouped without storing the id itself.';
COMMENT ON COLUMN ida.auth_request_detail.is_bio_requested IS 'Is Bio Requested : True if the request carried biometric data.';
COMMENT ON COLUMN ida.auth_request_detail.is_otp_requested IS 'Is OTP Requested : True if the request carried an OTP.';
COMMENT ON COLUMN ida.auth_request_detail.is_demo_requested IS 'Is Demo Requested : True if the request carried demographic data.';
COMMENT ON COLUMN ida.auth_request_detail.bio_modalities IS 'Bio Modalities : Comma separated modalities in the request, for ex., Finger,Iris,Face.';
COMMENT ON COLUMN ida.auth_request_detail.bio_item_count IS 'Bio Item Count : Number of biometric items in the request.';
COMMENT ON COLUMN ida.auth_request_detail.finger_count IS 'Finger Count : Number of finger items in the request.';
COMMENT ON COLUMN ida.auth_request_detail.iris_count IS 'Iris Count : Number of iris items in the request.';
COMMENT ON COLUMN ida.auth_request_detail.face_count IS 'Face Count : Number of face items in the request.';
COMMENT ON COLUMN ida.auth_request_detail.http_status IS 'HTTP Status : HTTP status returned to the client.';
COMMENT ON COLUMN ida.auth_request_detail.response_status IS 'Response Status : HTTP status and business outcome, for ex., 200/SUCCESS, 200/FAILED, 200/ERROR.';
COMMENT ON COLUMN ida.auth_request_detail.error_code IS 'Error Code : First error code returned, for ex., IDA-MLC-007.';
COMMENT ON COLUMN ida.auth_request_detail.error_message IS 'Error Message : Error code and text when the request failed.';
COMMENT ON COLUMN ida.auth_request_detail.failure_stage IS 'Failure Stage : Stage at which the request failed: REQUEST_REJECTED (never reached a decrypted request), UNHANDLED_EXCEPTION (IDA-MLC-007 from an unhandled exception), BIOSDK_EXCEPTION (a BioSDK call threw), BIO_NOT_MATCHED (SDK returned no match), BUSINESS_FAILURE (any other failure). Null on success.';
COMMENT ON COLUMN ida.auth_request_detail.exception_class IS 'Exception Class : Class name of the exception that ended the request, if any.';
COMMENT ON COLUMN ida.auth_request_detail.request_dtimes IS 'Request Datetimestamp : UTC time at which the request was received.';
COMMENT ON COLUMN ida.auth_request_detail.response_dtimes IS 'Response Datetimestamp : UTC time at which the response was generated.';
COMMENT ON COLUMN ida.auth_request_detail.processing_time_ms IS 'Processing Time : Total processing time in milliseconds.';
COMMENT ON COLUMN ida.auth_request_detail.cr_by IS 'Created By : ID or name of the user who create / insert record.';
COMMENT ON COLUMN ida.auth_request_detail.cr_dtimes IS 'Created DateTimestamp : Date and Timestamp when the record is created/inserted.';
COMMENT ON COLUMN ida.auth_request_detail.upd_by IS 'Updated By : ID or name of the user who update the record with new values.';
COMMENT ON COLUMN ida.auth_request_detail.upd_dtimes IS 'Updated DateTimestamp : Date and Timestamp when any of the fields in the record is updated with new values.';
COMMENT ON COLUMN ida.auth_request_detail.is_deleted IS 'IS_Deleted : Flag to indicate whether the record is deleted, True: if the record is deleted and False: if the record is not deleted.';
COMMENT ON COLUMN ida.auth_request_detail.del_dtimes IS 'Deleted DateTimestamp : Date and Timestamp when the record is soft deleted with is_deleted=TRUE.';

-- ---------------------------------------------------------------------------------------------
-- 2. auth_request_bio : one row per biometric item in a request
-- ---------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ida.auth_request_bio(
	id character varying(36) NOT NULL,
	auth_request_id character varying(36) NOT NULL,
	item_seq smallint NOT NULL,
	bio_type character varying(36),
	bio_sub_type character varying(64),
	device_make character varying(128),
	device_model character varying(128),
	device_sub_type character varying(64),
	device_provider character varying(128),
	device_provider_id character varying(128),
	device_service_version character varying(64),
	request_dtimes timestamp NOT NULL,
	cr_by character varying(256) NOT NULL,
	cr_dtimes timestamp NOT NULL,
	upd_by character varying(256),
	upd_dtimes timestamp,
	is_deleted boolean NOT NULL DEFAULT FALSE,
	del_dtimes timestamp,
	CONSTRAINT pk_authreqbio_id PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ind_authreqbio_reqid ON ida.auth_request_bio (auth_request_id);
CREATE INDEX IF NOT EXISTS ind_authreqbio_type_dtimes ON ida.auth_request_bio (bio_type, bio_sub_type, request_dtimes);
CREATE INDEX IF NOT EXISTS ind_authreqbio_device ON ida.auth_request_bio (device_make, device_model, request_dtimes);

COMMENT ON TABLE ida.auth_request_bio IS 'Authentication Request Biometric : One record per biometric item (finger, iris, face) sent in an authentication request, with device details. No biometric data is stored.';
COMMENT ON COLUMN ida.auth_request_bio.id IS 'ID : Unique id of the record.';
COMMENT ON COLUMN ida.auth_request_bio.auth_request_id IS 'Authentication Request Id : Refers auth_request_detail.id.';
COMMENT ON COLUMN ida.auth_request_bio.item_seq IS 'Item Sequence : Position of the item in the request biometrics list, starting at 1.';
COMMENT ON COLUMN ida.auth_request_bio.bio_type IS 'Bio Type : Biometric type sent by the device, for ex., Finger, Iris, Face.';
COMMENT ON COLUMN ida.auth_request_bio.bio_sub_type IS 'Bio Sub Type : Biometric sub type, for ex., Right IndexFinger, Left Thumb, UNKNOWN.';
COMMENT ON COLUMN ida.auth_request_bio.device_make IS 'Device Make : Make of the biometric device from the digital id.';
COMMENT ON COLUMN ida.auth_request_bio.device_model IS 'Device Model : Model of the biometric device from the digital id.';
COMMENT ON COLUMN ida.auth_request_bio.device_sub_type IS 'Device Sub Type : Device sub type from the digital id, for ex., Slab, Single.';
COMMENT ON COLUMN ida.auth_request_bio.device_provider IS 'Device Provider : Device provider name from the digital id.';
COMMENT ON COLUMN ida.auth_request_bio.device_provider_id IS 'Device Provider Id : Device provider id from the digital id.';
COMMENT ON COLUMN ida.auth_request_bio.device_service_version IS 'Device Service Version : Version of the device service that captured the biometric.';
COMMENT ON COLUMN ida.auth_request_bio.request_dtimes IS 'Request Datetimestamp : UTC time at which the parent request was received (kept for date filtering and partitioning).';
COMMENT ON COLUMN ida.auth_request_bio.cr_by IS 'Created By : ID or name of the user who create / insert record.';
COMMENT ON COLUMN ida.auth_request_bio.cr_dtimes IS 'Created DateTimestamp : Date and Timestamp when the record is created/inserted.';
COMMENT ON COLUMN ida.auth_request_bio.upd_by IS 'Updated By : ID or name of the user who update the record with new values.';
COMMENT ON COLUMN ida.auth_request_bio.upd_dtimes IS 'Updated DateTimestamp : Date and Timestamp when any of the fields in the record is updated with new values.';
COMMENT ON COLUMN ida.auth_request_bio.is_deleted IS 'IS_Deleted : Flag to indicate whether the record is deleted, True: if the record is deleted and False: if the record is not deleted.';
COMMENT ON COLUMN ida.auth_request_bio.del_dtimes IS 'Deleted DateTimestamp : Date and Timestamp when the record is soft deleted with is_deleted=TRUE.';

-- ---------------------------------------------------------------------------------------------
-- 3. auth_biosdk_call : one row per BioSDK verify() call made while processing a request
-- ---------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ida.auth_biosdk_call(
	id character varying(36) NOT NULL,
	auth_request_id character varying(36) NOT NULL,
	call_seq smallint NOT NULL,
	modality character varying(36) NOT NULL,
	probe_segment_count smallint,
	gallery_segment_count smallint,
	probe_bdb_bytes integer,
	gallery_bdb_bytes integer,
	call_status character varying(36) NOT NULL,
	is_matched boolean,
	exception_class character varying(256),
	exception_message character varying(1024),
	latency_ms integer,
	call_dtimes timestamp NOT NULL,
	cr_by character varying(256) NOT NULL,
	cr_dtimes timestamp NOT NULL,
	upd_by character varying(256),
	upd_dtimes timestamp,
	is_deleted boolean NOT NULL DEFAULT FALSE,
	del_dtimes timestamp,
	CONSTRAINT pk_authsdkcall_id PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ind_authsdkcall_reqid ON ida.auth_biosdk_call (auth_request_id);
CREATE INDEX IF NOT EXISTS ind_authsdkcall_status_dtimes ON ida.auth_biosdk_call (call_status, call_dtimes);
CREATE INDEX IF NOT EXISTS ind_authsdkcall_modality_dtimes ON ida.auth_biosdk_call (modality, call_dtimes);

COMMENT ON TABLE ida.auth_biosdk_call IS 'Authentication BioSDK Call : One record per biometric SDK verify call made while processing an authentication request; stores counts, sizes, result, latency and any exception. No biometric data is stored.';
COMMENT ON COLUMN ida.auth_biosdk_call.id IS 'ID : Unique id of the record.';
COMMENT ON COLUMN ida.auth_biosdk_call.auth_request_id IS 'Authentication Request Id : Refers auth_request_detail.id.';
COMMENT ON COLUMN ida.auth_biosdk_call.call_seq IS 'Call Sequence : Order of the call within the request, starting at 1.';
COMMENT ON COLUMN ida.auth_biosdk_call.modality IS 'Modality : Modality verified in this call, FINGER, IRIS or FACE.';
COMMENT ON COLUMN ida.auth_biosdk_call.probe_segment_count IS 'Probe Segment Count : Number of probe (request) segments sent in the call.';
COMMENT ON COLUMN ida.auth_biosdk_call.gallery_segment_count IS 'Gallery Segment Count : Number of gallery (stored) segments sent in the call.';
COMMENT ON COLUMN ida.auth_biosdk_call.probe_bdb_bytes IS 'Probe BDB Bytes : Total size in bytes of the probe biometric data sent.';
COMMENT ON COLUMN ida.auth_biosdk_call.gallery_bdb_bytes IS 'Gallery BDB Bytes : Total size in bytes of the gallery biometric data sent.';
COMMENT ON COLUMN ida.auth_biosdk_call.call_status IS 'Call Status : MATCHED, NOT_MATCHED, EXCEPTION, or SKIPPED_NO_PROBE_DATA (SDK not called because the probe carried no usable biometric data; counts as not matched).';
COMMENT ON COLUMN ida.auth_biosdk_call.is_matched IS 'Is Matched : Result returned by the SDK provider; null if an exception occurred.';
COMMENT ON COLUMN ida.auth_biosdk_call.exception_class IS 'Exception Class : Class name of the exception thrown by the call, if any.';
COMMENT ON COLUMN ida.auth_biosdk_call.exception_message IS 'Exception Message : Message of the exception, which carries the vendor error code for client errors.';
COMMENT ON COLUMN ida.auth_biosdk_call.latency_ms IS 'Latency : Time taken by the call in milliseconds.';
COMMENT ON COLUMN ida.auth_biosdk_call.call_dtimes IS 'Call Datetimestamp : UTC time at which the call started.';
COMMENT ON COLUMN ida.auth_biosdk_call.cr_by IS 'Created By : ID or name of the user who create / insert record.';
COMMENT ON COLUMN ida.auth_biosdk_call.cr_dtimes IS 'Created DateTimestamp : Date and Timestamp when the record is created/inserted.';
COMMENT ON COLUMN ida.auth_biosdk_call.upd_by IS 'Updated By : ID or name of the user who update the record with new values.';
COMMENT ON COLUMN ida.auth_biosdk_call.upd_dtimes IS 'Updated DateTimestamp : Date and Timestamp when any of the fields in the record is updated with new values.';
COMMENT ON COLUMN ida.auth_biosdk_call.is_deleted IS 'IS_Deleted : Flag to indicate whether the record is deleted, True: if the record is deleted and False: if the record is not deleted.';
COMMENT ON COLUMN ida.auth_biosdk_call.del_dtimes IS 'Deleted DateTimestamp : Date and Timestamp when the record is soft deleted with is_deleted=TRUE.';


-- ---------------------------------------------------------------------------------------------
-- 4. auth_request_payload : raw masked request/response, captured ON DEMAND only
--    Replaces ida.nira_decrypted_payload_log (no longer written by IDA; an existing table and its data are left in place). Request-level facts (endpoint, status, error, timing)
--    live in auth_request_detail; only the raw bodies are kept here. Same id as auth_request_detail.id.
-- ---------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ida.auth_request_payload(
	id character varying(36) NOT NULL,
	capture_reason character varying(36) NOT NULL,
	decrypted_request text,
	decrypted_response text,
	request_dtimes timestamp NOT NULL,
	expires_dtimes timestamp NOT NULL,
	cr_by character varying(256) NOT NULL,
	cr_dtimes timestamp NOT NULL,
	upd_by character varying(256),
	upd_dtimes timestamp,
	is_deleted boolean NOT NULL DEFAULT FALSE,
	del_dtimes timestamp,
	CONSTRAINT pk_authreqpld_id PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ind_authreqpld_reqdtimes ON ida.auth_request_payload (request_dtimes);
CREATE INDEX IF NOT EXISTS ind_authreqpld_expires ON ida.auth_request_payload (expires_dtimes);

COMMENT ON TABLE ida.auth_request_payload IS 'Authentication Request Payload : Optional, on-demand diagnostic copy of the decrypted authentication request and plaintext response (before signing) with sensitive fields masked. Short retention.';
COMMENT ON COLUMN ida.auth_request_payload.id IS 'ID : Same id as auth_request_detail.id; one record per captured request.';
COMMENT ON COLUMN ida.auth_request_payload.capture_reason IS 'Capture Reason : Why this request was captured. Currently always ALL (captured while nira.logging.auth-payload.enabled=true).';
COMMENT ON COLUMN ida.auth_request_payload.decrypted_request IS 'Decrypted Request : JSON of the request after decryption, with sensitive fields masked. Null if decryption failed or the call has no body.';
COMMENT ON COLUMN ida.auth_request_payload.decrypted_response IS 'Decrypted Response : Plaintext JSON response before signing, with sensitive fields masked.';
COMMENT ON COLUMN ida.auth_request_payload.request_dtimes IS 'Request Datetimestamp : UTC time at which the request was received.';
COMMENT ON COLUMN ida.auth_request_payload.expires_dtimes IS 'Expires Datetimestamp : UTC time after which the record may be purged by the retention job.';
COMMENT ON COLUMN ida.auth_request_payload.cr_by IS 'Created By : ID or name of the user who create / insert record.';
COMMENT ON COLUMN ida.auth_request_payload.cr_dtimes IS 'Created DateTimestamp : Date and Timestamp when the record is created/inserted.';
COMMENT ON COLUMN ida.auth_request_payload.upd_by IS 'Updated By : ID or name of the user who update the record with new values.';
COMMENT ON COLUMN ida.auth_request_payload.upd_dtimes IS 'Updated DateTimestamp : Date and Timestamp when any of the fields in the record is updated with new values.';
COMMENT ON COLUMN ida.auth_request_payload.is_deleted IS 'IS_Deleted : Flag to indicate whether the record is deleted, True: if the record is deleted and False: if the record is not deleted.';
COMMENT ON COLUMN ida.auth_request_payload.del_dtimes IS 'Deleted DateTimestamp : Date and Timestamp when the record is soft deleted with is_deleted=TRUE.';


GRANT SELECT, INSERT, TRUNCATE, REFERENCES, UPDATE, DELETE ON ida.auth_request_detail TO idauser;
GRANT ALL PRIVILEGES ON ida.auth_request_detail TO postgres;
GRANT SELECT, INSERT, TRUNCATE, REFERENCES, UPDATE, DELETE ON ida.auth_request_bio TO idauser;
GRANT ALL PRIVILEGES ON ida.auth_request_bio TO postgres;
GRANT SELECT, INSERT, TRUNCATE, REFERENCES, UPDATE, DELETE ON ida.auth_biosdk_call TO idauser;
GRANT ALL PRIVILEGES ON ida.auth_biosdk_call TO postgres;
GRANT SELECT, INSERT, TRUNCATE, REFERENCES, UPDATE, DELETE ON ida.auth_request_payload TO idauser;
GRANT ALL PRIVILEGES ON ida.auth_request_payload TO postgres;
