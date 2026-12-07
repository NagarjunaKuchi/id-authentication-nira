package io.mosip.authentication.common.service.entity;

import java.time.LocalDateTime;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.Table;

import lombok.Data;
import lombok.EqualsAndHashCode;
import lombok.NoArgsConstructor;

/**
 * Entity for the table ida.auth_request_detail.
 */
@NoArgsConstructor
@Data
@EqualsAndHashCode(callSuper = true)
@Table(name = "auth_request_detail", schema = "ida")
@Entity
public class AuthRequestDetailEntity extends AuthStatsBaseEntity {

	@Column(name = "request_trn_id")
	private String requestTrnId;

	@Column(name = "endpoint")
	private String endpoint;

	@Column(name = "requested_entity_id")
	private String requestedEntityId;

	@Column(name = "ref_id_type")
	private String refIdType;

	@Column(name = "ref_id_hash")
	private String refIdHash;

	@Column(name = "is_bio_requested")
	private Boolean isBioRequested;

	@Column(name = "is_otp_requested")
	private Boolean isOtpRequested;

	@Column(name = "is_demo_requested")
	private Boolean isDemoRequested;

	@Column(name = "bio_modalities")
	private String bioModalities;

	@Column(name = "bio_item_count")
	private Integer bioItemCount;

	@Column(name = "finger_count")
	private Integer fingerCount;

	@Column(name = "iris_count")
	private Integer irisCount;

	@Column(name = "face_count")
	private Integer faceCount;

	@Column(name = "http_status")
	private Integer httpStatus;

	@Column(name = "response_status")
	private String responseStatus;

	@Column(name = "error_code")
	private String errorCode;

	@Column(name = "error_message")
	private String errorMessage;

	@Column(name = "failure_stage")
	private String failureStage;

	@Column(name = "exception_class")
	private String exceptionClass;

	@Column(name = "request_dtimes")
	private LocalDateTime requestDtimes;

	@Column(name = "response_dtimes")
	private LocalDateTime responseDtimes;

	@Column(name = "processing_time_ms")
	private Long processingTimeMs;
}
