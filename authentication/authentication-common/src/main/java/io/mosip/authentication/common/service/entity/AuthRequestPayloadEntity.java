package io.mosip.authentication.common.service.entity;

import java.time.LocalDateTime;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.Table;

import lombok.Data;
import lombok.EqualsAndHashCode;
import lombok.NoArgsConstructor;

/**
 * Entity for the table ida.auth_request_payload.
 */
@NoArgsConstructor
@Data
@EqualsAndHashCode(callSuper = true)
@Table(name = "auth_request_payload", schema = "ida")
@Entity
public class AuthRequestPayloadEntity extends AuthStatsBaseEntity {

	@Column(name = "capture_reason")
	private String captureReason;

	@Column(name = "decrypted_request")
	private String decryptedRequest;

	@Column(name = "decrypted_response")
	private String decryptedResponse;

	@Column(name = "request_dtimes")
	private LocalDateTime requestDtimes;

	@Column(name = "expires_dtimes")
	private LocalDateTime expiresDtimes;
}
