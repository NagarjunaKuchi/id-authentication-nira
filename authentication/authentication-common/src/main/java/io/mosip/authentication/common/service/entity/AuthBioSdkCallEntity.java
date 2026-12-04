package io.mosip.authentication.common.service.entity;

import java.time.LocalDateTime;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.Table;

import lombok.Data;
import lombok.EqualsAndHashCode;
import lombok.NoArgsConstructor;

/**
 * Entity for the table ida.auth_biosdk_call.
 */
@NoArgsConstructor
@Data
@EqualsAndHashCode(callSuper = true)
@Table(name = "auth_biosdk_call", schema = "ida")
@Entity
public class AuthBioSdkCallEntity extends AuthStatsBaseEntity {

	@Column(name = "auth_request_id")
	private String authRequestId;

	@Column(name = "call_seq")
	private Integer callSeq;

	@Column(name = "modality")
	private String modality;

	@Column(name = "probe_segment_count")
	private Integer probeSegmentCount;

	@Column(name = "gallery_segment_count")
	private Integer gallerySegmentCount;

	@Column(name = "probe_bdb_bytes")
	private Integer probeBdbBytes;

	@Column(name = "gallery_bdb_bytes")
	private Integer galleryBdbBytes;

	@Column(name = "call_status")
	private String callStatus;

	@Column(name = "is_matched")
	private Boolean isMatched;

	@Column(name = "exception_class")
	private String exceptionClass;

	@Column(name = "exception_message")
	private String exceptionMessage;

	@Column(name = "latency_ms")
	private Integer latencyMs;

	@Column(name = "call_dtimes")
	private LocalDateTime callDtimes;
}
