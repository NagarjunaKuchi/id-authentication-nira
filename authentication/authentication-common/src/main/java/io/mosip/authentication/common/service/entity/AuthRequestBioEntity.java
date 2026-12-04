package io.mosip.authentication.common.service.entity;

import java.time.LocalDateTime;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.Table;

import lombok.Data;
import lombok.EqualsAndHashCode;
import lombok.NoArgsConstructor;

/**
 * Entity for the table ida.auth_request_bio.
 */
@NoArgsConstructor
@Data
@EqualsAndHashCode(callSuper = true)
@Table(name = "auth_request_bio", schema = "ida")
@Entity
public class AuthRequestBioEntity extends AuthStatsBaseEntity {

	@Column(name = "auth_request_id")
	private String authRequestId;

	@Column(name = "item_seq")
	private Integer itemSeq;

	@Column(name = "bio_type")
	private String bioType;

	@Column(name = "bio_sub_type")
	private String bioSubType;

	@Column(name = "device_make")
	private String deviceMake;

	@Column(name = "device_model")
	private String deviceModel;

	@Column(name = "device_sub_type")
	private String deviceSubType;

	@Column(name = "device_provider")
	private String deviceProvider;

	@Column(name = "device_provider_id")
	private String deviceProviderId;

	@Column(name = "device_service_version")
	private String deviceServiceVersion;

	@Column(name = "request_dtimes")
	private LocalDateTime requestDtimes;
}
