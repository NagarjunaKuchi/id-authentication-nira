package io.mosip.authentication.common.service.entity;

import java.time.LocalDateTime;

import javax.persistence.Column;
import javax.persistence.Id;
import javax.persistence.MappedSuperclass;
import javax.persistence.PostLoad;
import javax.persistence.PostPersist;
import javax.persistence.Transient;

import org.springframework.data.domain.Persistable;

import lombok.Data;

/**
 * Common columns of the authentication statistics tables. The primary key is
 * assigned by the application, so {@link Persistable} makes Spring Data issue a
 * plain INSERT instead of SELECT + INSERT.
 */
@Data
@MappedSuperclass
public abstract class AuthStatsBaseEntity implements Persistable<String> {

	@Id
	@Column(name = "id")
	private String id;

	@Column(name = "cr_by")
	private String crBy;

	@Column(name = "cr_dtimes")
	private LocalDateTime crDtimes;

	@Column(name = "upd_by")
	private String updBy;

	@Column(name = "upd_dtimes")
	private LocalDateTime updDtimes;

	@Column(name = "is_deleted")
	private Boolean isDeleted = Boolean.FALSE;

	@Column(name = "del_dtimes")
	private LocalDateTime delDtimes;

	@Transient
	private boolean newEntity = true;

	@Override
	public boolean isNew() {
		return newEntity;
	}

	@PostLoad
	@PostPersist
	void markNotNew() {
		this.newEntity = false;
	}
}
