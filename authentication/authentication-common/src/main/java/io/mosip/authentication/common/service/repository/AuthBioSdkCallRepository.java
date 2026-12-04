package io.mosip.authentication.common.service.repository;

import org.springframework.stereotype.Repository;

import io.mosip.authentication.common.service.entity.AuthBioSdkCallEntity;
import io.mosip.kernel.core.dataaccess.spi.repository.BaseRepository;

/**
 * Repository for entity {@link AuthBioSdkCallEntity}.
 */
@Repository
public interface AuthBioSdkCallRepository extends BaseRepository<AuthBioSdkCallEntity, String> {
}
