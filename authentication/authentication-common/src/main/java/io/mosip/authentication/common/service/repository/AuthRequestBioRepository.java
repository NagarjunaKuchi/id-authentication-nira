package io.mosip.authentication.common.service.repository;

import org.springframework.stereotype.Repository;

import io.mosip.authentication.common.service.entity.AuthRequestBioEntity;
import io.mosip.kernel.core.dataaccess.spi.repository.BaseRepository;

/**
 * Repository for entity {@link AuthRequestBioEntity}.
 */
@Repository
public interface AuthRequestBioRepository extends BaseRepository<AuthRequestBioEntity, String> {
}
