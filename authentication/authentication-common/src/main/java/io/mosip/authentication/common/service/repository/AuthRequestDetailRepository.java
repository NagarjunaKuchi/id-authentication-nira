package io.mosip.authentication.common.service.repository;

import org.springframework.stereotype.Repository;

import io.mosip.authentication.common.service.entity.AuthRequestDetailEntity;
import io.mosip.kernel.core.dataaccess.spi.repository.BaseRepository;

/**
 * Repository for entity {@link AuthRequestDetailEntity}.
 */
@Repository
public interface AuthRequestDetailRepository extends BaseRepository<AuthRequestDetailEntity, String> {
}
