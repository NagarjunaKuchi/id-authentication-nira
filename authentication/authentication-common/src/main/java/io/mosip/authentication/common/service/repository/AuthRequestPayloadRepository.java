package io.mosip.authentication.common.service.repository;

import org.springframework.stereotype.Repository;

import io.mosip.authentication.common.service.entity.AuthRequestPayloadEntity;
import io.mosip.kernel.core.dataaccess.spi.repository.BaseRepository;

/**
 * Repository for entity {@link AuthRequestPayloadEntity}.
 */
@Repository
public interface AuthRequestPayloadRepository extends BaseRepository<AuthRequestPayloadEntity, String> {
}
