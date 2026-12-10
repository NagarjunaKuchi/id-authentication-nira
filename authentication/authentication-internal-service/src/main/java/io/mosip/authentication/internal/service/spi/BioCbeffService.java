package io.mosip.authentication.internal.service.spi;

import java.util.Set;

import io.mosip.authentication.core.exception.IdAuthenticationBusinessException;
import io.mosip.authentication.core.indauth.dto.IdType;
import io.mosip.authentication.internal.service.dto.BioCbeffResponseDTO;

/**
 * Builds a CBEFF document from the biometrics cached in ida.identity_cache for an individual,
 * after applying the same checks IDA applies to a stored gallery before it is handed to the Bio SDK.
 */
public interface BioCbeffService {

	/**
	 * @param nin     the individual's id; needed because the zk decryption key depends on it
	 * @param idType  the type of the id
	 * @param include stored entry names to export (e.g. "Face", "Finger_Left IndexFinger"); null or empty = all usable
	 * @return the CBEFF, base64 encoded, with details of what was included or skipped
	 * @throws IdAuthenticationBusinessException ID_NOT_AVAILABLE, BIOMETRIC_MISSING or UNABLE_TO_PROCESS
	 */
	BioCbeffResponseDTO getCbeff(String nin, IdType idType, Set<String> include)
			throws IdAuthenticationBusinessException;
}
