package io.mosip.authentication.internal.service.controller;

import java.util.LinkedHashSet;
import java.util.Set;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import io.mosip.authentication.common.service.helper.AuditHelper;
import io.mosip.authentication.core.constant.AuditEvents;
import io.mosip.authentication.core.constant.AuditModules;
import io.mosip.authentication.core.constant.IdAuthCommonConstants;
import io.mosip.authentication.core.constant.IdAuthenticationErrorConstants;
import io.mosip.authentication.core.exception.IDDataValidationException;
import io.mosip.authentication.core.exception.IdAuthenticationAppException;
import io.mosip.authentication.core.exception.IdAuthenticationBusinessException;
import io.mosip.authentication.core.indauth.dto.IdType;
import io.mosip.authentication.core.logger.IdaLogger;
import io.mosip.authentication.core.util.IdTypeUtil;
import io.mosip.authentication.internal.service.dto.BioCbeffResponseDTO;
import io.mosip.authentication.internal.service.spi.BioCbeffService;
import io.mosip.kernel.core.http.ResponseWrapper;
import io.mosip.kernel.core.logger.spi.Logger;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;

/**
 * Returns the cached biometrics of an individual as a base64 encoded CBEFF document.
 *
 * Unlike {@code IdentityCacheController} this API returns biometric data, so it has its own role
 * ({@code mosip.role.idauth.cbeffexport}) and every call is audited.
 */
@RestController
@Tag(name = "bio-cbeff-controller", description = "Biometric CBEFF export")
public class BioCbeffController {

	private static final Logger logger = IdaLogger.getLogger(BioCbeffController.class);

	private static final String GET_CBEFF = "getCbeff";
	private static final String NIN = "nin";

	@Autowired
	private BioCbeffService bioCbeffService;

	@Autowired
	private IdTypeUtil idTypeUtil;

	@Autowired
	private AuditHelper auditHelper;

	@Value("${ida.api.id.identity.cbeff:ida.identity.cbeff}")
	private String apiId;

	@Value("${ida.api.version.identity.cbeff:1.0}")
	private String apiVersion;

	@PreAuthorize("hasAnyRole(@authorizedRoles.getCbeffexport())")
	@GetMapping(path = "/cache/identity/{nin}/cbeff", produces = MediaType.APPLICATION_JSON_VALUE)
	@Operation(summary = "Retrieve cached biometrics as CBEFF", description = "Returns the biometrics cached against the given NIN as a base64 encoded CBEFF XML, after the same pre-SDK checks IDA applies to a stored gallery.", tags = {
			"bio-cbeff-controller" })
	@ApiResponses(value = {
			@ApiResponse(responseCode = "200", description = "CBEFF built successfully"),
			@ApiResponse(responseCode = "400", description = "Invalid NIN, identity not available, or biometric data missing", content = @Content(schema = @Schema(hidden = true))),
			@ApiResponse(responseCode = "401", description = "Unauthorized", content = @Content(schema = @Schema(hidden = true))),
			@ApiResponse(responseCode = "403", description = "Forbidden", content = @Content(schema = @Schema(hidden = true))),
			@ApiResponse(responseCode = "500", description = "Unable to process the request", content = @Content(schema = @Schema(hidden = true))) })
	public ResponseWrapper<BioCbeffResponseDTO> getCbeff(
			@Parameter(description = "National Identification Number", required = true) @PathVariable(NIN) String nin,
			@Parameter(description = "Optional comma separated stored entries to export, e.g. Face,Iris_Left. Default: all usable entries.") @RequestParam(name = "include", required = false) String include)
			throws IdAuthenticationAppException, IDDataValidationException {

		String auditRefId = UUID.randomUUID().toString();
		IdType idType = IdType.UIN;
		try {
			validateNin(nin);
			idType = idTypeUtil.getIdType(nin);

			BioCbeffResponseDTO result = bioCbeffService.getCbeff(nin, idType, parseInclude(include));

			auditHelper.audit(AuditModules.IDENTITY_CACHE, AuditEvents.RETRIEVE_IDENTITY_CACHE_REQUEST_RESPONSE,
					auditRefId, idType, "cbeff export status : true, BIR count : " + result.getBirCount());

			ResponseWrapper<BioCbeffResponseDTO> wrapper = new ResponseWrapper<>();
			wrapper.setId(apiId);
			wrapper.setVersion(apiVersion);
			wrapper.setResponse(result);
			return wrapper;
		} catch (IdAuthenticationBusinessException e) {
			logger.error(IdAuthCommonConstants.SESSION_ID, this.getClass().getSimpleName(), GET_CBEFF,
					e.getErrorCode() + " - " + e.getErrorText());
			auditHelper.audit(AuditModules.IDENTITY_CACHE, AuditEvents.RETRIEVE_IDENTITY_CACHE_REQUEST_RESPONSE,
					auditRefId, idType, e);
			throw new IdAuthenticationAppException(e.getErrorCode(), e.getErrorText(), e);
		}
	}

	private static Set<String> parseInclude(String include) {
		Set<String> keys = new LinkedHashSet<>();
		if (include != null) {
			for (String k : include.split(",")) {
				if (!k.trim().isEmpty()) {
					keys.add(k.trim());
				}
			}
		}
		return keys;
	}

	private void validateNin(String nin) throws IdAuthenticationBusinessException {
		if (nin == null || nin.trim().isEmpty()) {
			throw new IdAuthenticationBusinessException(
					IdAuthenticationErrorConstants.MISSING_INPUT_PARAMETER.getErrorCode(),
					String.format(IdAuthenticationErrorConstants.MISSING_INPUT_PARAMETER.getErrorMessage(), NIN));
		}
		if (!idTypeUtil.validateUin(nin) && !idTypeUtil.validateHandle(nin)) {
			throw new IdAuthenticationBusinessException(
					IdAuthenticationErrorConstants.INVALID_INPUT_PARAMETER.getErrorCode(),
					String.format(IdAuthenticationErrorConstants.INVALID_INPUT_PARAMETER.getErrorMessage(), NIN));
		}
	}
}
