package io.mosip.authentication.internal.service.impl;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.fasterxml.jackson.databind.ObjectMapper;

import io.mosip.authentication.common.service.entity.IdentityEntity;
import io.mosip.authentication.common.service.impl.IdServiceImpl;
import io.mosip.authentication.common.service.repository.IdentityCacheRepository;
import io.mosip.authentication.common.service.transaction.manager.IdAuthSecurityManager;
import io.mosip.authentication.common.service.util.BiometricGallerySanitizer;
import io.mosip.authentication.core.constant.IdAuthCommonConstants;
import io.mosip.authentication.core.constant.IdAuthenticationErrorConstants;
import io.mosip.authentication.core.exception.IdAuthenticationBusinessException;
import io.mosip.authentication.core.indauth.dto.IdType;
import io.mosip.authentication.core.logger.IdaLogger;
import io.mosip.authentication.core.spi.bioauth.CbeffDocType;
import io.mosip.authentication.internal.service.dto.BioCbeffResponseDTO;
import io.mosip.authentication.internal.service.dto.BioSegmentRemarkDTO;
import io.mosip.authentication.internal.service.spi.BioCbeffService;
import io.mosip.kernel.biometrics.entities.BDBInfo;
import io.mosip.kernel.biometrics.entities.BIR;
import io.mosip.kernel.biometrics.spi.CbeffUtil;
import io.mosip.kernel.core.logger.spi.Logger;

/**
 * Builds the CBEFF export. Unlike the authentication flow, which silently drops unusable gallery segments before the
 * Bio SDK, this API reports on every stored entry and segment ({@code segments}, with a remarks column) so that
 * problems such as "BDB is null" are visible. The same rules are used to decide what is usable
 * ({@link BiometricGallerySanitizer#hasBdb}, BDB info with a type and a format), see
 * {@code IdInfoFetcherImpl#getCbeffValuesForCbeffDocType} and {@code BioMatcherUtil}:
 * <ul>
 * <li>record missing/deleted/expired, no bio_data, or a requested entry that is not stored: error
 * (ID_NOT_AVAILABLE / BIOMETRIC_MISSING);</li>
 * <li>an entry with no value, unparseable CBEFF, or no segment of its modality: remark, entry left out;</li>
 * <li>a segment with a null or empty BDB, or without BDB info/type/format: remark, segment left out of the CBEFF;</li>
 * <li>if nothing usable remains, the call still succeeds with {@code cbeff = null}, {@code birCount = 0} and the
 * remarks explaining why.</li>
 * </ul>
 * The faceRawImage entry is never exported, as IDA never uses it for matching.
 */
@Service
public class BioCbeffServiceImpl implements BioCbeffService {

	private static final Logger logger = IdaLogger.getLogger(BioCbeffServiceImpl.class);

	private static final String GET_CBEFF = "getCbeff";
	private static final String ANY_BIOMETRIC = "biometric";

	@Autowired
	private IdServiceImpl idService;

	@Autowired
	private IdentityCacheRepository identityRepo;

	@Autowired
	private IdAuthSecurityManager securityManager;

	@Autowired
	private CbeffUtil cbeffUtil;

	@Autowired
	private ObjectMapper mapper;

	@Override
	@SuppressWarnings("unchecked")
	public BioCbeffResponseDTO getCbeff(String nin, IdType idType, Set<String> include)
			throws IdAuthenticationBusinessException {
		IdentityEntity entity = loadEntity(nin, idType);

		byte[] storedBytes = entity.getBiometricData();
		if (storedBytes == null || storedBytes.length == 0) {
			throw missing(ANY_BIOMETRIC, null);
		}
		Map<String, String> stored;
		try {
			stored = mapper.readValue(storedBytes, Map.class);
		} catch (IOException e) {
			logger.error(IdAuthCommonConstants.SESSION_ID, getClass().getSimpleName(), GET_CBEFF,
					"stored bio_data is not a valid JSON map: " + e.getClass().getSimpleName());
			throw missing(ANY_BIOMETRIC, e);
		}

		List<String> keys = selectKeys(stored, include);

		// ID-specific zero-knowledge decryption, exactly as the authentication flow does it
		Map<String, Object> identity = idService.getIdentity(nin, true, idType, new LinkedHashSet<>(keys));
		Map<String, Object> decrypted = lowerCased((Map<String, Object>) identity.get("biometrics"));

		List<BIR> birs = new ArrayList<>();
		List<String> included = new ArrayList<>();
		List<String> skipped = new ArrayList<>();
		List<BioSegmentRemarkDTO> report = new ArrayList<>();

		for (String key : keys) {
			Object value = decrypted.get(key.toLowerCase(Locale.ROOT));
			if (value == null || String.valueOf(value).trim().isEmpty()) {
				report.add(entryRemark(key, "Decrypted value is null or blank"));
				skipped.add(key);
				continue;
			}
			List<BIR> usable = inspectEntry(key, modalityOf(key), String.valueOf(value), report);
			if (usable.isEmpty()) {
				skipped.add(key);
				continue;
			}
			birs.addAll(usable);
			included.add(key);
		}

		String cbeffBase64 = null;
		if (!birs.isEmpty()) {
			try {
				cbeffBase64 = Base64.getEncoder().encodeToString(cbeffUtil.createXML(birs));
			} catch (Exception e) {
				logger.error(IdAuthCommonConstants.SESSION_ID, getClass().getSimpleName(), GET_CBEFF,
						"unable to build CBEFF: " + e.getClass().getSimpleName());
				throw new IdAuthenticationBusinessException(IdAuthenticationErrorConstants.UNABLE_TO_PROCESS, e);
			}
		}

		// sizes and names only - biometric data is never logged
		logger.info(IdAuthCommonConstants.SESSION_ID, getClass().getSimpleName(), GET_CBEFF,
				"CBEFF built: " + birs.size() + " BIR(s) from entries " + included + ", skipped " + skipped);

		BioCbeffResponseDTO response = new BioCbeffResponseDTO();
		response.setCbeff(cbeffBase64);
		response.setBirCount(birs.size());
		response.setIncludedKeys(included);
		response.setSkippedKeys(skipped);
		response.setSegments(report);
		return response;
	}

	private IdentityEntity loadEntity(String nin, IdType idType) throws IdAuthenticationBusinessException {
		String hashedId = securityManager.hash(nin);
		IdentityEntity entity = identityRepo.findById(hashedId).orElse(null);
		if (entity == null || entity.isDeleted()) {
			logger.error(IdAuthCommonConstants.SESSION_ID, getClass().getSimpleName(), GET_CBEFF,
					"Id not found in identity cache, or marked as deleted");
			throw new IdAuthenticationBusinessException(IdAuthenticationErrorConstants.ID_NOT_AVAILABLE.getErrorCode(),
					String.format(IdAuthenticationErrorConstants.ID_NOT_AVAILABLE.getErrorMessage(), idType.getType()));
		}
		return entity;
	}

	/** Chooses the stored entries to export: all finger/iris/face entries, or the ones asked for. */
	private List<String> selectKeys(Map<String, String> stored, Set<String> include)
			throws IdAuthenticationBusinessException {
		Map<String, String> byLower = new LinkedHashMap<>();
		for (String k : stored.keySet()) {
			byLower.put(k.toLowerCase(Locale.ROOT), k);
		}
		List<String> keys = new ArrayList<>();
		if (include != null && !include.isEmpty()) {
			for (String wanted : include) {
				String actual = byLower.get(wanted.trim().toLowerCase(Locale.ROOT));
				if (actual == null || modalityOf(actual) == null) {
					throw missing(wanted.trim(), null);
				}
				keys.add(actual);
			}
		} else {
			for (String k : stored.keySet()) {
				if (modalityOf(k) != null) {
					keys.add(k);
				}
			}
		}
		if (keys.isEmpty()) {
			throw missing(ANY_BIOMETRIC, null);
		}
		return keys;
	}

	/**
	 * Parses one entry's CBEFF and adds a remarks row for every segment (or one row for the entry when it cannot be
	 * read). Returns the segments that are usable, i.e. that IDA would hand to the SDK.
	 */
	private List<BIR> inspectEntry(String key, CbeffDocType modality, String cbeffXml, List<BioSegmentRemarkDTO> report) {
		List<BIR> all;
		try {
			all = cbeffUtil.getBIRDataFromXMLType(cbeffXml.getBytes(StandardCharsets.UTF_8), modality.getName());
		} catch (Exception e) {
			logger.error(IdAuthCommonConstants.SESSION_ID, getClass().getSimpleName(), GET_CBEFF,
					"entry " + key + " is not usable CBEFF: " + e.getClass().getSimpleName());
			report.add(entryRemark(key, "CBEFF could not be parsed (" + e.getClass().getSimpleName() + ")"));
			return new ArrayList<>();
		}
		if (all == null || all.isEmpty()) {
			report.add(entryRemark(key, "No " + modality.getName() + " segment found in the CBEFF"));
			return new ArrayList<>();
		}
		List<BIR> usable = new ArrayList<>();
		for (BIR bir : all) {
			String problems = problemsOf(bir);
			BioSegmentRemarkDTO row = describe(key, bir);
			row.setIncluded(problems.isEmpty());
			row.setRemarks(problems.isEmpty() ? "OK" : problems);
			report.add(row);
			if (problems.isEmpty()) {
				usable.add(bir);
			}
		}
		return usable;
	}

	/** Empty when the segment is usable; otherwise the reasons, joined with "; ". */
	private static String problemsOf(BIR bir) {
		List<String> problems = new ArrayList<>();
		if (bir == null) {
			return "Segment is null";
		}
		if (bir.getBdb() == null) {
			problems.add("BDB is null");
		} else if (!BiometricGallerySanitizer.hasBdb(bir)) {
			problems.add("BDB is empty (0 bytes)");
		}
		BDBInfo info = bir.getBdbInfo();
		if (info == null) {
			problems.add("BDB info is missing");
		} else {
			if (info.getType() == null || info.getType().isEmpty() || info.getType().get(0) == null) {
				problems.add("Biometric type is missing");
			}
			if (info.getFormat() == null || info.getFormat().getType() == null) {
				problems.add("Format type is missing");
			}
		}
		return String.join("; ", problems);
	}

	private static BioSegmentRemarkDTO describe(String key, BIR bir) {
		BioSegmentRemarkDTO row = new BioSegmentRemarkDTO();
		row.setKey(key);
		if (bir == null) {
			return row;
		}
		row.setBdbLength(bir.getBdb() == null ? null : bir.getBdb().length);
		BDBInfo info = bir.getBdbInfo();
		if (info != null) {
			if (info.getType() != null && !info.getType().isEmpty() && info.getType().get(0) != null) {
				row.setBiometricType(info.getType().get(0).name());
			}
			if (info.getSubtype() != null && !info.getSubtype().isEmpty()) {
				row.setSubtype(String.join(" ", info.getSubtype()));
			}
			if (info.getFormat() != null) {
				row.setFormat(info.getFormat().getType());
			}
		}
		return row;
	}

	private static BioSegmentRemarkDTO entryRemark(String key, String remarks) {
		BioSegmentRemarkDTO row = new BioSegmentRemarkDTO();
		row.setKey(key);
		row.setIncluded(false);
		row.setRemarks(remarks);
		return row;
	}

	/** finger/iris/face entries only; faceRawImage and anything else is not a matchable modality. */
	private static CbeffDocType modalityOf(String key) {
		String k = key.toLowerCase(Locale.ROOT);
		if (k.startsWith(CbeffDocType.FACE_RAW_IMAGE.getName().toLowerCase(Locale.ROOT))) {
			return null;
		}
		if (k.startsWith("finger")) {
			return CbeffDocType.FINGER;
		}
		if (k.startsWith("iris")) {
			return CbeffDocType.IRIS;
		}
		if (k.startsWith("face")) {
			return CbeffDocType.FACE;
		}
		return null;
	}

	private static Map<String, Object> lowerCased(Map<String, Object> in) {
		Map<String, Object> out = new LinkedHashMap<>();
		if (in != null) {
			in.forEach((k, v) -> out.put(k.toLowerCase(Locale.ROOT), v));
		}
		return out;
	}

	private static IdAuthenticationBusinessException missing(String what, Throwable cause) {
		String code = IdAuthenticationErrorConstants.BIOMETRIC_MISSING.getErrorCode();
		String msg = String.format(IdAuthenticationErrorConstants.BIOMETRIC_MISSING.getErrorMessage(), what);
		return cause == null ? new IdAuthenticationBusinessException(code, msg)
				: new IdAuthenticationBusinessException(code, msg, cause);
	}
}
