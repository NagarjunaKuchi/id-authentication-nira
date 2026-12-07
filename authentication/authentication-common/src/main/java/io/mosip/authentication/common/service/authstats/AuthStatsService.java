package io.mosip.authentication.common.service.authstats;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import javax.annotation.PreDestroy;
import javax.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;
import org.springframework.stereotype.Component;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.mosip.authentication.common.service.entity.AuthBioSdkCallEntity;
import io.mosip.authentication.common.service.entity.AuthRequestBioEntity;
import io.mosip.authentication.common.service.entity.AuthRequestDetailEntity;
import io.mosip.authentication.common.service.entity.AuthRequestPayloadEntity;
import io.mosip.authentication.common.service.entity.AuthStatsBaseEntity;
import io.mosip.authentication.common.service.repository.AuthBioSdkCallRepository;
import io.mosip.authentication.common.service.repository.AuthRequestBioRepository;
import io.mosip.authentication.common.service.repository.AuthRequestDetailRepository;
import io.mosip.authentication.common.service.repository.AuthRequestPayloadRepository;
import io.mosip.authentication.core.constant.IdAuthCommonConstants;
import io.mosip.authentication.core.logger.IdaLogger;
import io.mosip.kernel.core.exception.ExceptionUtils;
import io.mosip.kernel.core.logger.spi.Logger;
import io.mosip.kernel.core.util.DateUtils;

/**
 * Writes authentication statistics (ida.auth_request_detail, auth_request_bio,
 * auth_biosdk_call) and, on demand, the masked raw payload
 * (ida.auth_request_payload).
 *
 * <p>
 * Two startup switches:
 * <ul>
 * <li><code>nira.logging.auth-stats.enabled</code> (default false): statistics.</li>
 * <li><code>nira.logging.auth-payload.enabled</code> (default false): raw payload.
 * It only takes effect when the statistics switch is also on.</li>
 * </ul>
 * Effective payload logging = stats AND payload. The statistics switch off means
 * nothing is recorded at all; the payload switch off leaves statistics working.
 *
 * <p>
 * When statistics are off, {@link #begin(HttpServletRequest)} returns null and
 * every other method returns on a null context. Writing runs on a bounded
 * executor, so an authentication thread is never blocked by the database; when
 * the queue is full or an insert fails the record is dropped and logged.
 */
@Component
public class AuthStatsService {

	private static final Logger logger = IdaLogger.getLogger(AuthStatsService.class);
	private static final String CLASS_NAME = "AuthStatsService";

	public static final String OUTCOME_SUCCESS = "SUCCESS";
	public static final String OUTCOME_FAILED = "FAILED";
	public static final String OUTCOME_ERROR = "ERROR";
	public static final String OUTCOME_UNKNOWN = "UNKNOWN";

	/** Values of auth_request_detail.failure_stage; null when the request succeeded. */
	public static final String STAGE_REQUEST_REJECTED = "REQUEST_REJECTED";
	public static final String STAGE_UNHANDLED_EXCEPTION = "UNHANDLED_EXCEPTION";
	public static final String STAGE_BIOSDK_EXCEPTION = "BIOSDK_EXCEPTION";
	public static final String STAGE_BIO_NOT_MATCHED = "BIO_NOT_MATCHED";
	public static final String STAGE_BUSINESS_FAILURE = "BUSINESS_FAILURE";

	public static final String CAPTURE_ALL = "ALL";

	private static final String CREATED_BY = "IDA";
	private static final int MAX_ERROR_LENGTH = 4000;
	private static final int MAX_STATUS_LENGTH = 64;
	private static final int MAX_CLASS_LENGTH = 256;
	private static final int MAX_CALL_MESSAGE_LENGTH = 1024;
	private static final Pattern ERROR_CODE = Pattern.compile("^([A-Z]{2,}-[A-Z]{2,}-\\d+)");
	private static final Pattern KEYED_PATH = Pattern
			.compile("^(.*/(?:auth|kyc|kyc-auth/delegated|kyc-exchange/delegated|identity-key-binding/delegated|vci-exchange/delegated))"
					+ "/([^/]+)/([^/]+)/([^/]+)$");

	private final boolean statsEnabled;
	private final boolean payloadEnabled;
	private final int payloadRetentionDays;
	private final String refIdSalt;
	private final AuthRequestDetailRepository detailRepository;
	private final AuthRequestBioRepository bioRepository;
	private final AuthBioSdkCallRepository callRepository;
	private final AuthRequestPayloadRepository payloadRepository;
	private final PayloadMasker masker;
	private final ObjectMapper mapper;
	private final Executor executor;
	private final ThreadPoolTaskExecutor ownedExecutor;

	@Autowired
	public AuthStatsService(AuthRequestDetailRepository detailRepository, AuthRequestBioRepository bioRepository,
			AuthBioSdkCallRepository callRepository, AuthRequestPayloadRepository payloadRepository,
			ObjectMapper mapper,
			@Value("${nira.logging.auth-stats.enabled:false}") boolean statsEnabled,
			@Value("${nira.logging.auth-payload.enabled:false}") boolean payloadSwitch,
			@Value("${nira.logging.auth-payload.retention-days:7}") int payloadRetentionDays,
			@Value("${nira.logging.auth-stats.ref-id-salt:}") String refIdSalt,
			@Value("${nira.logging.auth-payload.masked-fields:${nira.logging.decrypted-payload.masked-fields:bioValue,requestSessionKey,sessionKey,requestHMAC,otp,pin,password}}") String maskedFields,
			@Value("${nira.logging.auth-payload.partially-masked-fields:${nira.logging.decrypted-payload.partially-masked-fields:individualId}}") String partiallyMaskedFields,
			@Value("${nira.logging.auth-stats.async.pool-size:2}") int poolSize,
			@Value("${nira.logging.auth-stats.async.queue-capacity:1000}") int queueCapacity) {
		this(detailRepository, bioRepository, callRepository, payloadRepository, mapper, statsEnabled, payloadSwitch,
				payloadRetentionDays, refIdSalt, maskedFields, partiallyMaskedFields,
				statsEnabled ? newExecutor(poolSize, queueCapacity) : null);
	}

	/** Constructor allowing the executor to be supplied (tests run persistence synchronously). */
	public AuthStatsService(AuthRequestDetailRepository detailRepository, AuthRequestBioRepository bioRepository,
			AuthBioSdkCallRepository callRepository, AuthRequestPayloadRepository payloadRepository,
			ObjectMapper mapper, boolean statsEnabled, boolean payloadSwitch, int payloadRetentionDays,
			String refIdSalt, String maskedFields, String partiallyMaskedFields, Executor executor) {
		this.detailRepository = detailRepository;
		this.bioRepository = bioRepository;
		this.callRepository = callRepository;
		this.payloadRepository = payloadRepository;
		this.mapper = mapper;
		this.statsEnabled = statsEnabled;
		// The payload switch cannot work on its own.
		this.payloadEnabled = statsEnabled && payloadSwitch;
		this.payloadRetentionDays = Math.max(1, payloadRetentionDays);
		this.refIdSalt = refIdSalt == null ? "" : refIdSalt;
		this.masker = new PayloadMasker(mapper, toSet(maskedFields), toSet(partiallyMaskedFields));
		this.executor = executor;
		this.ownedExecutor = executor instanceof ThreadPoolTaskExecutor ? (ThreadPoolTaskExecutor) executor : null;
	}

	private static ThreadPoolTaskExecutor newExecutor(int poolSize, int queueCapacity) {
		ThreadPoolTaskExecutor taskExecutor = new ThreadPoolTaskExecutor();
		int size = Math.max(1, poolSize);
		taskExecutor.setCorePoolSize(size);
		taskExecutor.setMaxPoolSize(size);
		taskExecutor.setQueueCapacity(Math.max(1, queueCapacity));
		taskExecutor.setThreadNamePrefix("nira-authstats-");
		taskExecutor.setWaitForTasksToCompleteOnShutdown(true);
		taskExecutor.setAwaitTerminationSeconds(10);
		taskExecutor.initialize();
		return taskExecutor;
	}

	private static Set<String> toSet(String csv) {
		if (csv == null || csv.trim().isEmpty()) {
			return Collections.emptySet();
		}
		return Arrays.stream(csv.split(",")).map(String::trim).filter(s -> !s.isEmpty())
				.map(s -> s.toLowerCase(Locale.ROOT)).collect(Collectors.toSet());
	}

	public boolean isStatsEnabled() {
		return statsEnabled;
	}

	public boolean isPayloadEnabled() {
		return payloadEnabled;
	}

	/**
	 * Starts a context for the request and binds it to the current thread.
	 *
	 * @return the context, or null when statistics are disabled
	 */
	public AuthStatsContext begin(HttpServletRequest request) {
		if (!statsEnabled) {
			return null;
		}
		AuthStatsContext ctx = new AuthStatsContext(UUID.randomUUID().toString(), request.getRequestURI(),
				DateUtils.getUTCCurrentDateTime(), System.nanoTime());
		request.setAttribute(AuthStatsContext.REQUEST_ATTRIBUTE, ctx);
		AuthStatsHolder.set(ctx);
		return ctx;
	}

	public static AuthStatsContext contextOf(HttpServletRequest request) {
		Object ctx = request.getAttribute(AuthStatsContext.REQUEST_ATTRIBUTE);
		return ctx instanceof AuthStatsContext ? (AuthStatsContext) ctx : null;
	}

	/** Unbinds the context from the thread; call from a finally block. */
	public void end() {
		AuthStatsHolder.clear();
	}

	/** Stores the decrypted request text; the supplier runs only when a context exists. */
	public void captureDecryptedRequest(AuthStatsContext ctx, Supplier<String> decryptedRequest) {
		if (ctx == null) {
			return;
		}
		try {
			ctx.setDecryptedRequest(decryptedRequest.get());
		} catch (RuntimeException e) {
			logger.error(IdAuthCommonConstants.SESSION_ID, CLASS_NAME, "captureDecryptedRequest",
					"Unable to capture decrypted request: " + e.getMessage());
		}
	}

	/**
	 * Completes the context and hands the record to the async writer. Only the
	 * first call per context has any effect.
	 */
	public void complete(AuthStatsContext ctx, String decryptedResponse, int httpStatus, String outcome,
			String errorMessage) {
		if (ctx == null || !ctx.markCompleted()) {
			return;
		}
		try {
			LocalDateTime responseTime = DateUtils.getUTCCurrentDateTime();
			long processingMs = (System.nanoTime() - ctx.getStartNanos()) / 1_000_000L;
			String request = ctx.getDecryptedRequest();
			executor.execute(() -> persist(ctx, request, decryptedResponse, httpStatus, outcome, errorMessage,
					responseTime, processingMs));
		} catch (RejectedExecutionException e) {
			logger.warn(IdAuthCommonConstants.SESSION_ID, CLASS_NAME, "complete",
					"Auth stats queue full; dropped record " + ctx.getId());
		} catch (RuntimeException e) {
			logger.error(IdAuthCommonConstants.SESSION_ID, CLASS_NAME, "complete",
					"Unable to schedule auth stats write: " + e.getMessage());
		}
	}

	private void persist(AuthStatsContext ctx, String request, String response, int httpStatus, String outcome,
			String errorMessage, LocalDateTime responseTime, long processingMs) {
		try {
			LocalDateTime now = DateUtils.getUTCCurrentDateTime();
			JsonNode req = parse(request);
			AuthRequestDetailEntity detail = buildDetail(ctx, req, response, httpStatus, outcome, errorMessage,
					responseTime, processingMs, now);
			List<AuthRequestBioEntity> bios = buildBios(ctx, req, now);
			applyBioSummary(detail, bios);
			List<AuthBioSdkCallEntity> calls = buildCalls(ctx, now);

			detailRepository.save(detail);
			if (!bios.isEmpty()) {
				bioRepository.saveAll(bios);
			}
			if (!calls.isEmpty()) {
				callRepository.saveAll(calls);
			}
			if (payloadEnabled) {
				AuthRequestPayloadEntity payload = new AuthRequestPayloadEntity();
				init(payload, ctx.getId(), now);
				payload.setCaptureReason(CAPTURE_ALL);
				payload.setDecryptedRequest(masker.mask(request));
				payload.setDecryptedResponse(masker.mask(response));
				payload.setRequestDtimes(ctx.getRequestDtimes());
				payload.setExpiresDtimes(now.plusDays(payloadRetentionDays));
				payloadRepository.save(payload);
			}
		} catch (Exception e) {
			// Never propagate: statistics must not affect authentication.
			logger.error(IdAuthCommonConstants.SESSION_ID, CLASS_NAME, "persist",
					"Failed to persist auth stats record " + ctx.getId() + "\n" + ExceptionUtils.getStackTrace(e));
		}
	}

	AuthRequestDetailEntity buildDetail(AuthStatsContext ctx, JsonNode req, String response, int httpStatus,
			String outcome, String errorMessage, LocalDateTime responseTime, long processingMs, LocalDateTime now) {
		AuthRequestDetailEntity d = new AuthRequestDetailEntity();
		init(d, ctx.getId(), now);

		String uri = ctx.getEndpoint();
		String endpoint = uri;
		String entity = null;
		if (uri != null) {
			Matcher m = KEYED_PATH.matcher(uri);
			if (m.matches()) {
				// Drops the MISP license key and API key / client id from the stored path.
				endpoint = m.group(1);
				entity = m.group(3);
			}
		}
		d.setEndpoint(truncate(endpoint, 512));
		d.setRequestedEntityId(truncate(entity, 36));

		if (req != null) {
			d.setRequestTrnId(truncate(text(req, "transactionID"), 64));
			String refIdType = text(req, "individualIdType");
			d.setRefIdType(truncate(refIdType, 36));
			String individualId = text(req, "individualId");
			d.setRefIdHash(individualId == null || individualId.isEmpty() ? null : sha256(refIdSalt + individualId));
			JsonNode requested = req.path("requestedAuth");
			d.setIsBioRequested(requested.path("bio").asBoolean(false));
			d.setIsOtpRequested(requested.path("otp").asBoolean(false));
			d.setIsDemoRequested(requested.path("demo").asBoolean(false));
		} else {
			d.setIsBioRequested(false);
			d.setIsOtpRequested(false);
			d.setIsDemoRequested(false);
		}

		String[] firstError = firstResponseError(response);
		String errorCode = firstError[0];
		String errorText = errorMessage != null ? errorMessage : firstError[1];
		if (errorCode == null && errorMessage != null) {
			Matcher m = ERROR_CODE.matcher(errorMessage);
			if (m.find()) {
				errorCode = m.group(1);
			}
		}
		String statusOutcome = outcome == null ? OUTCOME_UNKNOWN : outcome;
		d.setHttpStatus(httpStatus);
		d.setResponseStatus(truncate(httpStatus + "/" + statusOutcome, MAX_STATUS_LENGTH));
		d.setErrorCode(truncate(errorCode, 36));
		d.setErrorMessage(truncate(errorText, MAX_ERROR_LENGTH));
		d.setExceptionClass(truncate(ctx.getUnhandledExceptionClass(), MAX_CLASS_LENGTH));
		d.setFailureStage(failureStage(ctx, req, statusOutcome, errorCode));
		d.setRequestDtimes(ctx.getRequestDtimes());
		d.setResponseDtimes(responseTime);
		d.setProcessingTimeMs(processingMs);
		return d;
	}

	/**
	 * Where the request stopped. Null for a successful request.
	 */
	String failureStage(AuthStatsContext ctx, JsonNode req, String outcome, String errorCode) {
		if (ctx.getUnhandledExceptionClass() != null) {
			return STAGE_UNHANDLED_EXCEPTION;
		}
		boolean sdkException = ctx.getBioCalls().stream()
				.anyMatch(c -> AuthStatsContext.CALL_EXCEPTION.equals(c.getStatus()));
		if (sdkException) {
			return STAGE_BIOSDK_EXCEPTION;
		}
		if (OUTCOME_SUCCESS.equals(outcome)) {
			return null;
		}
		if (req == null) {
			// Never reached a decrypted, validated state (decrypt, signature or validation failed).
			return STAGE_REQUEST_REJECTED;
		}
		boolean anyNotMatched = ctx.getBioCalls().stream()
				.anyMatch(c -> AuthStatsContext.CALL_NOT_MATCHED.equals(c.getStatus())
						|| AuthStatsContext.CALL_SKIPPED_NO_PROBE_DATA.equals(c.getStatus()));
		if (anyNotMatched) {
			return STAGE_BIO_NOT_MATCHED;
		}
		return STAGE_BUSINESS_FAILURE;
	}

	List<AuthRequestBioEntity> buildBios(AuthStatsContext ctx, JsonNode req, LocalDateTime now) {
		List<AuthRequestBioEntity> list = new ArrayList<>();
		if (req == null) {
			return list;
		}
		JsonNode biometrics = req.path("request").path("biometrics");
		if (!biometrics.isArray()) {
			return list;
		}
		int seq = 0;
		for (JsonNode item : biometrics) {
			JsonNode data = asObject(item.path("data"));
			if (data == null) {
				continue;
			}
			JsonNode digitalId = asObject(data.path("digitalId"));
			AuthRequestBioEntity b = new AuthRequestBioEntity();
			init(b, UUID.randomUUID().toString(), now);
			b.setAuthRequestId(ctx.getId());
			b.setItemSeq(++seq);
			b.setBioType(truncate(text(data, "bioType"), 36));
			b.setBioSubType(truncate(text(data, "bioSubType"), 64));
			b.setDeviceServiceVersion(truncate(text(data, "deviceServiceVersion"), 64));
			String providerId = text(data, "deviceProviderID");
			if (digitalId != null) {
				b.setDeviceMake(truncate(text(digitalId, "make"), 128));
				b.setDeviceModel(truncate(text(digitalId, "model"), 128));
				b.setDeviceSubType(truncate(text(digitalId, "deviceSubType"), 64));
				b.setDeviceProvider(truncate(text(digitalId, "deviceProvider"), 128));
				if (providerId == null) {
					providerId = text(digitalId, "deviceProviderId");
				}
			}
			b.setDeviceProviderId(truncate(providerId, 128));
			b.setRequestDtimes(ctx.getRequestDtimes());
			list.add(b);
		}
		return list;
	}

	private void applyBioSummary(AuthRequestDetailEntity detail, List<AuthRequestBioEntity> bios) {
		if (bios.isEmpty()) {
			return;
		}
		TreeSet<String> modalities = new TreeSet<>();
		int finger = 0;
		int iris = 0;
		int face = 0;
		for (AuthRequestBioEntity b : bios) {
			String type = b.getBioType() == null ? "" : b.getBioType().toLowerCase(Locale.ROOT);
			if (type.startsWith("finger")) {
				finger++;
				modalities.add("FINGER");
			} else if (type.startsWith("iris")) {
				iris++;
				modalities.add("IRIS");
			} else if (type.startsWith("face")) {
				face++;
				modalities.add("FACE");
			} else if (!type.isEmpty()) {
				modalities.add(type.toUpperCase(Locale.ROOT));
			}
		}
		detail.setBioItemCount(bios.size());
		detail.setFingerCount(finger);
		detail.setIrisCount(iris);
		detail.setFaceCount(face);
		detail.setBioModalities(truncate(String.join(",", modalities), 64));
	}

	List<AuthBioSdkCallEntity> buildCalls(AuthStatsContext ctx, LocalDateTime now) {
		List<AuthBioSdkCallEntity> list = new ArrayList<>();
		for (AuthStatsContext.BioCall c : ctx.getBioCalls()) {
			AuthBioSdkCallEntity e = new AuthBioSdkCallEntity();
			init(e, UUID.randomUUID().toString(), now);
			e.setAuthRequestId(ctx.getId());
			e.setCallSeq(c.seq);
			e.setModality(truncate(c.modality, 36));
			e.setProbeSegmentCount(c.probeSegments);
			e.setGallerySegmentCount(c.gallerySegments);
			e.setProbeBdbBytes((int) Math.min(Integer.MAX_VALUE, c.probeBytes));
			e.setGalleryBdbBytes((int) Math.min(Integer.MAX_VALUE, c.galleryBytes));
			e.setCallStatus(c.status);
			e.setIsMatched(c.matched);
			e.setExceptionClass(truncate(c.exceptionClass, MAX_CLASS_LENGTH));
			e.setExceptionMessage(truncate(c.exceptionMessage, MAX_CALL_MESSAGE_LENGTH));
			e.setLatencyMs((int) Math.min(Integer.MAX_VALUE, c.latencyMs));
			e.setCallDtimes(c.callDtimes);
			list.add(e);
		}
		return list;
	}

	private static void init(AuthStatsBaseEntity e, String id, LocalDateTime now) {
		e.setId(id);
		e.setCrBy(CREATED_BY);
		e.setCrDtimes(now);
		e.setIsDeleted(Boolean.FALSE);
	}

	private JsonNode parse(String json) {
		if (json == null || json.isEmpty()) {
			return null;
		}
		try {
			JsonNode node = mapper.readTree(json);
			return node != null && node.isObject() ? node : null;
		} catch (java.io.IOException | RuntimeException e) {
			return null;
		}
	}

	/**
	 * The biometric "data" and "digitalId" values are objects once decoded, but a
	 * compact JWT (header.payload.signature) or a JSON string is also handled.
	 */
	private JsonNode asObject(JsonNode node) {
		if (node == null || node.isMissingNode() || node.isNull()) {
			return null;
		}
		if (node.isObject()) {
			return node;
		}
		if (!node.isTextual()) {
			return null;
		}
		String value = node.asText();
		try {
			String[] parts = value.split("\\.");
			String json = parts.length == 3 ? new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8)
					: value;
			JsonNode parsed = mapper.readTree(json);
			return parsed != null && parsed.isObject() ? parsed : null;
		} catch (java.io.IOException | RuntimeException e) {
			return null;
		}
	}

	private static String text(JsonNode node, String field) {
		JsonNode v = node.path(field);
		return v.isMissingNode() || v.isNull() ? null : v.asText();
	}

	/** @return {errorCode, errorMessage} of the first entry of the response's errors array, else nulls. */
	private String[] firstResponseError(String response) {
		String[] none = new String[2];
		JsonNode root = parse(response);
		if (root == null) {
			return none;
		}
		JsonNode errors = root.path("errors");
		if (!errors.isArray() || errors.size() == 0) {
			return none;
		}
		StringBuilder sb = new StringBuilder();
		for (JsonNode e : errors) {
			if (sb.length() > 0) {
				sb.append("; ");
			}
			sb.append(e.path("errorCode").asText("")).append(": ").append(e.path("errorMessage").asText(""));
		}
		String code = errors.get(0).path("errorCode").asText(null);
		return new String[] { code, sb.toString() };
	}

	private String sha256(String value) {
		try {
			byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
			StringBuilder sb = new StringBuilder(64);
			for (byte b : digest) {
				sb.append(String.format("%02x", b));
			}
			return sb.toString();
		} catch (NoSuchAlgorithmException e) {
			return null;
		}
	}

	private static String truncate(String value, int max) {
		return value != null && value.length() > max ? value.substring(0, max) : value;
	}

	@PreDestroy
	void shutdown() {
		if (ownedExecutor != null) {
			ownedExecutor.shutdown();
		}
	}
}
