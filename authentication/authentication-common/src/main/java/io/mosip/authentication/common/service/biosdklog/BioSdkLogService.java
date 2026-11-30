package io.mosip.authentication.common.service.biosdklog;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import io.mosip.authentication.common.service.payloadlog.DecryptedPayloadLogContext;
import io.mosip.authentication.common.service.payloadlog.DecryptedPayloadLogService;
import io.mosip.authentication.core.constant.IdAuthCommonConstants;
import io.mosip.idrepository.core.logger.IdaLogger;
import io.mosip.kernel.biometrics.entities.BDBInfo;
import io.mosip.kernel.biometrics.entities.BIR;
import io.mosip.kernel.core.logger.spi.Logger;
import io.mosip.kernel.core.util.DateUtils;

/**
 * Records the request IDA sends to the Bio SDK and the outcome (match result,
 * or the exception raised) on the payload-log record of the HTTP request, in
 * the columns <code>bio_sdk_request</code> and <code>bio_sdk_response</code> of
 * <code>ida.nira_decrypted_payload_log</code>. It has no table, repository or
 * writer thread of its own: the existing payload log writes the row.
 *
 * <p>
 * Both columns hold a JSON array with one element per SDK call (one per matched
 * modality). Elements carry <code>seq</code> and <code>modality</code>, so the
 * request and response of the same call can be paired.
 *
 * <p>
 * It records only when both <code>nira.logging.bio-sdk.enabled</code> (default
 * false) and <code>nira.logging.decrypted-payload.enabled</code> are true, and
 * the SDK call runs on the thread that serves the HTTP request. Otherwise
 * {@link #begin} returns null and every other method returns immediately.
 *
 * <p>
 * Biometric content is NOT stored by default: each sample is recorded as its
 * type, subtype, format, byte length and SHA-256. Setting
 * <code>nira.logging.bio-sdk.include-biometric-data=true</code> adds the base64
 * biometric data as well; that is raw biometric data in a database table, so
 * enable it only for a short, controlled investigation.
 *
 * <p>
 * Limitation: this records the call at the IDA to Bio SDK provider boundary
 * (BioMatcherUtil). The HTTP exchange inside the SDK client library is not
 * visible from here. When the client library fails to parse the SDK's reply,
 * the SDK's raw reply is recovered from the exception message when it is
 * present there (Jackson prints the source text, truncated for long input).
 */
@Component
public class BioSdkLogService {

	private static final Logger logger = IdaLogger.getLogger(BioSdkLogService.class);

	private static final String CLASS_NAME = "BioSdkLogService";

	public static final String OUTCOME_MATCH = "MATCH";
	public static final String OUTCOME_NO_MATCH = "NO_MATCH";
	public static final String OUTCOME_EXCEPTION = "EXCEPTION";

	/** Upper bound of recorded SDK calls per HTTP request. */
	static final int MAX_CALLS_PER_REQUEST = 20;

	private static final int MAX_ERROR_LENGTH = 4000;

	/** Jackson prints the offending source as: [Source: (String)"..."; line: 1, column: 2] */
	private static final Pattern JACKSON_SOURCE = Pattern.compile("\\[Source: \\(String\\)\"(.*?)\"; line:",
			Pattern.DOTALL);

	private final boolean enabled;
	private final boolean includeBiometricData;
	private final ObjectMapper mapper;

	@Autowired
	public BioSdkLogService(ObjectMapper mapper, @Value("${nira.logging.bio-sdk.enabled:false}") boolean enabled,
			@Value("${nira.logging.bio-sdk.include-biometric-data:false}") boolean includeBiometricData) {
		this.mapper = mapper;
		this.enabled = enabled;
		this.includeBiometricData = includeBiometricData;
	}

	public boolean isEnabled() {
		return enabled;
	}

	/**
	 * Starts recording one SDK call, capturing the request.
	 *
	 * @return the context, or null when logging is off, there is no payload-log
	 *         record for the current request, or the request could not be captured
	 */
	public BioSdkLogContext begin(String modality, String sdkProvider, Map<String, String> flags, List<BIR> sample,
			List<BIR> record) {
		if (!enabled) {
			return null;
		}
		return begin(currentPayloadLogContext(), modality, sdkProvider, flags, sample, record);
	}

	BioSdkLogContext begin(DecryptedPayloadLogContext parent, String modality, String sdkProvider,
			Map<String, String> flags, List<BIR> sample, List<BIR> record) {
		if (!enabled || parent == null || parent.isCompleted()
				|| parent.getBioSdkCallCount() >= MAX_CALLS_PER_REQUEST) {
			return null;
		}
		try {
			int seq = parent.nextBioSdkSeq();
			ObjectNode request = mapper.createObjectNode();
			request.put("seq", seq);
			request.put("modality", modality);
			request.put("sdkProvider", sdkProvider);
			request.put("requestTimestamp", String.valueOf(DateUtils.getUTCCurrentDateTime()));
			ObjectNode flagsNode = request.putObject("flags");
			if (flags != null) {
				flags.forEach(flagsNode::put);
			}
			request.put("biometricDataIncluded", includeBiometricData);
			request.set("sample", describeBirs(sample));
			request.set("record", describeBirs(record));
			parent.addBioSdkRequest(request.toString());
			return new BioSdkLogContext(parent, seq, modality, System.nanoTime());
		} catch (RuntimeException e) {
			logger.error(IdAuthCommonConstants.SESSION_ID, CLASS_NAME, "begin",
					"Unable to capture Bio SDK request: " + e.getMessage());
			return null;
		}
	}

	/** Records a normal return from the SDK. */
	public void completeWithResult(BioSdkLogContext ctx, boolean matched) {
		if (ctx == null || !ctx.markCompleted()) {
			return;
		}
		ObjectNode response = baseResponse(ctx, matched ? OUTCOME_MATCH : OUTCOME_NO_MATCH);
		response.put("result", matched);
		attach(ctx, response);
	}

	/** Records an exception raised by the SDK call. */
	public void completeWithError(BioSdkLogContext ctx, Throwable error) {
		if (ctx == null || !ctx.markCompleted()) {
			return;
		}
		ObjectNode response = baseResponse(ctx, OUTCOME_EXCEPTION);
		String raw = extractSdkResponse(error);
		if (raw != null) {
			response.put("sdkReply", raw);
		}
		if (error != null) {
			response.put("errorClass", error.getClass().getName());
			response.put("errorMessage", truncate(describe(error), MAX_ERROR_LENGTH));
		}
		attach(ctx, response);
	}

	private ObjectNode baseResponse(BioSdkLogContext ctx, String outcome) {
		ObjectNode response = mapper.createObjectNode();
		response.put("seq", ctx.getSeq());
		response.put("modality", ctx.getModality());
		response.put("outcome", outcome);
		response.put("responseTimestamp", String.valueOf(DateUtils.getUTCCurrentDateTime()));
		response.put("processingTimeMs", (System.nanoTime() - ctx.getStartNanos()) / 1_000_000L);
		return response;
	}

	private void attach(BioSdkLogContext ctx, ObjectNode response) {
		try {
			ctx.getParent().addBioSdkResponse(response.toString());
		} catch (RuntimeException e) {
			// Never propagate: SDK logging must not affect authentication.
			logger.error(IdAuthCommonConstants.SESSION_ID, CLASS_NAME, "attach",
					"Unable to record Bio SDK response: " + e.getMessage());
		}
	}

	/**
	 * Describes each sample and record entry: type, subtype, format, byte length and
	 * SHA-256. The biometric data itself is added only when include-biometric-data
	 * is true.
	 */
	private ArrayNode describeBirs(List<BIR> birs) {
		ArrayNode array = mapper.createArrayNode();
		if (birs == null) {
			return array;
		}
		for (BIR bir : birs) {
			ObjectNode node = array.addObject();
			if (bir == null) {
				node.putNull("bir");
				continue;
			}
			BDBInfo info = bir.getBdbInfo();
			if (info != null) {
				ArrayNode types = node.putArray("type");
				if (info.getType() != null) {
					info.getType().forEach(t -> types.add(t == null ? null : t.value()));
				}
				ArrayNode subtypes = node.putArray("subtype");
				if (info.getSubtype() != null) {
					info.getSubtype().forEach(subtypes::add);
				}
				if (info.getFormat() != null) {
					node.put("formatType", info.getFormat().getType());
				}
			}
			byte[] bdb = bir.getBdb();
			if (bdb == null) {
				node.putNull("bdbLength");
			} else {
				node.put("bdbLength", bdb.length);
				node.put("bdbSha256", sha256Hex(bdb));
				if (includeBiometricData) {
					node.put("bdb", Base64.getEncoder().encodeToString(bdb));
				}
			}
		}
		return array;
	}

	private static String sha256Hex(byte[] data) {
		try {
			byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
			StringBuilder sb = new StringBuilder(digest.length * 2);
			for (byte b : digest) {
				sb.append(String.format("%02x", b));
			}
			return sb.toString();
		} catch (NoSuchAlgorithmException e) {
			return null;
		}
	}

	/**
	 * Returns the SDK's raw reply text found in the exception chain (the source
	 * text Jackson prints when it fails to parse the reply), or null when none is
	 * present.
	 */
	static String extractSdkResponse(Throwable error) {
		int depth = 0;
		for (Throwable t = error; t != null && depth < 10; t = t.getCause(), depth++) {
			String message = t.getMessage();
			if (message == null) {
				continue;
			}
			Matcher m = JACKSON_SOURCE.matcher(message);
			if (m.find()) {
				return m.group(1);
			}
		}
		return null;
	}

	private static String describe(Throwable error) {
		StringBuilder sb = new StringBuilder();
		int depth = 0;
		for (Throwable t = error; t != null && depth < 5; t = t.getCause(), depth++) {
			if (sb.length() > 0) {
				sb.append(" | caused by ");
			}
			sb.append(t.getClass().getName()).append(": ").append(t.getMessage());
		}
		return sb.toString();
	}

	/** The payload-log context of the HTTP request served by this thread, or null. */
	private static DecryptedPayloadLogContext currentPayloadLogContext() {
		RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
		if (attributes instanceof ServletRequestAttributes) {
			HttpServletRequest request = ((ServletRequestAttributes) attributes).getRequest();
			return DecryptedPayloadLogService.contextOf(request);
		}
		return null;
	}

	private static String truncate(String value, int max) {
		return value != null && value.length() > max ? value.substring(0, max) : value;
	}
}
