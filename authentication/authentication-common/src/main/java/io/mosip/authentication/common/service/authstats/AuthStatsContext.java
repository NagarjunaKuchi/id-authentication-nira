package io.mosip.authentication.common.service.authstats;

import java.time.LocalDateTime;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Per-request holder for the data collected while a request is processed. One
 * instance is created per HTTP request, only when auth statistics logging is
 * enabled, so concurrent requests never share state.
 */
public final class AuthStatsContext {

	/** Request attribute under which the context is stored. */
	public static final String REQUEST_ATTRIBUTE = AuthStatsContext.class.getName();

	public static final String CALL_MATCHED = "MATCHED";
	public static final String CALL_NOT_MATCHED = "NOT_MATCHED";
	public static final String CALL_EXCEPTION = "EXCEPTION";
	/** The SDK was not called because the probe had no usable biometric data. */
	public static final String CALL_SKIPPED_NO_PROBE_DATA = "SKIPPED_NO_PROBE_DATA";

	/** One BioSDK verify() call. Holds counts and sizes only, never biometric data. */
	public static final class BioCall {
		final int seq;
		final String modality;
		final int probeSegments;
		final int gallerySegments;
		final long probeBytes;
		final long galleryBytes;
		final String status;
		final Boolean matched;
		final String exceptionClass;
		final String exceptionMessage;
		final long latencyMs;
		final LocalDateTime callDtimes;

		BioCall(int seq, String modality, int probeSegments, int gallerySegments, long probeBytes, long galleryBytes,
				String status, Boolean matched, String exceptionClass, String exceptionMessage, long latencyMs,
				LocalDateTime callDtimes) {
			this.seq = seq;
			this.modality = modality;
			this.probeSegments = probeSegments;
			this.gallerySegments = gallerySegments;
			this.probeBytes = probeBytes;
			this.galleryBytes = galleryBytes;
			this.status = status;
			this.matched = matched;
			this.exceptionClass = exceptionClass;
			this.exceptionMessage = exceptionMessage;
			this.latencyMs = latencyMs;
			this.callDtimes = callDtimes;
		}

		public String getStatus() {
			return status;
		}

		public String getModality() {
			return modality;
		}
	}

	private final String id;
	private final String endpoint;
	private final LocalDateTime requestDtimes;
	private final long startNanos;
	private final AtomicBoolean completed = new AtomicBoolean(false);
	private final List<BioCall> bioCalls = new CopyOnWriteArrayList<>();

	private volatile String decryptedRequest;
	private volatile String unhandledExceptionClass;
	private volatile String unhandledExceptionMessage;

	public AuthStatsContext(String id, String endpoint, LocalDateTime requestDtimes, long startNanos) {
		this.id = id;
		this.endpoint = endpoint;
		this.requestDtimes = requestDtimes;
		this.startNanos = startNanos;
	}

	public String getId() {
		return id;
	}

	public String getEndpoint() {
		return endpoint;
	}

	public LocalDateTime getRequestDtimes() {
		return requestDtimes;
	}

	public long getStartNanos() {
		return startNanos;
	}

	public String getDecryptedRequest() {
		return decryptedRequest;
	}

	public void setDecryptedRequest(String decryptedRequest) {
		this.decryptedRequest = decryptedRequest;
	}

	public String getUnhandledExceptionClass() {
		return unhandledExceptionClass;
	}

	public String getUnhandledExceptionMessage() {
		return unhandledExceptionMessage;
	}

	void setUnhandled(String exceptionClass, String message) {
		this.unhandledExceptionClass = exceptionClass;
		this.unhandledExceptionMessage = message;
	}

	public List<BioCall> getBioCalls() {
		return bioCalls;
	}

	void addBioCall(String modality, int probeSegments, int gallerySegments, long probeBytes, long galleryBytes,
			Boolean matched, Throwable error, long latencyMs, LocalDateTime callDtimes) {
		String status = error != null ? CALL_EXCEPTION
				: Boolean.TRUE.equals(matched) ? CALL_MATCHED : CALL_NOT_MATCHED;
		bioCalls.add(new BioCall(bioCalls.size() + 1, modality, probeSegments, gallerySegments, probeBytes,
				galleryBytes, status, matched, error == null ? null : error.getClass().getName(),
				error == null ? null : error.getMessage(), latencyMs, callDtimes));
	}

	void addSkippedBioCall(String modality, int probeSegments, int gallerySegments, long galleryBytes,
			LocalDateTime callDtimes) {
		bioCalls.add(new BioCall(bioCalls.size() + 1, modality, probeSegments, gallerySegments, 0, galleryBytes,
				CALL_SKIPPED_NO_PROBE_DATA, Boolean.FALSE, null, null, 0, callDtimes));
	}

	/** @return true only for the first caller, which then owns writing the record. */
	public boolean markCompleted() {
		return completed.compareAndSet(false, true);
	}

	public boolean isCompleted() {
		return completed.get();
	}
}
