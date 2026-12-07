package io.mosip.authentication.common.service.authstats;

import java.time.LocalDateTime;

import io.mosip.kernel.core.util.DateUtils;

/**
 * Makes the current request's {@link AuthStatsContext} reachable from code that
 * runs deep inside request processing (BioMatcherUtil, exception handler)
 * without changing any method signature. The servlet filter sets it before the
 * chain runs and clears it in a finally block. Every method is a cheap no-op
 * when no context is set, i.e. when auth statistics logging is disabled.
 */
public final class AuthStatsHolder {

	private static final ThreadLocal<AuthStatsContext> CURRENT = new ThreadLocal<>();

	private AuthStatsHolder() {
	}

	public static void set(AuthStatsContext ctx) {
		CURRENT.set(ctx);
	}

	public static AuthStatsContext get() {
		return CURRENT.get();
	}

	public static void clear() {
		CURRENT.remove();
	}

	public static boolean isActive() {
		return CURRENT.get() != null;
	}

	/**
	 * Records one BioSDK verify() call.
	 *
	 * @param matched the SDK result, or null when it threw
	 * @param error   the exception thrown by the call, or null
	 */
	public static void recordBioCall(String modality, int probeSegments, int gallerySegments, long probeBytes,
			long galleryBytes, Boolean matched, Throwable error, long latencyMs) {
		AuthStatsContext ctx = CURRENT.get();
		if (ctx == null) {
			return;
		}
		try {
			LocalDateTime now = DateUtils.getUTCCurrentDateTime();
			ctx.addBioCall(modality, probeSegments, gallerySegments, probeBytes, galleryBytes, matched, error,
					latencyMs, now);
		} catch (RuntimeException e) {
			// Statistics must never affect authentication.
		}
	}

	/** Records a modality whose SDK call was skipped because the probe had no usable data. */
	public static void recordSkippedNoProbeData(String modality, int probeSegments, int gallerySegments,
			long galleryBytes) {
		AuthStatsContext ctx = CURRENT.get();
		if (ctx == null) {
			return;
		}
		try {
			ctx.addSkippedBioCall(modality, probeSegments, gallerySegments, galleryBytes,
					DateUtils.getUTCCurrentDateTime());
		} catch (RuntimeException e) {
			// Statistics must never affect authentication.
		}
	}

	/** Records an exception that the global exception handler turned into IDA-MLC-007. */
	public static void recordUnhandled(Throwable error) {
		AuthStatsContext ctx = CURRENT.get();
		if (ctx == null || error == null) {
			return;
		}
		try {
			ctx.setUnhandled(error.getClass().getName(), error.getMessage());
		} catch (RuntimeException e) {
			// ignore
		}
	}
}
