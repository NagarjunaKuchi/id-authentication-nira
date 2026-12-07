package io.mosip.authentication.common.service.util;

import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

import io.mosip.kernel.biometrics.entities.BIR;

/**
 * Removes biometric segments that carry no biometric data from a gallery
 * (the biometrics stored against the identity), before the gallery is handed
 * to the Bio SDK.
 *
 * <p>
 * A stored segment can have an empty BDB, for example the placeholder entries
 * kept for biometric exceptions. Such segments cannot be matched, and SDKs are
 * not expected to cope with them. The gallery is cleaned once, where it is
 * built ({@code IdInfoFetcherImpl}), so that every consumer sees the same
 * usable segments and a modality left with no usable segment is reported as
 * missing in one place.
 * </p>
 */
public final class BiometricGallerySanitizer {

	private BiometricGallerySanitizer() {
	}

	/**
	 * Checks whether the BIR carries biometric data.
	 *
	 * @param bir the bir
	 * @return true if the BIR has a non-empty BDB
	 */
	public static boolean hasBdb(BIR bir) {
		return bir != null && bir.getBdb() != null && bir.getBdb().length > 0;
	}

	/**
	 * Returns the BIRs whose BDB has at least {@code minBdbBytes} bytes (and at
	 * least one byte), in their original order.
	 *
	 * @param birs        the birs, may be null
	 * @param minBdbBytes smallest BDB size accepted; values below 1 mean 1
	 * @return a new list, never null, possibly empty
	 */
	public static List<BIR> withBdb(List<BIR> birs, int minBdbBytes) {
		if (birs == null || birs.isEmpty()) {
			return Collections.emptyList();
		}
		int min = Math.max(1, minBdbBytes);
		return birs.stream().filter(bir -> bir != null && bir.getBdb() != null && bir.getBdb().length >= min)
				.collect(Collectors.toList());
	}

	/**
	 * Returns the BIRs that carry biometric data, in their original order.
	 *
	 * @param birs the birs, may be null
	 * @return a new list, never null, possibly empty
	 */
	public static List<BIR> withBdb(List<BIR> birs) {
		if (birs == null || birs.isEmpty()) {
			return Collections.emptyList();
		}
		return birs.stream().filter(BiometricGallerySanitizer::hasBdb).collect(Collectors.toList());
	}
}
