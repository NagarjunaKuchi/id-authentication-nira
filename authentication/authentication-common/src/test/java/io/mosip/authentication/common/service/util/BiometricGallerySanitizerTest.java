package io.mosip.authentication.common.service.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import org.junit.Test;

import io.mosip.kernel.biometrics.entities.BIR;
import io.mosip.kernel.biometrics.entities.BIR.BIRBuilder;

public class BiometricGallerySanitizerTest {

	private static BIR bir(byte[] bdb) {
		return new BIRBuilder().withBdb(bdb).build();
	}

	@Test
	public void hasBdbIsFalseForNullBirNullBdbAndEmptyBdb() {
		assertFalse(BiometricGallerySanitizer.hasBdb(null));
		assertFalse(BiometricGallerySanitizer.hasBdb(bir(null)));
		assertFalse(BiometricGallerySanitizer.hasBdb(bir(new byte[0])));
	}

	@Test
	public void hasBdbIsTrueWhenDataIsPresent() {
		assertTrue(BiometricGallerySanitizer.hasBdb(bir(new byte[] { 1 })));
	}

	@Test
	public void withBdbReturnsEmptyListForNullOrEmptyInput() {
		assertTrue(BiometricGallerySanitizer.withBdb(null).isEmpty());
		assertTrue(BiometricGallerySanitizer.withBdb(Collections.emptyList()).isEmpty());
	}

	@Test
	public void withBdbKeepsOnlyUsableSegmentsInOrder() {
		BIR first = bir(new byte[] { 1 });
		BIR exception = bir(new byte[0]);
		BIR second = bir(new byte[] { 2 });
		BIR missing = bir(null);

		List<BIR> result = BiometricGallerySanitizer.withBdb(Arrays.asList(first, exception, second, missing, null));

		assertEquals(2, result.size());
		assertSame(first, result.get(0));
		assertSame(second, result.get(1));
	}

	@Test
	public void withBdbReturnsEmptyWhenNothingIsUsable() {
		assertTrue(BiometricGallerySanitizer.withBdb(Arrays.asList(bir(new byte[0]), bir(null))).isEmpty());
	}
}
