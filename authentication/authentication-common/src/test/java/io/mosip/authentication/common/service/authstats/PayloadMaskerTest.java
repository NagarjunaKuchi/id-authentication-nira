package io.mosip.authentication.common.service.authstats;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;

import org.junit.Test;

import com.fasterxml.jackson.databind.ObjectMapper;

public class PayloadMaskerTest {

	private final PayloadMasker masker = new PayloadMasker(new ObjectMapper(),
			new HashSet<>(Arrays.asList("biovalue", "otp")), Collections.singleton("individualid"));

	@Test
	public void fullyMasksAtAnyDepthCaseInsensitively() {
		String out = masker.mask("{\"OTP\":\"123\",\"request\":{\"biometrics\":[{\"data\":{\"bioValue\":\"SECRET\"}}]}}");
		assertFalse(out.contains("SECRET"));
		assertFalse(out.contains("123"));
		assertTrue(out.contains(PayloadMasker.MASK));
	}

	@Test
	public void partialMaskKeepsLastFour() {
		String out = masker.mask("{\"individualId\":\"1234567890\"}");
		assertTrue(out.contains("****7890"));
		assertFalse(out.contains("123456"));
	}

	@Test
	public void unparseableInputIsNeverStored() {
		assertEquals(PayloadMasker.UNPARSEABLE, masker.mask("not json"));
	}

	@Test
	public void nullStaysNull() {
		assertNull(masker.mask(null));
	}
}
