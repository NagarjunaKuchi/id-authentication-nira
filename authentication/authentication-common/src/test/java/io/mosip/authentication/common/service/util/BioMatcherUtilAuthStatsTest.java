package io.mosip.authentication.common.service.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.springframework.test.util.ReflectionTestUtils;

import io.mosip.authentication.common.service.authstats.AuthStatsContext;
import io.mosip.authentication.common.service.authstats.AuthStatsHolder;
import io.mosip.authentication.core.spi.indauth.match.IdInfoFetcher;
import io.mosip.authentication.core.spi.indauth.match.IdMapping;
import io.mosip.kernel.biometrics.constant.BiometricType;
import io.mosip.kernel.biometrics.entities.BDBInfo;
import io.mosip.kernel.biometrics.entities.BIR;
import io.mosip.kernel.biometrics.spi.CbeffUtil;
import io.mosip.kernel.biosdk.provider.factory.BioAPIFactory;
import io.mosip.kernel.biosdk.provider.spi.iBioProviderApi;

/**
 * Checks that every BioSDK verify() call made by BioMatcherUtil is recorded for
 * auth statistics, including a call that throws, without changing the outcome.
 */
public class BioMatcherUtilAuthStatsTest {

	private BioMatcherUtil util;
	private iBioProviderApi provider;
	private AuthStatsContext ctx;

	@Before
	public void setUp() throws Exception {
		util = new BioMatcherUtil();
		IdInfoFetcher fetcher = mock(IdInfoFetcher.class);
		BioAPIFactory factory = mock(BioAPIFactory.class);
		CbeffUtil cbeff = mock(CbeffUtil.class);
		provider = mock(iBioProviderApi.class);
		ReflectionTestUtils.setField(util, "idInfoFetcher", fetcher);
		ReflectionTestUtils.setField(util, "bioApiFactory", factory);
		ReflectionTestUtils.setField(util, "cbeffUtil", cbeff);
		ReflectionTestUtils.setField(util, "bdbProcessedLevel", "Raw");
		when(fetcher.getTypeForIdName(anyString(), any())).thenReturn(Optional.of(BiometricType.FINGER.value()));
		when(factory.getBioProvider(any(), any())).thenReturn(provider);
		BDBInfo info = new BDBInfo.BDBInfoBuilder().withType(Arrays.asList(BiometricType.FINGER)).build();
		BIR gallery = new BIR.BIRBuilder().withBdbInfo(info).withBdb(new byte[20]).build();
		when(cbeff.getBIRDataFromXML(any())).thenReturn(Arrays.asList(gallery));
		ctx = new AuthStatsContext("test-id", "/auth", LocalDateTime.now(), System.nanoTime());
	}

	@After
	public void tearDown() {
		AuthStatsHolder.clear();
	}

	private double match(int entries) throws Exception {
		return match(entries, 20);
	}

	private double match(int entries, int probeBytes) throws Exception {
		String probe = Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[probeBytes]);
		String[] names = { "Left IndexFinger", "Left MiddleFinger" };
		Map<String, String> req = new LinkedHashMap<>();
		Map<String, String> ent = new LinkedHashMap<>();
		for (int i = 0; i < entries; i++) {
			req.put(names[i], probe);
			ent.put(names[i], "<xml/>");
		}
		Map<String, Object> props = new HashMap<>();
		props.put(IdMapping.class.getSimpleName(), new IdMapping[0]);
		return util.match(req, ent, props);
	}

	@Test
	public void matchedCallIsRecordedWithCountsAndSizes() throws Exception {
		when(provider.verify(any(), any(), any(), any())).thenReturn(true);
		AuthStatsHolder.set(ctx);
		assertEquals(100.0, match(2), 0.0);
		assertEquals(1, ctx.getBioCalls().size());
		assertEquals("FINGER", ctx.getBioCalls().get(0).getModality());
		assertEquals(AuthStatsContext.CALL_MATCHED, ctx.getBioCalls().get(0).getStatus());
	}

	@Test
	public void notMatchedCallIsRecorded() throws Exception {
		when(provider.verify(any(), any(), any(), any())).thenReturn(false);
		AuthStatsHolder.set(ctx);
		assertEquals(0.0, match(1), 0.0);
		assertEquals(AuthStatsContext.CALL_NOT_MATCHED, ctx.getBioCalls().get(0).getStatus());
	}

	@Test
	public void throwingCallIsRecordedAndStillPropagates() throws Exception {
		when(provider.verify(any(), any(), any(), any())).thenThrow(new IllegalStateException("sdk down"));
		AuthStatsHolder.set(ctx);
		try {
			match(1);
			fail("exception must propagate unchanged");
		} catch (IllegalStateException e) {
			assertEquals("sdk down", e.getMessage());
		}
		assertEquals(1, ctx.getBioCalls().size());
		assertEquals(AuthStatsContext.CALL_EXCEPTION, ctx.getBioCalls().get(0).getStatus());
	}

	@Test
	public void nothingIsRecordedWhenStatsAreOff() throws Exception {
		when(provider.verify(any(), any(), any(), any())).thenReturn(true);
		assertTrue(match(1) > 0);
		assertEquals(0, ctx.getBioCalls().size());
	}

	@Test
	public void probeBelowMinimumSizeSkipsTheSdkCallAndIsNotMatched() throws Exception {
		ReflectionTestUtils.setField(util, "minBdbBytes", 11);
		AuthStatsHolder.set(ctx);
		assertEquals(0.0, match(1, 5), 0.0);
		verify(provider, never()).verify(any(), any(), any(), any());
		assertEquals(1, ctx.getBioCalls().size());
		assertEquals(AuthStatsContext.CALL_SKIPPED_NO_PROBE_DATA, ctx.getBioCalls().get(0).getStatus());
	}

	@Test
	public void probeAtMinimumSizeIsSentToTheSdk() throws Exception {
		ReflectionTestUtils.setField(util, "minBdbBytes", 11);
		when(provider.verify(any(), any(), any(), any())).thenReturn(true);
		assertEquals(100.0, match(1, 11), 0.0);
		verify(provider).verify(any(), any(), any(), any());
	}

	@Test
	public void vendorErrorParseFailureStillPropagatesUnchanged() throws Exception {
		RuntimeException parseFailure = new RuntimeException(new IllegalStateException(
				"Cannot construct instance of `io.mosip.biosdk.client.dto.ErrorDto` from String value ('MISSING_INPUT_PARAMETER')"));
		when(provider.verify(any(), any(), any(), any())).thenThrow(parseFailure);
		try {
			match(1);
			fail("must propagate");
		} catch (RuntimeException e) {
			assertEquals(parseFailure, e);
		}
	}
}
