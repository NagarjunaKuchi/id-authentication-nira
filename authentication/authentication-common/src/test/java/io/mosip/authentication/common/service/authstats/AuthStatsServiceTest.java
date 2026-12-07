package io.mosip.authentication.common.service.authstats;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;

import com.fasterxml.jackson.databind.ObjectMapper;

import io.mosip.authentication.common.service.entity.AuthBioSdkCallEntity;
import io.mosip.authentication.common.service.entity.AuthRequestBioEntity;
import io.mosip.authentication.common.service.entity.AuthRequestDetailEntity;
import io.mosip.authentication.common.service.entity.AuthRequestPayloadEntity;
import io.mosip.authentication.common.service.repository.AuthBioSdkCallRepository;
import io.mosip.authentication.common.service.repository.AuthRequestBioRepository;
import io.mosip.authentication.common.service.repository.AuthRequestDetailRepository;
import io.mosip.authentication.common.service.repository.AuthRequestPayloadRepository;

public class AuthStatsServiceTest {

	private static final String MASKED = "bioValue,requestSessionKey,sessionKey,requestHMAC,otp,pin,password";
	private static final String URI = "/idauthentication/v1/auth/MISP-LICENSE-KEY/1873299273/SECRET-API-KEY";

	private static final String REQUEST = "{\"transactionID\":\"8673398807\",\"individualId\":\"cm7200610@nin\","
			+ "\"individualIdType\":\"UIN\",\"requestedAuth\":{\"bio\":true,\"otp\":false,\"demo\":false},"
			+ "\"request\":{\"biometrics\":["
			+ "{\"data\":{\"bioType\":\"Finger\",\"bioSubType\":\"Right IndexFinger\",\"bioValue\":\"SECRETBIO\","
			+ "\"deviceServiceVersion\":\"1.0\",\"deviceProviderID\":\"PRV1\","
			+ "\"digitalId\":{\"make\":\"MakeA\",\"model\":\"ModelB\",\"deviceSubType\":\"Slap\","
			+ "\"deviceProvider\":\"ProviderC\",\"serialNo\":\"SERIAL-1\"}}},"
			+ "{\"data\":{\"bioType\":\"Finger\",\"bioSubType\":\"Left IndexFinger\",\"bioValue\":\"SECRETBIO2\"}},"
			+ "{\"data\":{\"bioType\":\"Face\",\"bioSubType\":\"UNKNOWN\",\"bioValue\":\"SECRETBIO3\"}}]}}";

	private static final String ERROR_RESPONSE = "{\"response\":{\"authStatus\":false},\"errors\":"
			+ "[{\"errorCode\":\"IDA-MLC-007\",\"errorMessage\":\"Request could not be processed. Please try again\"}]}";

	private final ObjectMapper mapper = new ObjectMapper();
	private AuthRequestDetailRepository detailRepo;
	private AuthRequestBioRepository bioRepo;
	private AuthBioSdkCallRepository callRepo;
	private AuthRequestPayloadRepository payloadRepo;

	@Before
	public void setUp() {
		detailRepo = mock(AuthRequestDetailRepository.class);
		bioRepo = mock(AuthRequestBioRepository.class);
		callRepo = mock(AuthBioSdkCallRepository.class);
		payloadRepo = mock(AuthRequestPayloadRepository.class);
	}

	@After
	public void clearHolder() {
		AuthStatsHolder.clear();
	}

	private AuthStatsService service(boolean stats, boolean payload) {
		return new AuthStatsService(detailRepo, bioRepo, callRepo, payloadRepo, mapper, stats, payload, 7, "salt",
				MASKED, "individualId", Runnable::run);
	}

	private AuthStatsContext run(AuthStatsService svc, String request, String response, String outcome,
			Runnable duringRequest) {
		MockHttpServletRequest http = new MockHttpServletRequest("POST", URI);
		http.setRequestURI(URI);
		AuthStatsContext ctx = svc.begin(http);
		if (ctx != null) {
			svc.captureDecryptedRequest(ctx, () -> request);
		}
		if (duringRequest != null) {
			duringRequest.run();
		}
		svc.complete(ctx, response, 200, outcome, null);
		svc.end();
		return ctx;
	}

	private AuthRequestDetailEntity savedDetail() {
		ArgumentCaptor<AuthRequestDetailEntity> c = ArgumentCaptor.forClass(AuthRequestDetailEntity.class);
		verify(detailRepo).save(c.capture());
		return c.getValue();
	}

	// ---- switches ----------------------------------------------------------------------------

	@Test
	public void statsOff_payloadOff_nothingIsRecorded() {
		AuthStatsService svc = service(false, false);
		assertNull(run(svc, REQUEST, "{}", "SUCCESS", null));
		verifyNoMoreInteractions(detailRepo, bioRepo, callRepo, payloadRepo);
		assertFalse(AuthStatsHolder.isActive());
	}

	@Test
	public void statsOff_payloadOn_payloadDoesNotWork() {
		AuthStatsService svc = service(false, true);
		assertFalse(svc.isPayloadEnabled());
		assertNull(run(svc, REQUEST, "{}", "SUCCESS", null));
		verifyNoMoreInteractions(detailRepo, bioRepo, callRepo, payloadRepo);
	}

	@Test
	public void statsOn_payloadOff_statsWorkWithoutPayload() {
		AuthStatsService svc = service(true, false);
		run(svc, REQUEST, "{\"response\":{}}", "SUCCESS", null);
		verify(detailRepo, times(1)).save(any(AuthRequestDetailEntity.class));
		verify(payloadRepo, never()).save(any(AuthRequestPayloadEntity.class));
	}

	@Test
	public void statsOn_payloadOn_payloadIsStoredMasked() {
		AuthStatsService svc = service(true, true);
		AuthStatsContext ctx = run(svc, REQUEST, "{\"response\":{}}", "SUCCESS", null);
		ArgumentCaptor<AuthRequestPayloadEntity> c = ArgumentCaptor.forClass(AuthRequestPayloadEntity.class);
		verify(payloadRepo).save(c.capture());
		AuthRequestPayloadEntity p = c.getValue();
		assertEquals(ctx.getId(), p.getId());
		assertEquals("ALL", p.getCaptureReason());
		assertFalse(p.getDecryptedRequest().contains("SECRETBIO"));
		assertTrue(p.getExpiresDtimes().isAfter(p.getRequestDtimes().plusDays(6)));
	}

	// ---- request shape -----------------------------------------------------------------------

	@Test
	public void detailAndBioRowsAreDerivedFromRequest() {
		AuthStatsService svc = service(true, false);
		AuthStatsContext ctx = run(svc, REQUEST, "{\"response\":{}}", "SUCCESS", null);
		AuthRequestDetailEntity d = savedDetail();
		assertEquals(ctx.getId(), d.getId());
		assertEquals("8673398807", d.getRequestTrnId());
		assertEquals("1873299273", d.getRequestedEntityId());
		assertEquals("/idauthentication/v1/auth", d.getEndpoint());
		assertFalse("license / api key must not be stored", d.getEndpoint().contains("SECRET"));
		assertEquals("UIN", d.getRefIdType());
		assertEquals(64, d.getRefIdHash().length());
		assertFalse(d.getRefIdHash().contains("cm7200610"));
		assertTrue(d.getIsBioRequested());
		assertFalse(d.getIsOtpRequested());
		assertEquals("FACE,FINGER", d.getBioModalities());
		assertEquals(Integer.valueOf(3), d.getBioItemCount());
		assertEquals(Integer.valueOf(2), d.getFingerCount());
		assertEquals(Integer.valueOf(0), d.getIrisCount());
		assertEquals(Integer.valueOf(1), d.getFaceCount());
		assertEquals("200/SUCCESS", d.getResponseStatus());
		assertNull(d.getFailureStage());
		assertEquals("IDA", d.getCrBy());
		assertFalse(d.getIsDeleted());

		@SuppressWarnings("unchecked")
		ArgumentCaptor<List<AuthRequestBioEntity>> bc = ArgumentCaptor.forClass(List.class);
		verify(bioRepo).saveAll(bc.capture());
		List<AuthRequestBioEntity> bios = bc.getValue();
		assertEquals(3, bios.size());
		AuthRequestBioEntity first = bios.get(0);
		assertEquals(ctx.getId(), first.getAuthRequestId());
		assertEquals("Finger", first.getBioType());
		assertEquals("Right IndexFinger", first.getBioSubType());
		assertEquals("MakeA", first.getDeviceMake());
		assertEquals("ModelB", first.getDeviceModel());
		assertEquals("PRV1", first.getDeviceProviderId());
	}

	@Test
	public void biometricDataGivenAsJwtIsDecoded() {
		String payload = "{\"bioType\":\"Iris\",\"bioSubType\":\"Left\",\"bioValue\":\"X\"}";
		String jwt = "e30." + Base64.getUrlEncoder().withoutPadding().encodeToString(payload.getBytes(StandardCharsets.UTF_8))
				+ ".sig";
		String request = "{\"transactionID\":\"t1\",\"requestedAuth\":{\"bio\":true},\"request\":{\"biometrics\":[{\"data\":\""
				+ jwt + "\"}]}}";
		run(service(true, false), request, "{\"response\":{}}", "SUCCESS", null);
		AuthRequestDetailEntity d = savedDetail();
		assertEquals(Integer.valueOf(1), d.getIrisCount());
		assertEquals("IRIS", d.getBioModalities());
	}

	@Test
	public void deviceDetailsAreNotStoredWhenAbsent_andOtpOnlyRequestHasNoBioRows() {
		String request = "{\"transactionID\":\"t2\",\"requestedAuth\":{\"otp\":true},\"request\":{\"otp\":\"123456\"}}";
		run(service(true, false), request, "{\"response\":{}}", "SUCCESS", null);
		AuthRequestDetailEntity d = savedDetail();
		assertTrue(d.getIsOtpRequested());
		assertFalse(d.getIsBioRequested());
		assertNull(d.getBioItemCount());
		verify(bioRepo, never()).saveAll(any());
	}

	// ---- BioSDK calls and failure stage -------------------------------------------------------

	@Test
	public void bioSdkCallsAreRecordedInOrder() {
		AuthStatsService svc = service(true, false);
		AuthStatsContext ctx = run(svc, REQUEST, "{\"response\":{}}", "FAILED", () -> {
			AuthStatsHolder.recordBioCall("FINGER", 2, 4, 1000, 2000, Boolean.TRUE, null, 12);
			AuthStatsHolder.recordBioCall("FACE", 1, 1, 500, 600, Boolean.FALSE, null, 8);
		});
		@SuppressWarnings("unchecked")
		ArgumentCaptor<List<AuthBioSdkCallEntity>> cc = ArgumentCaptor.forClass(List.class);
		verify(callRepo).saveAll(cc.capture());
		List<AuthBioSdkCallEntity> calls = cc.getValue();
		assertEquals(2, calls.size());
		assertEquals(Integer.valueOf(1), calls.get(0).getCallSeq());
		assertEquals("FINGER", calls.get(0).getModality());
		assertEquals("MATCHED", calls.get(0).getCallStatus());
		assertEquals(Integer.valueOf(2), calls.get(0).getProbeSegmentCount());
		assertEquals(Integer.valueOf(4), calls.get(0).getGallerySegmentCount());
		assertEquals("NOT_MATCHED", calls.get(1).getCallStatus());
		assertEquals(ctx.getId(), calls.get(1).getAuthRequestId());
		assertEquals("BIO_NOT_MATCHED", savedDetail().getFailureStage());
	}

	@Test
	public void sdkExceptionGivesBiosdkExceptionStage() {
		run(service(true, false), REQUEST, ERROR_RESPONSE, "FAILED", () -> AuthStatsHolder.recordBioCall("FINGER", 1, 1,
				10, 10, null, new IllegalStateException("boom"), 3));
		AuthRequestDetailEntity d = savedDetail();
		assertEquals("BIOSDK_EXCEPTION", d.getFailureStage());
		assertEquals("IDA-MLC-007", d.getErrorCode());
		@SuppressWarnings("unchecked")
		ArgumentCaptor<List<AuthBioSdkCallEntity>> cc = ArgumentCaptor.forClass(List.class);
		verify(callRepo).saveAll(cc.capture());
		assertEquals("EXCEPTION", cc.getValue().get(0).getCallStatus());
		assertEquals("java.lang.IllegalStateException", cc.getValue().get(0).getExceptionClass());
		assertEquals("boom", cc.getValue().get(0).getExceptionMessage());
	}

	@Test
	public void unhandledExceptionIsRecordedWithClass() {
		run(service(true, false), REQUEST, ERROR_RESPONSE, "FAILED",
				() -> AuthStatsHolder.recordUnhandled(new NullPointerException("bir is null")));
		AuthRequestDetailEntity d = savedDetail();
		assertEquals("UNHANDLED_EXCEPTION", d.getFailureStage());
		assertEquals("java.lang.NullPointerException", d.getExceptionClass());
		assertEquals("IDA-MLC-007", d.getErrorCode());
		assertTrue(d.getErrorMessage().contains("Request could not be processed"));
	}

	@Test
	public void requestThatNeverDecryptedIsRejectedStage() {
		run(service(true, false), null, ERROR_RESPONSE, "ERROR", null);
		AuthRequestDetailEntity d = savedDetail();
		assertEquals("REQUEST_REJECTED", d.getFailureStage());
		assertFalse(d.getIsBioRequested());
	}

	// ---- robustness --------------------------------------------------------------------------

	@Test
	public void onlyOneRecordPerRequest() {
		AuthStatsService svc = service(true, false);
		MockHttpServletRequest http = new MockHttpServletRequest("POST", URI);
		AuthStatsContext ctx = svc.begin(http);
		svc.complete(ctx, "{}", 200, "SUCCESS", null);
		svc.complete(ctx, "{}", 200, "ERROR", "again");
		verify(detailRepo, times(1)).save(any(AuthRequestDetailEntity.class));
	}

	@Test
	public void repositoryFailureNeverPropagates() {
		doThrow(new RuntimeException("db down")).when(detailRepo).save(any(AuthRequestDetailEntity.class));
		run(service(true, true), REQUEST, "{}", "SUCCESS", null);
		verify(detailRepo).save(any(AuthRequestDetailEntity.class));
	}

	@Test
	public void unparseableRequestStillWritesADetailRow() {
		run(service(true, false), "not json", "{}", "FAILED", null);
		AuthRequestDetailEntity d = savedDetail();
		assertNotNull(d.getId());
		assertEquals("REQUEST_REJECTED", d.getFailureStage());
	}

	@Test
	public void holderIsNoOpWithoutContext() {
		AuthStatsHolder.clear();
		AuthStatsHolder.recordBioCall("FINGER", 1, 1, 1, 1, Boolean.TRUE, null, 1);
		AuthStatsHolder.recordUnhandled(new RuntimeException("x"));
		assertFalse(AuthStatsHolder.isActive());
	}

	@Test
	public void endUnbindsTheThread() {
		AuthStatsService svc = service(true, false);
		svc.begin(new MockHttpServletRequest("POST", URI));
		assertTrue(AuthStatsHolder.isActive());
		svc.end();
		assertFalse(AuthStatsHolder.isActive());
	}
}
