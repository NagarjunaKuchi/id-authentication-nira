package io.mosip.authentication.common.service.biosdklog;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;

import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.After;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.mosip.authentication.common.service.payloadlog.DecryptedPayloadLogContext;
import io.mosip.authentication.common.service.payloadlog.DecryptedPayloadLogService;
import io.mosip.authentication.common.service.repository.DecryptedPayloadLogRepository;
import io.mosip.kernel.biometrics.constant.BiometricType;
import io.mosip.kernel.biometrics.entities.BDBInfo;
import io.mosip.kernel.biometrics.entities.BIR;
import io.mosip.kernel.biometrics.entities.RegistryIDType;

public class BioSdkLogServiceTest {

	private static final byte[] DATA = "fingerprint-bytes".getBytes();

	private final ObjectMapper mapper = new ObjectMapper();

	@After
	public void clearRequest() {
		RequestContextHolder.resetRequestAttributes();
	}

	private BioSdkLogService service(boolean enabled, boolean includeData) {
		return new BioSdkLogService(mapper, enabled, includeData);
	}

	/** A payload-log context for a request, as the filter creates it. */
	private DecryptedPayloadLogContext parentContext(MockHttpServletRequest request) {
		DecryptedPayloadLogService payloadLog = new DecryptedPayloadLogService(
				mock(DecryptedPayloadLogRepository.class), mapper, true, "bioValue", "individualId", Runnable::run);
		return payloadLog.begin(request);
	}

	private static List<BIR> birs() {
		RegistryIDType format = new RegistryIDType();
		format.setType("7");
		BDBInfo info = new BDBInfo.BDBInfoBuilder().withType(Collections.singletonList(BiometricType.FINGER))
				.withSubtype(Arrays.asList("Left", "IndexFinger")).withFormat(format).build();
		return Collections.singletonList(new BIR.BIRBuilder().withBdb(DATA).withBdbInfo(info).build());
	}

	private static Map<String, String> flags() {
		Map<String, String> flags = new LinkedHashMap<>();
		flags.put("uniqueRefID", "ref-1");
		return flags;
	}

	private JsonNode first(List<String> entries) throws Exception {
		return mapper.readTree(entries.get(0));
	}

	// 1. disabled -> nothing recorded
	@Test
	public void disabledRecordsNothing() {
		DecryptedPayloadLogContext parent = parentContext(new MockHttpServletRequest("POST", "/x"));
		BioSdkLogService svc = service(false, false);
		BioSdkLogContext ctx = svc.begin(parent, "FINGER", "p", flags(), birs(), birs());
		assertNull(ctx);
		svc.completeWithResult(ctx, true);
		svc.completeWithError(ctx, new RuntimeException("x"));
		assertTrue(parent.getBioSdkRequests().isEmpty());
		assertTrue(parent.getBioSdkResponses().isEmpty());
	}

	// 2. no payload-log record for the request -> nothing recorded
	@Test
	public void noPayloadLogContextRecordsNothing() {
		BioSdkLogService svc = service(true, false);
		assertNull(svc.begin("FINGER", "p", flags(), birs(), birs()));
		assertNull(svc.begin(null, "FINGER", "p", flags(), birs(), birs()));
	}

	// 3. match: request without biometric data, response with the result
	@Test
	public void matchRecordedWithRedactedRequest() throws Exception {
		DecryptedPayloadLogContext parent = parentContext(new MockHttpServletRequest("POST", "/x"));
		BioSdkLogService svc = service(true, false);
		BioSdkLogContext ctx = svc.begin(parent, "FINGER", "com.example.Provider", flags(), birs(), birs());
		svc.completeWithResult(ctx, true);

		JsonNode req = first(parent.getBioSdkRequests());
		assertEquals(1, req.get("seq").asInt());
		assertEquals("FINGER", req.get("modality").asText());
		assertEquals("com.example.Provider", req.get("sdkProvider").asText());
		assertEquals("ref-1", req.get("flags").get("uniqueRefID").asText());
		assertEquals(DATA.length, req.get("sample").get(0).get("bdbLength").asInt());
		assertNotNull(req.get("sample").get(0).get("bdbSha256"));
		assertFalse(req.get("biometricDataIncluded").asBoolean());
		assertFalse(parent.getBioSdkRequests().get(0).contains(Base64.getEncoder().encodeToString(DATA)));

		JsonNode res = first(parent.getBioSdkResponses());
		assertEquals(1, res.get("seq").asInt());
		assertEquals("MATCH", res.get("outcome").asText());
		assertTrue(res.get("result").asBoolean());
		assertTrue(res.get("processingTimeMs").asLong() >= 0);
	}

	// 4. no match
	@Test
	public void noMatchRecorded() throws Exception {
		DecryptedPayloadLogContext parent = parentContext(new MockHttpServletRequest("POST", "/x"));
		BioSdkLogService svc = service(true, false);
		svc.completeWithResult(svc.begin(parent, "IRIS", "p", flags(), birs(), birs()), false);
		JsonNode res = first(parent.getBioSdkResponses());
		assertEquals("NO_MATCH", res.get("outcome").asText());
		assertFalse(res.get("result").asBoolean());
	}

	// 5. biometric data is included only when explicitly enabled
	@Test
	public void biometricDataIncludedWhenEnabled() {
		DecryptedPayloadLogContext parent = parentContext(new MockHttpServletRequest("POST", "/x"));
		BioSdkLogService svc = service(true, true);
		svc.begin(parent, "FINGER", "p", flags(), birs(), birs());
		String req = parent.getBioSdkRequests().get(0);
		assertTrue(req.contains("\"biometricDataIncluded\":true"));
		assertTrue(req.contains(Base64.getEncoder().encodeToString(DATA)));
	}

	// 6. exception: class, message, and the SDK reply recovered from the Jackson text
	@Test
	public void exceptionRecordedWithSdkReply() throws Exception {
		DecryptedPayloadLogContext parent = parentContext(new MockHttpServletRequest("POST", "/x"));
		BioSdkLogService svc = service(true, false);
		BioSdkLogContext ctx = svc.begin(parent, "FINGER", "p", flags(), birs(), birs());
		Exception cause = new IllegalStateException("Cannot construct instance of `io.mosip.biosdk.client.dto.ErrorDto`"
				+ " no String-argument constructor\n at [Source: (String)\"[\"INVALID_INPUT_PARAMETER\"]\"; line: 1, column: 2]");
		svc.completeWithError(ctx, new RuntimeException(cause));

		JsonNode res = first(parent.getBioSdkResponses());
		assertEquals("EXCEPTION", res.get("outcome").asText());
		assertEquals("java.lang.RuntimeException", res.get("errorClass").asText());
		assertEquals("[\"INVALID_INPUT_PARAMETER\"]", res.get("sdkReply").asText());
		assertTrue(res.get("errorMessage").asText().contains("ErrorDto"));
	}

	// 7. exception without a recoverable reply has no sdkReply
	@Test
	public void exceptionWithoutReply() throws Exception {
		DecryptedPayloadLogContext parent = parentContext(new MockHttpServletRequest("POST", "/x"));
		BioSdkLogService svc = service(true, false);
		svc.completeWithError(svc.begin(parent, "FACE", "p", flags(), birs(), birs()), new RuntimeException("boom"));
		JsonNode res = first(parent.getBioSdkResponses());
		assertNull(res.get("sdkReply"));
		assertEquals("EXCEPTION", res.get("outcome").asText());
	}

	// 8. only the first completion of a call is recorded
	@Test
	public void completedOnlyOnce() {
		DecryptedPayloadLogContext parent = parentContext(new MockHttpServletRequest("POST", "/x"));
		BioSdkLogService svc = service(true, false);
		BioSdkLogContext ctx = svc.begin(parent, "FINGER", "p", flags(), birs(), birs());
		svc.completeWithResult(ctx, true);
		svc.completeWithError(ctx, new RuntimeException("late"));
		assertEquals(1, parent.getBioSdkResponses().size());
	}

	// 9. several modalities in one request keep their order and sequence numbers
	@Test
	public void severalCallsPerRequestAreNumbered() throws Exception {
		DecryptedPayloadLogContext parent = parentContext(new MockHttpServletRequest("POST", "/x"));
		BioSdkLogService svc = service(true, false);
		svc.completeWithResult(svc.begin(parent, "FINGER", "p", flags(), birs(), birs()), true);
		svc.completeWithResult(svc.begin(parent, "FACE", "p", flags(), birs(), birs()), false);
		assertEquals(2, parent.getBioSdkRequests().size());
		assertEquals(2, mapper.readTree(parent.getBioSdkRequests().get(1)).get("seq").asInt());
		assertEquals("FACE", mapper.readTree(parent.getBioSdkResponses().get(1)).get("modality").asText());
	}

	// 10. the number of recorded calls per request is bounded
	@Test
	public void callsPerRequestAreBounded() {
		DecryptedPayloadLogContext parent = parentContext(new MockHttpServletRequest("POST", "/x"));
		BioSdkLogService svc = service(true, false);
		for (int i = 0; i < BioSdkLogService.MAX_CALLS_PER_REQUEST + 5; i++) {
			svc.begin(parent, "FINGER", "p", flags(), birs(), birs());
		}
		assertEquals(BioSdkLogService.MAX_CALLS_PER_REQUEST, parent.getBioSdkRequests().size());
		assertNull(svc.begin(parent, "FINGER", "p", flags(), birs(), birs()));
	}

	// 11. the context is found through the current HTTP request
	@Test
	public void contextFoundThroughCurrentRequest() {
		MockHttpServletRequest request = new MockHttpServletRequest("POST", "/x");
		DecryptedPayloadLogContext parent = parentContext(request);
		RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
		BioSdkLogService svc = service(true, false);
		BioSdkLogContext ctx = svc.begin("FINGER", "p", flags(), birs(), birs());
		assertNotNull(ctx);
		svc.completeWithResult(ctx, true);
		assertEquals(1, parent.getBioSdkRequests().size());
		assertEquals(1, parent.getBioSdkResponses().size());
	}

	// 12. the SDK reply is found in a nested cause
	@Test
	public void sdkReplyFoundInCause() {
		Throwable t = new RuntimeException("outer",
				new RuntimeException("x [Source: (String)\"[\"UNKNOWN_ERROR\"]\"; line: 1, column: 2]"));
		assertEquals("[\"UNKNOWN_ERROR\"]", BioSdkLogService.extractSdkResponse(t));
		assertNull(BioSdkLogService.extractSdkResponse(new RuntimeException("none")));
		assertNull(BioSdkLogService.extractSdkResponse(null));
	}
}
