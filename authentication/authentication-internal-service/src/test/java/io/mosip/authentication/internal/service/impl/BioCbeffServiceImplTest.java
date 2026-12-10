package io.mosip.authentication.internal.service.impl;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.MockitoJUnitRunner;

import com.fasterxml.jackson.databind.ObjectMapper;

import io.mosip.authentication.common.service.entity.IdentityEntity;
import io.mosip.authentication.common.service.impl.IdServiceImpl;
import io.mosip.authentication.common.service.repository.IdentityCacheRepository;
import io.mosip.authentication.common.service.transaction.manager.IdAuthSecurityManager;
import io.mosip.authentication.core.constant.IdAuthenticationErrorConstants;
import io.mosip.authentication.core.exception.IdAuthenticationBusinessException;
import io.mosip.authentication.core.indauth.dto.IdType;
import io.mosip.authentication.internal.service.dto.BioCbeffResponseDTO;
import io.mosip.authentication.internal.service.dto.BioSegmentRemarkDTO;
import io.mosip.kernel.biometrics.constant.BiometricType;
import io.mosip.kernel.biometrics.entities.BDBInfo;
import io.mosip.kernel.biometrics.entities.BIR;
import io.mosip.kernel.biometrics.entities.RegistryIDType;
import io.mosip.kernel.biometrics.spi.CbeffUtil;

@RunWith(MockitoJUnitRunner.Silent.class)
public class BioCbeffServiceImplTest {

	private static final String NIN = "CM12345678ABCD";
	private static final String HASH = "hash-of-nin";
	private static final String MISSING = IdAuthenticationErrorConstants.BIOMETRIC_MISSING.getErrorCode();

	@InjectMocks
	private BioCbeffServiceImpl service;
	@Mock
	private IdServiceImpl idService;
	@Mock
	private IdentityCacheRepository identityRepo;
	@Mock
	private IdAuthSecurityManager securityManager;
	@Mock
	private CbeffUtil cbeffUtil;
	@Spy
	private ObjectMapper mapper = new ObjectMapper();

	private IdentityEntity entity;

	@Before
	public void setUp() throws Exception {
		when(securityManager.hash(NIN)).thenReturn(HASH);
		entity = new IdentityEntity();
		entity.setId(HASH);
		entity.setBiometricData(json("Face", "x", "Iris_Left", "x", "faceRawImage", "x"));
		when(identityRepo.findById(HASH)).thenReturn(Optional.of(entity));
		when(cbeffUtil.createXML(any())).thenReturn("<BIR/>".getBytes(StandardCharsets.UTF_8));
	}

	private byte[] json(String... kv) throws Exception {
		Map<String, String> m = new LinkedHashMap<>();
		for (int i = 0; i < kv.length; i += 2) {
			m.put(kv[i], kv[i + 1]);
		}
		return new ObjectMapper().writeValueAsBytes(m);
	}

	private void decryptsTo(String... kv) throws Exception {
		Map<String, Object> bio = new LinkedHashMap<>();
		for (int i = 0; i < kv.length; i += 2) {
			bio.put(kv[i], kv[i + 1]);
		}
		Map<String, Object> identity = new LinkedHashMap<>();
		identity.put("biometrics", bio);
		when(idService.getIdentity(eq(NIN), anyBoolean(), any(IdType.class), anySet())).thenReturn(identity);
	}

	private static BIR bir(byte[] bdb, BiometricType type, String format) {
		BIR b = new BIR();
		b.setBdb(bdb);
		BDBInfo info = new BDBInfo();
		if (type != null) {
			info.setType(List.of(type));
		}
		if (format != null) {
			RegistryIDType r = new RegistryIDType();
			r.setType(format);
			info.setFormat(r);
		}
		b.setBdbInfo(info);
		return b;
	}

	private void parsesTo(String modality, BIR... birs) throws Exception {
		when(cbeffUtil.getBIRDataFromXMLType(any(), eq(modality))).thenReturn(List.of(birs));
	}

	private void assertMissing(Exception e, String what) {
		assertTrue(e.getClass().getName(), e instanceof IdAuthenticationBusinessException);
		IdAuthenticationBusinessException b = (IdAuthenticationBusinessException) e;
		assertEquals(MISSING, b.getErrorCode());
		assertTrue(b.getErrorText(), b.getErrorText().contains(what));
	}

	@Test
	public void buildsCbeffAndExcludesFaceRawImage() throws Exception {
		decryptsTo("Face", "<x/>", "Iris_Left", "<y/>");
		parsesTo("FACE", bir(new byte[] { 1 }, BiometricType.FACE, "8"));
		parsesTo("IRIS", bir(new byte[] { 2 }, BiometricType.IRIS, "9"));

		BioCbeffResponseDTO r = service.getCbeff(NIN, IdType.UIN, null);

		assertEquals(2, r.getBirCount());
		assertEquals(List.of("Face", "Iris_Left"), r.getIncludedKeys());
		assertTrue(r.getSkippedKeys().isEmpty());
		assertEquals("<BIR/>", new String(Base64.getDecoder().decode(r.getCbeff()), StandardCharsets.UTF_8));
		verify(idService).getIdentity(eq(NIN), eq(true), eq(IdType.UIN), org.mockito.ArgumentMatchers.argThat(
				(Set<String> s) -> s.size() == 2 && !s.contains("faceRawImage")));
	}

	private static BioSegmentRemarkDTO row(BioCbeffResponseDTO r, String key, int index) {
		return r.getSegments().stream().filter(x -> key.equals(x.getKey())).skip(index).findFirst().get();
	}

	@Test
	public void nullAndEmptyBdbAreReportedWithRemarksAndLeftOutOfTheCbeff() throws Exception {
		decryptsTo("Face", "<x/>", "Iris_Left", "<y/>");
		parsesTo("FACE", bir(new byte[] { 1, 2, 3 }, BiometricType.FACE, "8"), bir(null, BiometricType.FACE, "8"),
				bir(new byte[0], BiometricType.FACE, "8"));
		parsesTo("IRIS", bir(new byte[0], BiometricType.IRIS, "9"));

		BioCbeffResponseDTO r = service.getCbeff(NIN, IdType.UIN, null);

		assertEquals(1, r.getBirCount());
		assertEquals(List.of("Face"), r.getIncludedKeys());
		assertEquals(List.of("Iris_Left"), r.getSkippedKeys());
		assertEquals(4, r.getSegments().size());

		BioSegmentRemarkDTO ok = row(r, "Face", 0);
		assertTrue(ok.isIncluded());
		assertEquals("OK", ok.getRemarks());
		assertEquals(Integer.valueOf(3), ok.getBdbLength());
		assertEquals("FACE", ok.getBiometricType());
		assertEquals("8", ok.getFormat());

		BioSegmentRemarkDTO nullBdb = row(r, "Face", 1);
		assertTrue(!nullBdb.isIncluded());
		assertEquals("BDB is null", nullBdb.getRemarks());
		assertEquals(null, nullBdb.getBdbLength());

		assertEquals("BDB is empty (0 bytes)", row(r, "Face", 2).getRemarks());
		assertEquals("BDB is empty (0 bytes)", row(r, "Iris_Left", 0).getRemarks());
	}

	@Test
	public void nothingUsableStillSucceedsWithRemarksAndNoCbeff() throws Exception {
		decryptsTo("Face", "<x/>", "Iris_Left", "<y/>");
		parsesTo("FACE", bir(null, BiometricType.FACE, "8"));
		parsesTo("IRIS", bir(new byte[0], BiometricType.IRIS, "9"));

		BioCbeffResponseDTO r = service.getCbeff(NIN, IdType.UIN, null);

		assertEquals(null, r.getCbeff());
		assertEquals(0, r.getBirCount());
		assertEquals("BDB is null", row(r, "Face", 0).getRemarks());
		assertEquals("BDB is empty (0 bytes)", row(r, "Iris_Left", 0).getRemarks());
		verify(cbeffUtil, never()).createXML(any());
	}

	@Test
	public void segmentWithoutBdbInfoTypeOrFormatIsReported() throws Exception {
		decryptsTo("Face", "<x/>", "Iris_Left", "<y/>");
		parsesTo("FACE", bir(new byte[] { 1 }, null, "8"), bir(new byte[] { 1 }, BiometricType.FACE, null));
		BIR noInfo = new BIR();
		noInfo.setBdb(new byte[] { 1 });
		parsesTo("IRIS", noInfo);

		BioCbeffResponseDTO r = service.getCbeff(NIN, IdType.UIN, null);

		assertEquals("Biometric type is missing", row(r, "Face", 0).getRemarks());
		assertEquals("Format type is missing", row(r, "Face", 1).getRemarks());
		assertEquals("BDB info is missing", row(r, "Iris_Left", 0).getRemarks());
		assertEquals(0, r.getBirCount());
	}

	@Test
	public void nullBdbAndMissingFormatAreBothReported() throws Exception {
		decryptsTo("Face", "<x/>", "Iris_Left", "<y/>");
		parsesTo("FACE", bir(null, BiometricType.FACE, null));
		parsesTo("IRIS", bir(new byte[] { 9 }, BiometricType.IRIS, "9"));

		BioCbeffResponseDTO r = service.getCbeff(NIN, IdType.UIN, null);

		assertEquals("BDB is null; Format type is missing", row(r, "Face", 0).getRemarks());
		assertEquals(1, r.getBirCount());
	}

	@Test
	public void unparseableCbeffAndBlankOrAbsentValuesAreReportedPerEntry() throws Exception {
		decryptsTo("Face", "not xml", "Iris_Left", "  ");
		when(cbeffUtil.getBIRDataFromXMLType(any(), eq("FACE"))).thenThrow(new RuntimeException("bad xml"));

		BioCbeffResponseDTO r = service.getCbeff(NIN, IdType.UIN, null);
		assertEquals("CBEFF could not be parsed (RuntimeException)", row(r, "Face", 0).getRemarks());
		assertEquals("Decrypted value is null or blank", row(r, "Iris_Left", 0).getRemarks());
		assertEquals(0, r.getBirCount());

		decryptsTo("Face", "<x/>");   // Iris_Left absent from the decrypted result
		parsesTo("FACE", bir(new byte[] { 1 }, BiometricType.FACE, "8"));
		r = service.getCbeff(NIN, IdType.UIN, null);
		assertEquals("Decrypted value is null or blank", row(r, "Iris_Left", 0).getRemarks());
		assertEquals(1, r.getBirCount());
	}

	@Test
	public void entryWithNoSegmentOfItsModalityIsReported() throws Exception {
		decryptsTo("Face", "<x/>", "Iris_Left", "<y/>");
		parsesTo("FACE");
		parsesTo("IRIS", bir(new byte[] { 1 }, BiometricType.IRIS, "9"));

		BioCbeffResponseDTO r = service.getCbeff(NIN, IdType.UIN, null);
		assertEquals("No FACE segment found in the CBEFF", row(r, "Face", 0).getRemarks());
		assertEquals(1, r.getBirCount());
	}

	@Test
	public void requestedEntryNotStoredOrNotAModalityIsMissing() throws Exception {
		for (String key : new String[] { "Finger_Left Thumb", "faceRawImage", "Foo" }) {
			try {
				service.getCbeff(NIN, IdType.UIN, Set.of(key));
				fail(key);
			} catch (Exception e) {
				assertMissing(e, key);
			}
		}
	}

	@Test
	public void noBioDataAtAllIsMissing() throws Exception {
		entity.setBiometricData(null);
		try {
			service.getCbeff(NIN, IdType.UIN, null);
			fail();
		} catch (Exception e) {
			assertMissing(e, "biometric");
		}
		entity.setBiometricData(json("faceRawImage", "x"));
		try {
			service.getCbeff(NIN, IdType.UIN, null);
			fail();
		} catch (Exception e) {
			assertMissing(e, "biometric");
		}
		entity.setBiometricData("not json".getBytes(StandardCharsets.UTF_8));
		try {
			service.getCbeff(NIN, IdType.UIN, null);
			fail();
		} catch (Exception e) {
			assertMissing(e, "biometric");
		}
	}

	@Test
	public void unknownOrDeletedIdIsNotAvailableAndNothingIsDecrypted() throws Exception {
		when(identityRepo.findById(HASH)).thenReturn(Optional.empty());
		assertNotAvailable();
		entity.setDeleted(true);
		when(identityRepo.findById(HASH)).thenReturn(Optional.of(entity));
		assertNotAvailable();
		verify(idService, never()).getIdentity(any(), anyBoolean(), any(IdType.class), anySet());
	}

	private void assertNotAvailable() {
		try {
			service.getCbeff(NIN, IdType.UIN, null);
			fail();
		} catch (IdAuthenticationBusinessException e) {
			assertEquals(IdAuthenticationErrorConstants.ID_NOT_AVAILABLE.getErrorCode(), e.getErrorCode());
		}
	}
}
