package io.mosip.authentication.common.service.impl;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.InjectMocks;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.TestContext;
import org.springframework.test.context.junit4.SpringRunner;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.context.WebApplicationContext;

import io.mosip.authentication.common.service.config.IDAMappingConfig;
import io.mosip.authentication.common.service.factory.IDAMappingFactory;
import io.mosip.authentication.common.service.impl.match.BioMatchType;
import io.mosip.authentication.common.service.impl.match.DemoMatchType;
import io.mosip.authentication.common.service.impl.match.IdaIdMapping;
import io.mosip.authentication.common.service.util.EnvUtil;
import io.mosip.authentication.core.indauth.dto.IdentityDTO;
import io.mosip.authentication.core.indauth.dto.IdentityInfoDTO;
import io.mosip.authentication.core.indauth.dto.RequestDTO;
import io.mosip.authentication.core.spi.bioauth.CbeffDocType;
import io.mosip.authentication.core.spi.indauth.match.IdMapping;
import io.mosip.authentication.core.util.DemoNormalizer;
import io.mosip.kernel.biometrics.constant.BiometricType;
import io.mosip.kernel.biometrics.entities.BDBInfo;
import io.mosip.kernel.biometrics.entities.BIR;
import io.mosip.kernel.biometrics.entities.RegistryIDType;
import io.mosip.kernel.biometrics.spi.CbeffUtil;

@ContextConfiguration(classes = { TestContext.class, WebApplicationContext.class, IDAMappingFactory.class,
		IDAMappingConfig.class })
@RunWith(SpringRunner.class)
@Import(EnvUtil.class)
@WebMvcTest
public class IdInfoFetcherImplTest {

	
	@InjectMocks
	IdInfoFetcherImpl idInfoFetcherImpl;
	
	/** The demo normalizer. */
	@Autowired(required = false)
	private DemoNormalizer demoNormalizer;
	
	/** The id mapping config. */
	@Autowired
	private IDAMappingConfig idMappingConfig;
	
	/** The environment. */
	@Autowired
	private EnvUtil environment;
	
	@Before
	public void before() {
		ReflectionTestUtils.setField(idInfoFetcherImpl, "demoNormalizer", demoNormalizer);
		ReflectionTestUtils.setField(idInfoFetcherImpl, "idMappingConfig", idMappingConfig);
		ReflectionTestUtils.setField(idInfoFetcherImpl, "environment", environment);
		EnvUtil.setDefaultTemplateLang("eng");
	}
	
	@Test
	public void testGetDemoNormalizer() {
		assertEquals(demoNormalizer, idInfoFetcherImpl.getDemoNormalizer());
	}
	
	@Test
	public void testGetMappingConfig() {
		assertEquals(idMappingConfig, idInfoFetcherImpl.getMappingConfig());
	}
	
	@Test
	public void testGetAvailableDynamicAttributesNamesNull() {
		RequestDTO request = new RequestDTO();
		IdentityDTO demographics = new IdentityDTO();
		demographics.setAge("23");
		demographics.setEmailId("test@test.com");
		demographics.setPhoneNumber("7363048999");
		demographics.setPostalCode("ABC987");
		request.setDemographics(demographics);
		Set<String> dynamicAttributesNames = idInfoFetcherImpl.getAvailableDynamicAttributesNames(request);
		assertTrue(dynamicAttributesNames.isEmpty());
	}
	
	@Test
	public void testGetAvailableDynamicAttributesNames() {
		RequestDTO request = new RequestDTO();
		IdentityDTO demographics = new IdentityDTO();
		demographics.setAge("23");
		demographics.setEmailId("test@test.com");
		demographics.setPhoneNumber("7363048999");
		demographics.setPostalCode("ABC987");
		List<IdentityInfoDTO> idInfoList1 = new ArrayList<IdentityInfoDTO>();
		IdentityInfoDTO idInfo1 = new IdentityInfoDTO();
		idInfo1.setLanguage("eng");
		idInfo1.setValue("Applicantname");
		idInfoList1.add(idInfo1);
		demographics.setName(idInfoList1);
		List<IdentityInfoDTO> idInfoList2 = new ArrayList<IdentityInfoDTO>();
		IdentityInfoDTO idInfo2 = new IdentityInfoDTO();
		idInfo1.setLanguage("eng");
		idInfo1.setValue("Tirupati");
		idInfoList2.add(idInfo2);
		demographics.setFullAddress(idInfoList2);
		Map<String, Object> metadata = new HashMap<>();
		metadata.put("something", "random");
		metadata.put("someOtherthing", "nothing");
		demographics.setMetadata(metadata);
		request.setDemographics(demographics);
		Set<String> dynamicAttributesNames = idInfoFetcherImpl.getAvailableDynamicAttributesNames(request);
		assertFalse(dynamicAttributesNames.isEmpty());
	}
	
	@Test
	public void testGetUserPreferredLanguages() {
		Map<String, List<IdentityInfoDTO>> idInfo = new HashMap<>();
		List<IdentityInfoDTO> idInfoList1 = new ArrayList<IdentityInfoDTO>();
		IdentityInfoDTO idInfo1 = new IdentityInfoDTO();
		idInfo1.setLanguage("eng");
		idInfo1.setValue("English");
		idInfoList1.add(idInfo1);
		EnvUtil.setUserPrefLangAttrName("Name");
		idInfo.put("Name", idInfoList1);
		List<String> list = idInfoFetcherImpl.getUserPreferredLanguages(idInfo);
		assertFalse(list.isEmpty());
	}
	
	@Test
	public void testGetTypeForIdName() {
		IdMapping[] idMapping = new IdMapping[] {IdaIdMapping.FACE,IdaIdMapping.FINGERPRINT };
		Optional<String> obj = idInfoFetcherImpl.getTypeForIdName("Face", idMapping);
		assertFalse(obj.isEmpty());
	}
	
	@Test
	public void testGetIdentityInfo() {
		IdentityInfoDTO idInfoDTO = new IdentityInfoDTO();
		idInfoDTO.setLanguage(EnvUtil.getMandatoryLanguages());
		idInfoDTO.setValue("John");
		IdentityInfoDTO idInfoDTO1 = new IdentityInfoDTO();
		idInfoDTO1.setLanguage(EnvUtil.getMandatoryLanguages());
		idInfoDTO1.setValue("Mike");
		List<IdentityInfoDTO> idInfoList = new ArrayList<>();
		idInfoList.add(idInfoDTO);
		idInfoList.add(idInfoDTO1);
		IdentityDTO idDTO = new IdentityDTO();
		idDTO.setName(idInfoList);
		idDTO.setDob("25/11/1990");
		idDTO.setAge("25");
		IdentityInfoDTO idInfoDTOs = new IdentityInfoDTO();
		idInfoDTOs.setLanguage(EnvUtil.getMandatoryLanguages());
		idInfoDTOs.setValue("V");
		List<IdentityInfoDTO> idInfoLists = new ArrayList<>();
		idInfoLists.add(idInfoDTOs);
		idDTO.setDobType(idInfoLists);
		RequestDTO reqDTO = new RequestDTO();
		reqDTO.setDemographics(idDTO);
		Map<String, List<IdentityInfoDTO>> map = idInfoFetcherImpl.getIdentityInfo(DemoMatchType.DYNAMIC, "Name", reqDTO);
		assertTrue(map.isEmpty());
	}
	
	@Test
	public void testGetTemplatesDefaultLanguageCodes() {
		EnvUtil.setDefaultTemplateLang(null);
		List<String> list = idInfoFetcherImpl.getTemplatesDefaultLanguageCodes();
		assertTrue(list.isEmpty());
	}
	
	@Test
	public void testGetBioAttributeNamesforFinger() {
		Map<String, List<IdentityInfoDTO>> idEntity = new HashMap<> ();
		List<IdentityInfoDTO> idInfoList = new ArrayList<IdentityInfoDTO>();
		IdentityInfoDTO idInfo = new IdentityInfoDTO();
		idInfo.setLanguage("eng");
		idInfo.setValue("FINGER");
		idInfoList.add(idInfo);
		idEntity.put(BiometricType.FINGER.value().toString(), idInfoList);
		List<String> list = ReflectionTestUtils.invokeMethod(idInfoFetcherImpl, "getBioAttributeNames", CbeffDocType.FACE,BioMatchType.MULTI_MODAL,idEntity);
		assertFalse(list.isEmpty());
	}
	
	@Test
	public void testGetBioAttributeNamesforIris() {
		Map<String, List<IdentityInfoDTO>> idEntity = new HashMap<> ();
		List<IdentityInfoDTO> idInfoList = new ArrayList<IdentityInfoDTO>();
		IdentityInfoDTO idInfo = new IdentityInfoDTO();
		idInfo.setLanguage("eng");
		idInfo.setValue("IRIS");
		idInfoList.add(idInfo);
		idEntity.put(BiometricType.IRIS.value().toString(), idInfoList);
		List<String> list = ReflectionTestUtils.invokeMethod(idInfoFetcherImpl, "getBioAttributeNames", CbeffDocType.IRIS,BioMatchType.MULTI_MODAL,idEntity);
		assertFalse(list.isEmpty());
	}

	// ---- gallery sanitising: segments without biometric data must not reach the SDK ----

	private static final String ORIGINAL_CBEFF = "<original-cbeff/>";

	private static BIR fingerBir(String side, byte[] bdb) {
		RegistryIDType format = new RegistryIDType();
		format.setType("7");
		BDBInfo info = new BDBInfo.BDBInfoBuilder().withType(Collections.singletonList(BiometricType.FINGER))
				.withSubtype(Arrays.asList(side, "Index Finger")).withFormat(format).build();
		return new BIR.BIRBuilder().withBdb(bdb).withBdbInfo(info).build();
	}

	private Map<String, Map.Entry<String, List<IdentityInfoDTO>>> fetchFingerGallery(CbeffUtil cbeffUtil,
			BIR... birsInCbeff) throws Exception {
		Mockito.when(cbeffUtil.getBIRDataFromXMLType(Mockito.any(), Mockito.anyString()))
				.thenReturn(Arrays.asList(birsInCbeff));
		ReflectionTestUtils.setField(idInfoFetcherImpl, "cbeffUtil", cbeffUtil);
		IdentityInfoDTO stored = new IdentityInfoDTO();
		stored.setValue(ORIGINAL_CBEFF);
		Map<String, List<IdentityInfoDTO>> idEntity = new HashMap<>();
		idEntity.put("Finger", Collections.singletonList(stored));
		return idInfoFetcherImpl.getCbeffValues(idEntity, new CbeffDocType[] { CbeffDocType.FINGER },
				BioMatchType.FGRIMG_COMPOSITE);
	}

	private static String valueOf(Map.Entry<String, List<IdentityInfoDTO>> entry) {
		return entry.getValue().get(0).getValue();
	}

	@Test
	public void testGalleryDropsEmptySegmentsAndDoesNotReuseOriginalCbeff() throws Exception {
		CbeffUtil cbeffUtil = Mockito.mock(CbeffUtil.class);
		BIR usable = fingerBir("Left", new byte[] { 1 });
		BIR placeholder = fingerBir("Right", new byte[0]);
		Mockito.when(cbeffUtil.createXML(Collections.singletonList(usable))).thenReturn("<usable/>".getBytes());

		Map<String, Map.Entry<String, List<IdentityInfoDTO>>> gallery = fetchFingerGallery(cbeffUtil, usable,
				placeholder);

		assertEquals(1, gallery.size());
		// The original cbeff still contains the placeholder, so only the re-serialised segment may be returned.
		assertEquals("<usable/>", valueOf(gallery.values().iterator().next()));
		Mockito.verify(cbeffUtil, Mockito.never()).createXML(Collections.singletonList(placeholder));
	}

	@Test
	public void testGalleryIsEmptyWhenEverySegmentIsEmpty() throws Exception {
		CbeffUtil cbeffUtil = Mockito.mock(CbeffUtil.class);

		Map<String, Map.Entry<String, List<IdentityInfoDTO>>> gallery = fetchFingerGallery(cbeffUtil,
				fingerBir("Left", new byte[0]), fingerBir("Right", null));

		assertTrue(gallery.isEmpty());
	}

	@Test
	public void testGalleryKeepsOriginalCbeffWhenSingleSegmentHasData() throws Exception {
		CbeffUtil cbeffUtil = Mockito.mock(CbeffUtil.class);

		Map<String, Map.Entry<String, List<IdentityInfoDTO>>> gallery = fetchFingerGallery(cbeffUtil,
				fingerBir("Left", new byte[] { 1 }));

		assertEquals(1, gallery.size());
		assertEquals(ORIGINAL_CBEFF, valueOf(gallery.values().iterator().next()));
		Mockito.verify(cbeffUtil, Mockito.never()).createXML(Mockito.anyList());
	}

	@Test
	public void testGalleryReSerialisesEachSegmentWhenAllHaveData() throws Exception {
		CbeffUtil cbeffUtil = Mockito.mock(CbeffUtil.class);
		BIR left = fingerBir("Left", new byte[] { 1 });
		BIR right = fingerBir("Right", new byte[] { 2 });
		Mockito.when(cbeffUtil.createXML(Collections.singletonList(left))).thenReturn("<left/>".getBytes());
		Mockito.when(cbeffUtil.createXML(Collections.singletonList(right))).thenReturn("<right/>".getBytes());

		Map<String, Map.Entry<String, List<IdentityInfoDTO>>> gallery = fetchFingerGallery(cbeffUtil, left, right);

		assertEquals(2, gallery.size());
	}

}
