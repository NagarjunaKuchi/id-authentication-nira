package io.mosip.authentication.internal.service.dto;

import java.io.Serializable;
import java.util.List;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * Response of the CBEFF export API. The raw NIN is deliberately not echoed back.
 */
@Getter
@Setter
@NoArgsConstructor
public class BioCbeffResponseDTO implements Serializable {

	private static final long serialVersionUID = 1L;

	/** The CBEFF XML document, base64 encoded (standard alphabet, with padding). Null when no usable segment exists. */
	private String cbeff;

	/** Number of BIR records in the CBEFF. */
	private int birCount;

	/** The stored biometric entries that went into the CBEFF, e.g. "Finger_Left IndexFinger". */
	private List<String> includedKeys;

	/** Stored entries left out because they carry no biometric data (e.g. biometric exception placeholders). */
	private List<String> skippedKeys;

	/** One row per stored entry/segment, with remarks such as "BDB is null" explaining anything left out. */
	private List<BioSegmentRemarkDTO> segments;
}
