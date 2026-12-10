package io.mosip.authentication.internal.service.dto;

import java.io.Serializable;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * One row of the CBEFF export report: what was found for a stored biometric entry or segment,
 * and whether it went into the CBEFF. Contains no biometric data, only its size.
 */
@Getter
@Setter
@NoArgsConstructor
public class BioSegmentRemarkDTO implements Serializable {

	private static final long serialVersionUID = 1L;

	/** The stored entry name, e.g. "Finger_Left IndexFinger". */
	private String key;

	/** Biometric type from the segment's BDB info, if present. */
	private String biometricType;

	/** Subtype from the segment's BDB info (e.g. "Left IndexFinger"), if present. */
	private String subtype;

	/** Format type from the segment's BDB info, if present. */
	private String format;

	/** Size of the BDB in bytes; null when the BDB itself is null. */
	private Integer bdbLength;

	/** True if the segment is part of the returned CBEFF. */
	private boolean included;

	/** "OK", or the reason(s) the segment has a problem or was left out, e.g. "BDB is null". */
	private String remarks;
}
