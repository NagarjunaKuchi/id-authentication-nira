package io.mosip.authentication.common.service.util;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.fasterxml.jackson.databind.ObjectMapper;

import io.mosip.authentication.core.constant.IdAuthCommonConstants;
import io.mosip.authentication.core.logger.IdaLogger;
import io.mosip.kernel.biometrics.constant.BiometricType;
import io.mosip.kernel.biometrics.entities.BIR;
import io.mosip.kernel.biometrics.entities.BiometricRecord;
import io.mosip.kernel.core.logger.spi.Logger;

/**
 * Writes the exact input given to the Bio SDK {@code verify} call to a file,
 * so that a vendor can reproduce an SDK error.
 *
 * <p>
 * <b>The dump contains raw biometric data.</b> It is therefore only written
 * when explicitly enabled, into a dedicated directory readable by the owner
 * only, and files older than the configured retention are removed on every
 * write. Failing to write a dump never fails authentication.
 * </p>
 */
final class BioSdkDebugDumper {

	private static final Logger logger = IdaLogger.getLogger(BioSdkDebugDumper.class);

	private static final String FILE_PREFIX = "bio-verify-";
	private static final String FILE_SUFFIX = ".json";
	private static final ObjectMapper MAPPER = new ObjectMapper();
	private static final boolean POSIX = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");

	private BioSdkDebugDumper() {
	}

	/**
	 * Writes the dump. Never throws.
	 *
	 * @param dir              directory for the dumps, created if missing
	 * @param retentionMinutes dumps older than this are deleted; values below 1 mean 1
	 * @param modality         the modality being matched
	 * @param sample           the probe segments
	 * @param record           the gallery segments
	 * @param flags            the flags passed to the SDK, must contain "uniqueRefID"
	 */
	static void dump(Path dir, long retentionMinutes, BiometricType modality, List<BIR> sample, List<BIR> record,
			Map<String, String> flags) {
		try {
			createDirectory(dir);
			purgeOlderThan(dir, Duration.ofMinutes(Math.max(1, retentionMinutes)));

			BiometricRecord sampleRecord = new BiometricRecord();
			sampleRecord.setSegments(sample);
			BiometricRecord recordGallery = new BiometricRecord();
			recordGallery.setSegments(record);

			Map<String, Object> payload = new LinkedHashMap<>();
			payload.put("sample", sampleRecord);
			payload.put("record", recordGallery);
			payload.put("modality", modality);
			payload.put("flags", flags);

			byte[] json = MAPPER.writerWithDefaultPrettyPrinter().writeValueAsBytes(payload);
			Path file = dir.resolve(FILE_PREFIX + flags.get("uniqueRefID") + FILE_SUFFIX);
			createOwnerOnlyFile(file);
			Files.write(file, json);
			logger.info(IdAuthCommonConstants.SESSION_ID, "IDA", "BioSdkDebugDumper",
					"Verification input stored at " + file);
		} catch (Exception e) {
			// Debug aid only: must never affect the authentication outcome.
			logger.error(IdAuthCommonConstants.SESSION_ID, "IDA", "BioSdkDebugDumper",
					"Unable to store Bio SDK debug dump: " + e.getClass().getSimpleName());
		}
	}

	private static void createDirectory(Path dir) throws IOException {
		if (POSIX) {
			FileAttribute<Set<PosixFilePermission>> ownerOnly = PosixFilePermissions
					.asFileAttribute(PosixFilePermissions.fromString("rwx------"));
			Files.createDirectories(dir, ownerOnly);
		} else {
			Files.createDirectories(dir);
		}
	}

	private static void createOwnerOnlyFile(Path file) throws IOException {
		if (POSIX) {
			Files.createFile(file,
					PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
		} else {
			Files.createFile(file);
		}
	}

	private static void purgeOlderThan(Path dir, Duration retention) {
		Instant cutoff = Instant.now().minus(retention);
		try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir, FILE_PREFIX + "*" + FILE_SUFFIX)) {
			for (Path p : stream) {
				try {
					if (Files.getLastModifiedTime(p).toInstant().isBefore(cutoff)) {
						Files.deleteIfExists(p);
					}
				} catch (IOException ignored) {
					// best effort cleanup
				}
			}
		} catch (IOException ignored) {
			// best effort cleanup
		}
	}
}
