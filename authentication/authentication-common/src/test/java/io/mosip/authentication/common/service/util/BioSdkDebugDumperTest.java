package io.mosip.authentication.common.service.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.junit.Assume;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import io.mosip.kernel.biometrics.constant.BiometricType;
import io.mosip.kernel.biometrics.entities.BIR;
import io.mosip.kernel.biometrics.entities.BIR.BIRBuilder;

public class BioSdkDebugDumperTest {

	@Rule
	public TemporaryFolder tmp = new TemporaryFolder();

	private static List<BIR> birs() {
		return Collections.singletonList(new BIRBuilder().withBdb(new byte[] { 1, 2, 3 }).build());
	}

	private static Map<String, String> flags(String ref) {
		Map<String, String> flags = new HashMap<>();
		flags.put("uniqueRefID", ref);
		return flags;
	}

	private List<Path> files(Path dir) throws Exception {
		try (Stream<Path> s = Files.list(dir)) {
			return s.collect(Collectors.toList());
		}
	}

	@Test
	public void writesDumpWithPayload() throws Exception {
		Path dir = tmp.getRoot().toPath().resolve("dumps");

		BioSdkDebugDumper.dump(dir, 60, BiometricType.FINGER, birs(), birs(), flags("ref-1"));

		Path file = dir.resolve("bio-verify-ref-1.json");
		assertTrue(Files.exists(file));
		String json = new String(Files.readAllBytes(file));
		assertTrue(json.contains("\"modality\""));
		assertTrue(json.contains("ref-1"));
	}

	@Test
	public void dumpIsReadableByOwnerOnly() throws Exception {
		Assume.assumeTrue(Files.getFileStore(tmp.getRoot().toPath()).supportsFileAttributeView("posix"));
		Path dir = tmp.getRoot().toPath().resolve("dumps");

		BioSdkDebugDumper.dump(dir, 60, BiometricType.FACE, birs(), birs(), flags("ref-2"));

		Set<PosixFilePermission> filePerms = Files.getPosixFilePermissions(dir.resolve("bio-verify-ref-2.json"));
		assertEquals(PosixFilePermissions.fromString("rw-------"), filePerms);
		assertEquals(PosixFilePermissions.fromString("rwx------"), Files.getPosixFilePermissions(dir));
	}

	@Test
	public void removesDumpsOlderThanRetentionButKeepsRecentAndUnrelatedFiles() throws Exception {
		Path dir = tmp.newFolder("dumps").toPath();
		Path old = Files.createFile(dir.resolve("bio-verify-old.json"));
		Files.setLastModifiedTime(old, FileTime.from(Instant.now().minus(3, ChronoUnit.HOURS)));
		Path recent = Files.createFile(dir.resolve("bio-verify-recent.json"));
		Path unrelated = Files.createFile(dir.resolve("notes.txt"));
		Files.setLastModifiedTime(unrelated, FileTime.from(Instant.now().minus(3, ChronoUnit.HOURS)));

		BioSdkDebugDumper.dump(dir, 60, BiometricType.IRIS, birs(), birs(), flags("ref-3"));

		assertFalse(Files.exists(old));
		assertTrue(Files.exists(recent));
		assertTrue(Files.exists(unrelated));
		assertTrue(Files.exists(dir.resolve("bio-verify-ref-3.json")));
	}

	@Test
	public void neverThrowsWhenTheDumpCannotBeWritten() throws Exception {
		// A regular file where the directory should be makes directory creation fail.
		File blocker = tmp.newFile("blocker");

		BioSdkDebugDumper.dump(blocker.toPath().resolve("sub"), 60, BiometricType.FINGER, birs(), birs(),
				flags("ref-4"));

		assertEquals(0, files(tmp.getRoot().toPath()).stream().filter(p -> p.getFileName().toString().startsWith("bio-verify")).count());
	}

	@Test
	public void neverThrowsWhenFlagsLackTheReference() throws Exception {
		Path dir = tmp.getRoot().toPath().resolve("dumps");

		BioSdkDebugDumper.dump(dir, 60, BiometricType.FINGER, birs(), birs(), new HashMap<>());

		// File name would be "bio-verify-null.json" at worst; the call must simply not throw.
		assertTrue(Files.exists(dir));
	}
}
