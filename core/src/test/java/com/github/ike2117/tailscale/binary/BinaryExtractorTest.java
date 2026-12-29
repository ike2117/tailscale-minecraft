package com.github.ike2117.tailscale.binary;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class BinaryExtractorTest {
    @TempDir
    Path tempDir;

    @Test
    void extractsOnceSkipsWhenUnchangedAndReextractsWhenTamperedOrUpdated() throws Exception {
        byte[] v1Payload = "#!/bin/sh\necho tsbridge-v1\n".getBytes(StandardCharsets.UTF_8);
        byte[] v2Payload = "#!/bin/sh\necho tsbridge-v2\n".getBytes(StandardCharsets.UTF_8);
        AtomicReference<byte[]> bundled = new AtomicReference<>(v1Payload);

        BinaryExtractor extractor = new BinaryExtractor(path -> {
            if (HostPlatform.LINUX_AMD64.resourcePath().equals(path)) {
                return new ByteArrayInputStream(bundled.get());
            }
            return null;
        });

        // 1. Initial extract
        BinaryExtractor.ExtractionResult first = extractor.extractIfNeeded(tempDir, HostPlatform.LINUX_AMD64);
        assertTrue(first.extracted());
        assertEquals(tempDir.resolve("bin/tsbridge"), first.binaryPath());
        assertArrayEquals(v1Payload, Files.readAllBytes(first.binaryPath()));
        assertTrue(Files.exists(tempDir.resolve("bin/tsbridge.sha256")));

        // Verify POSIX executable permission on Linux
        try {
            Set<PosixFilePermission> perms = Files.getPosixFilePermissions(first.binaryPath());
            assertTrue(perms.contains(PosixFilePermission.OWNER_EXECUTE));
            assertTrue(perms.contains(PosixFilePermission.OWNER_READ));
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX filesystem
        }

        // 2. Second boot with matching checksum skips extraction
        BinaryExtractor.ExtractionResult second = extractor.extractIfNeeded(tempDir, HostPlatform.LINUX_AMD64);
        assertFalse(second.extracted());
        assertEquals(first.sha256Hex(), second.sha256Hex());

        // 3. Tampered file on disk triggers re-extraction
        Files.writeString(first.binaryPath(), "corrupted", StandardCharsets.UTF_8);
        BinaryExtractor.ExtractionResult repaired = extractor.extractIfNeeded(tempDir, HostPlatform.LINUX_AMD64);
        assertTrue(repaired.extracted());
        assertArrayEquals(v1Payload, Files.readAllBytes(repaired.binaryPath()));

        // 4. Bundled resource upgraded triggers re-extraction
        bundled.set(v2Payload);
        BinaryExtractor.ExtractionResult upgraded = extractor.extractIfNeeded(tempDir, HostPlatform.LINUX_AMD64);
        assertTrue(upgraded.extracted());
        assertArrayEquals(v2Payload, Files.readAllBytes(upgraded.binaryPath()));
        assertFalse(upgraded.sha256Hex().equals(first.sha256Hex()));
    }

    @Test
    void missingBundledResourceThrowsActionableError() {
        BinaryExtractor extractor = new BinaryExtractor(path -> null);
        IOException ex = assertThrows(
            IOException.class,
            () -> extractor.extractIfNeeded(tempDir, HostPlatform.LINUX_AMD64)
        );
        assertTrue(ex.getMessage().contains("/bin/linux-amd64/tsbridge"));
        assertTrue(ex.getMessage().contains("-PbundleHelper=true"));
        assertTrue(ex.getMessage().contains("TAILSCALE_BIN"));
    }

    @Test
    void rejectsBundledBinaryThatDoesNotMatchItsRecordedChecksum() throws Exception {
        byte[] payload = "payload".getBytes(StandardCharsets.UTF_8);
        String good = BinaryExtractor.sha256(new ByteArrayInputStream(payload));
        AtomicReference<String> recorded = new AtomicReference<>("0".repeat(64) + "  tsbridge\n");
        BinaryExtractor extractor = new BinaryExtractor(path -> new ByteArrayInputStream(
            path.endsWith(".sha256") ? recorded.get().getBytes(StandardCharsets.UTF_8) : payload));

        assertThrows(IOException.class, () -> extractor.extractIfNeeded(tempDir, HostPlatform.LINUX_AMD64));
        assertFalse(Files.exists(tempDir.resolve("bin/tsbridge")));

        recorded.set(good + "  tsbridge\n");
        assertTrue(extractor.extractIfNeeded(tempDir, HostPlatform.LINUX_AMD64).extracted());
    }

    @Test
    void rejectsSymlinksForBinDirBinaryAndSidecar() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX symlinks");
        byte[] payload = "#!/bin/sh\necho ok\n".getBytes(StandardCharsets.UTF_8);
        BinaryExtractor extractor = new BinaryExtractor(
            path -> path.endsWith(".sha256") ? null : new ByteArrayInputStream(payload)
        );

        Path outside = tempDir.resolve("outside");
        Files.createDirectories(outside);
        Path outsideFile = outside.resolve("target");
        Files.writeString(outsideFile, "untouched");

        // 1. Symlinked bin directory
        Path dirCase = tempDir.resolve("case-dir");
        Files.createDirectories(dirCase);
        Files.createSymbolicLink(dirCase.resolve("bin"), outside);
        assertThrows(IOException.class, () -> extractor.extractIfNeeded(dirCase, HostPlatform.LINUX_AMD64));

        // 2. Symlinked tsbridge binary
        Path binCase = tempDir.resolve("case-bin");
        Files.createDirectories(binCase.resolve("bin"));
        Files.createSymbolicLink(binCase.resolve("bin/tsbridge"), outsideFile);
        assertThrows(IOException.class, () -> extractor.extractIfNeeded(binCase, HostPlatform.LINUX_AMD64));
        assertEquals("untouched", Files.readString(outsideFile));

        // 3. Symlinked .sha256 sidecar
        Path sidecarCase = tempDir.resolve("case-sidecar");
        Files.createDirectories(sidecarCase.resolve("bin"));
        Files.createSymbolicLink(sidecarCase.resolve("bin/tsbridge.sha256"), outsideFile);
        assertThrows(IOException.class, () -> extractor.extractIfNeeded(sidecarCase, HostPlatform.LINUX_AMD64));
        assertEquals("untouched", Files.readString(outsideFile));
    }

    @Test
    void neverWritesOrChmodsThroughLinkSwappedInForTemporaryFile() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX symlinks");
        byte[] payload = "#!/bin/sh\necho ok\n".getBytes(StandardCharsets.UTF_8);
        Path outsideFile = Files.writeString(tempDir.resolve("precious"), "untouched");
        Files.setPosixFilePermissions(outsideFile, PosixFilePermissions.fromString("rw-------"));
        Path bin = tempDir.resolve("bin");
        AtomicReference<Path> swapped = new AtomicReference<>();

        BinaryExtractor extractor = new BinaryExtractor(path -> {
            if (path.endsWith(".sha256")) {
                return null;
            }
            if (Files.isDirectory(bin)) { // The temporary file exists, and its content is about to be written.
                try (DirectoryStream<Path> temps = Files.newDirectoryStream(bin, "*.tmp")) {
                    for (Path temp : temps) {
                        Files.delete(temp);
                        Files.createSymbolicLink(temp, outsideFile);
                        swapped.set(temp);
                    }
                }
            }
            return new ByteArrayInputStream(payload);
        });

        assertThrows(IOException.class, () -> extractor.extractIfNeeded(tempDir, HostPlatform.LINUX_AMD64));
        assertNotNull(swapped.get());
        assertEquals("untouched", Files.readString(outsideFile));
        assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(outsideFile));
        assertFalse(Files.exists(bin.resolve("tsbridge"), LinkOption.NOFOLLOW_LINKS));
        assertFalse(Files.exists(swapped.get(), LinkOption.NOFOLLOW_LINKS));
    }

    @Test
    void removesWriteAccessOfOtherUsersFromBinDirectory() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX permissions");
        byte[] payload = "#!/bin/sh\necho ok\n".getBytes(StandardCharsets.UTF_8);
        BinaryExtractor extractor = new BinaryExtractor(
            path -> path.endsWith(".sha256") ? null : new ByteArrayInputStream(payload)
        );
        Path bin = Files.createDirectory(tempDir.resolve("bin"));
        for (boolean extracted : new boolean[] {true, false}) { // Also before trusting a cached binary.
            Files.setPosixFilePermissions(bin, PosixFilePermissions.fromString("rwxrwxrwx"));
            assertEquals(extracted, extractor.extractIfNeeded(tempDir, HostPlatform.LINUX_AMD64).extracted());
            assertEquals(PosixFilePermissions.fromString("rwxr-xr-x"), Files.getPosixFilePermissions(bin));
        }
    }
}
