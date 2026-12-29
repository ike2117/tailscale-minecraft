package com.github.ike2117.tailscale.binary;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.channels.WritableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Extracts and SHA-256 verifies the bundled {@code tsbridge} executable for the detected host platform.
 *
 * <p>Rejects symbolic links for the {@code bin/} directory, extracted binary, and checksum sidecar,
 * keeps {@code bin/} writable only by its owner, and replaces both the binary and sidecar atomically.
 * Temporary files are written through the handle that created them, so a link swapped in for one is never followed.
 */
public final class BinaryExtractor {
    private static final int BUFFER_SIZE = 8192;
    private static final Set<PosixFilePermission> EXECUTABLE_PERMS =
        PosixFilePermissions.fromString("rwxr-xr-x");
    private static final Set<PosixFilePermission> SIDECAR_PERMS =
        PosixFilePermissions.fromString("rw-r--r--");
    private static final Set<PosixFilePermission> WRITABLE_BY_OTHERS =
        PosixFilePermissions.fromString("----w--w-");
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    @FunctionalInterface
    public interface ResourceProvider {
        InputStream open(String resourcePath) throws IOException;
    }

    public record ExtractionResult(Path binaryPath, String sha256Hex, boolean extracted) {}

    private final ResourceProvider resourceProvider;

    public BinaryExtractor() {
        this(BinaryExtractor.class::getResourceAsStream);
    }

    public BinaryExtractor(ResourceProvider resourceProvider) {
        this.resourceProvider = Objects.requireNonNull(resourceProvider, "resourceProvider");
    }

    /**
     * Ensures {@code <configDir>/bin/<tsbridge>} exists as a regular non-symlink file matching the
     * bundled resource SHA-256 checksum. Skips re-extraction when the existing binary already matches.
     */
    public ExtractionResult extractIfNeeded(Path configDir, HostPlatform platform) throws IOException {
        Objects.requireNonNull(configDir, "configDir");
        Objects.requireNonNull(platform, "platform");

        String resourcePath = platform.resourcePath();
        String expectedSha256;
        try (InputStream probe = resourceProvider.open(resourcePath)) {
            if (probe == null) {
                throw new IOException(
                    "Bundled tsbridge helper binary not found at classpath resource '" + resourcePath
                        + "'. Rebuild with '-PbundleHelper=true' to bundle tsbridge binaries into the JAR, "
                        + "or set TAILSCALE_BIN to an external tsbridge executable."
                );
            }
            expectedSha256 = sha256(probe);
        }
        verifyBundledChecksum(resourcePath, expectedSha256);

        Path target = configDir.resolve(platform.relativeTargetPath());
        Path binDir = target.getParent();
        Path sidecar = target.resolveSibling(target.getFileName().toString() + ".sha256");

        if (Files.exists(binDir, LinkOption.NOFOLLOW_LINKS)) {
            protectDirectory(binDir);
        }
        rejectSymlink(target, "tsbridge binary");
        rejectSymlink(sidecar, "tsbridge checksum sidecar");

        if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
            if (!Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Expected regular file for tsbridge binary: " + target.toAbsolutePath());
            }
            String existingSha256 = sha256(target);
            if (expectedSha256.equalsIgnoreCase(existingSha256)) {
                applyExecutablePermissions(target, platform);
                return new ExtractionResult(target, expectedSha256, false);
            }
        }

        Files.createDirectories(binDir);
        protectDirectory(binDir);
        Path tempFile = temporarySibling(target);
        try {
            String writtenSha256;
            try (OutputStream out = createExclusively(tempFile);
                InputStream in = resourceProvider.open(resourcePath)) {
                if (in == null) {
                    throw new IOException("Bundled tsbridge resource disappeared: " + resourcePath);
                }
                writtenSha256 = copyAndHash(in, out);
            }
            if (!expectedSha256.equalsIgnoreCase(writtenSha256)) {
                throw new IOException(
                    "SHA-256 verification failed during extraction: expected " + expectedSha256
                        + " but wrote " + writtenSha256
                );
            }
            applyExecutablePermissions(tempFile, platform);
            rejectSymlink(target, "tsbridge binary");
            moveReplacing(tempFile, target);
            applyExecutablePermissions(target, platform);
            writeChecksumSidecarAtomically(sidecar, target.getFileName().toString(), expectedSha256);
            return new ExtractionResult(target, expectedSha256, true);
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(tempFile);
            throw e;
        }
    }

    /** Requires a real directory and removes write access that would let other users replace files in it. */
    private static void protectDirectory(Path dir) throws IOException {
        rejectSymlink(dir, "tsbridge bin directory");
        BasicFileAttributes attributes =
            Files.readAttributes(dir, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!attributes.isDirectory() || attributes.isOther()) { // isOther: Windows junctions
            throw new IOException("Expected a real directory for tsbridge binaries: " + dir.toAbsolutePath());
        }
        PosixFileAttributeView view = posixView(dir);
        if (view == null) {
            return; // Windows relies on inherited ACLs.
        }
        Set<PosixFilePermission> permissions = new HashSet<>(view.readAttributes().permissions());
        if (permissions.removeAll(WRITABLE_BY_OTHERS)) {
            view.setPermissions(permissions);
        }
    }

    /** Returns a view that never follows a symbolic link, or {@code null} on non-POSIX filesystems. */
    private static PosixFileAttributeView posixView(Path file) {
        return Files.getFileAttributeView(file, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
    }

    private static Path temporarySibling(Path target) {
        return target.resolveSibling(target.getFileName() + "." + UUID.randomUUID() + ".tmp");
    }

    /** Creates {@code file}, failing if anything, including a dangling link, already exists there. */
    private static OutputStream createExclusively(Path file) throws IOException {
        WritableByteChannel channel = Files.newByteChannel(
            file, Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)
        );
        return Channels.newOutputStream(channel);
    }

    private static void rejectSymlink(Path path, String description) throws IOException {
        if (path != null && Files.isSymbolicLink(path)) {
            throw new IOException("Refusing to use symbolic link for " + description + ": " + path.toAbsolutePath());
        }
    }

    /** Rejects a bundled binary that does not match the checksum recorded for it at build time. */
    private void verifyBundledChecksum(String resourcePath, String actualSha256) throws IOException {
        try (InputStream in = resourceProvider.open(resourcePath + ".sha256")) {
            if (in == null) {
                return;
            }
            String recorded = new String(in.readAllBytes(), StandardCharsets.UTF_8).trim().split("\\s+", 2)[0];
            if (!recorded.equalsIgnoreCase(actualSha256)) {
                throw new IOException(
                    "SHA-256 verification failed for bundled " + resourcePath + ": expected " + recorded
                        + " but found " + actualSha256
                );
            }
        }
    }

    private static void applyExecutablePermissions(Path file, HostPlatform platform) throws IOException {
        if (!platform.isPosix()) {
            return;
        }
        PosixFileAttributeView view = posixView(file);
        if (view != null) {
            view.setPermissions(EXECUTABLE_PERMS);
        } else {
            file.toFile().setExecutable(true, false);
        }
    }

    private static void moveReplacing(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static void writeChecksumSidecarAtomically(
        Path sidecar,
        String binaryFileName,
        String sha256Hex
    ) throws IOException {
        rejectSymlink(sidecar, "tsbridge checksum sidecar");
        Path tempSidecar = temporarySibling(sidecar);
        try {
            try (OutputStream out = createExclusively(tempSidecar)) {
                out.write((sha256Hex + "  " + binaryFileName + "\n").getBytes(StandardCharsets.UTF_8));
            }
            PosixFileAttributeView view = posixView(tempSidecar);
            if (view != null) {
                view.setPermissions(SIDECAR_PERMS);
            }
            rejectSymlink(sidecar, "tsbridge checksum sidecar");
            moveReplacing(tempSidecar, sidecar);
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(tempSidecar);
            throw e;
        }
    }

    private static String copyAndHash(InputStream in, OutputStream out) throws IOException {
        MessageDigest digest = newSha256();
        byte[] buf = new byte[BUFFER_SIZE];
        int read;
        while ((read = in.read(buf)) != -1) {
            digest.update(buf, 0, read);
            out.write(buf, 0, read);
        }
        return toHex(digest.digest());
    }

    public static String sha256(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            return sha256(in);
        }
    }

    public static String sha256(InputStream in) throws IOException {
        MessageDigest digest = newSha256();
        byte[] buf = new byte[BUFFER_SIZE];
        int read;
        while ((read = in.read(buf)) != -1) {
            digest.update(buf, 0, read);
        }
        return toHex(digest.digest());
    }

    private static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 MessageDigest not available", e);
        }
    }

    private static String toHex(byte[] bytes) {
        char[] chars = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            chars[i * 2] = HEX[v >>> 4];
            chars[i * 2 + 1] = HEX[v & 0x0F];
        }
        return new String(chars);
    }
}
