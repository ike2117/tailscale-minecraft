package com.github.ike2117.tailscale.config;

import com.github.ike2117.tailscale.binary.BinaryExtractor;
import com.github.ike2117.tailscale.config.StrictIniParser.Section;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Manages {@code tailscale.conf} generation, {@code TS_*} environment variable overrides, strict
 * loopback-only validation, confined private state directory setup, and atomic
 * {@code 0600} runtime JSON snapshot creation for {@code tsbridge}.
 *
 * <p>Security &amp; trust-boundary guarantees:
 * <ul>
 *   <li>Only {@code [Tailscale]}, {@code [TCPForward]}, {@code [InboundTCP]}, and {@code [InboundUDP]} sections are
 *       permitted. Other inbound/server/proxy sections and outbound UDP sections are rejected.</li>
 *   <li>Every {@code [TCPForward]} must bind to a numeric loopback address ({@code 127.0.0.0/8} or
 *       {@code [::1]}) and dial a non-loopback, non-unspecified tailnet target.</li>
 *   <li>Tailnet peers can reach nothing unless an {@code [InboundTCP]} or {@code [InboundUDP]} section opts in, and
 *       its target must be a numeric loopback address. Sections with {@code Enabled = false} open nothing.</li>
 *   <li>{@code tailscale.conf}, {@code .tsbridge-runtime.json}, the state directory (and all components
 *       beneath {@code configDir}), and everything {@code tsnet} keeps in it must never be symbolic links.</li>
 *   <li>The runtime snapshot is written canonically with {@code 0600} permissions and SHA-256 hashed so
 *       edits to {@code tailscale.conf} cannot bypass validation on watchdog restarts.</li>
 * </ul>
 */
public final class TailscaleConfigManager {
    public static final String CONFIG_FILE_NAME = "tailscale.conf";
    public static final String RUNTIME_CONFIG_FILE_NAME = ".tsbridge-runtime.json";
    public static final String STATE_FILE_NAME = "tailscaled.state";

    /**
     * Files {@code tsnet} opens by path in the state directory. The log files are opened read-write and truncated on
     * rotation, so a link in their place would destroy its target. Helpers built with {@code ts_omit_logtail} do not
     * use the log files, but other builds do.
     */
    static final List<String> TSNET_STATE_FILES = List.of(
        STATE_FILE_NAME, "tailscaled.log.conf", "tailscaled.log1.txt", "tailscaled.log2.txt"
    );

    /** Largest snapshot {@code tsbridge} accepts ({@code maxConfigFileBytes} in {@code tsbridge/config.go}). */
    static final int MAX_RUNTIME_CONFIG_BYTES = 1 << 20;

    public static final String ENV_AUTH_KEY = "TS_AUTHKEY";
    public static final String ENV_HOSTNAME = "TS_HOSTNAME";
    public static final String ENV_CONTROL_URL = "TS_CONTROL_URL";
    public static final String ENV_EPHEMERAL = "TS_EPHEMERAL";
    public static final String ENV_STATE_DIR = "TS_STATE_DIR";
    public static final String ENV_BIND_ADDRESS = "TS_BIND_ADDRESS";
    public static final String ENV_TARGET = "TS_TARGET";

    private static final Set<PosixFilePermission> PRIVATE_DIR_PERMS =
        PosixFilePermissions.fromString("rwx------");

    private static final Map<String, String> TAILSCALE_OVERRIDES = Map.of(
        ENV_AUTH_KEY, "authkey",
        ENV_HOSTNAME, "hostname",
        ENV_CONTROL_URL, "controlurl",
        ENV_EPHEMERAL, "ephemeral",
        ENV_STATE_DIR, "statedir"
    );

    private static final Map<String, String> FORWARD_OVERRIDES = Map.of(
        ENV_BIND_ADDRESS, "bindaddress",
        ENV_TARGET, "target"
    );

    public record ResolutionResult(
        boolean configured,
        Path effectiveConfigPath,
        Path stateDirectory,
        String snapshotSha256,
        boolean temporaryRuntimeFile,
        boolean createdDefaultFile,
        String unconfiguredReason,
        List<String> warnings,
        Set<String> redactSecrets
    ) {}

    private final Map<String, String> env;

    public TailscaleConfigManager() {
        this(System.getenv());
    }

    public TailscaleConfigManager(Map<String, String> env) {
        this.env = Objects.requireNonNull(env, "env");
    }

    /**
     * Generates a default outbound-only {@code tailscale.conf} if missing, applies {@code TS_*}
     * environment overrides, validates all section and loopback-only rules, prepares the private
     * state directory inside {@code configDir}, and writes an atomic {@code 0600} runtime JSON snapshot.
     */
    public ResolutionResult prepareConfig(Path configDir) throws IOException {
        Objects.requireNonNull(configDir, "configDir");
        Files.createDirectories(configDir);

        Path configFile = configDir.resolve(CONFIG_FILE_NAME);
        rejectSymlink(configFile, CONFIG_FILE_NAME);

        boolean createdDefault = false;
        if (!Files.exists(configFile, LinkOption.NOFOLLOW_LINKS)) {
            writePrivateFile(configFile, defaultTemplate().getBytes(StandardCharsets.UTF_8));
            createdDefault = true;
        } else if (!Files.isRegularFile(configFile, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException(CONFIG_FILE_NAME + " must be a regular file");
        }

        String content = readConfig(configFile);
        TailscaleClientConfig config;
        byte[] snapshot;
        List<String> warnings = new ArrayList<>();
        try {
            List<Section> sections = StrictIniParser.parse(content, CONFIG_FILE_NAME);
            boolean keyInFile = sections.stream().anyMatch(section -> !section.values().getOrDefault("authkey", "").isEmpty());
            config = loadAndValidate(configDir, sections);
            if (config.authKey().isEmpty() && !hasPersistedState(config.resolvedStateDir())) {
                throw new ConfigIssueException(
                    "AuthKey is required when no existing Tailscale state exists in the state directory"
                );
            }
            snapshot = config.renderRuntimeJson().getBytes(StandardCharsets.UTF_8);
            if (snapshot.length > MAX_RUNTIME_CONFIG_BYTES) {
                throw new ConfigIssueException(
                    "Configuration is too large: the runtime snapshot would be " + snapshot.length + " bytes (maximum "
                        + MAX_RUNTIME_CONFIG_BYTES
                        + "); reduce the number of [TCPForward], [InboundTCP], or [InboundUDP] sections"
                );
            }
            if (keyInFile && isReadableByOthers(configFile)) {
                warnings.add(
                    CONFIG_FILE_NAME + " contains an AuthKey but is readable by other users; restrict it with 'chmod 600'."
                );
            }
            if (config.forwards().isEmpty() && config.inboundTcp().isEmpty() && config.inboundUdp().isEmpty()) {
                warnings.add(
                    "No [TCPForward] or enabled [InboundTCP] / [InboundUDP] sections configured; tsbridge will connect "
                        + "to the tailnet without forwarding anything."
                );
            }
        } catch (ConfigIssueException e) {
            cleanupRuntimeConfig(configDir);
            return unconfiguredResult(configFile, createdDefault, e.getMessage());
        }

        Path runtimeFile = configDir.resolve(RUNTIME_CONFIG_FILE_NAME);
        writePrivateFile(runtimeFile, snapshot);
        String snapshotSha256 = BinaryExtractor.sha256(new ByteArrayInputStream(snapshot));

        return new ResolutionResult(
            true,
            runtimeFile,
            config.resolvedStateDir(),
            snapshotSha256,
            true,
            createdDefault,
            null,
            List.copyOf(warnings),
            config.secrets()
        );
    }

    private TailscaleClientConfig loadAndValidate(Path configDir, List<Section> sections)
        throws IOException, ConfigIssueException {
        Map<String, String> overrides = collectActiveOverrides();

        applyOverrides(sections, overrides, TAILSCALE_OVERRIDES, StrictIniParser.TAILSCALE);
        applyOverrides(sections, overrides, FORWARD_OVERRIDES, StrictIniParser.TCP_FORWARD);

        return TailscaleClientConfig.validate(sections, relativeStateDir -> resolveConfinedStateDir(configDir, relativeStateDir));
    }

    /**
     * Verifies that {@code stateDir} exists strictly beneath {@code configDir} without symbolic links on any component
     * beneath {@code configDir}, makes it private ({@code 0700} on POSIX), and only then verifies its contents, so
     * other users cannot change what was checked.
     */
    public static Path verifyConfinedStateDir(Path configDir, Path stateDir) throws IOException {
        Objects.requireNonNull(configDir, "configDir");
        Objects.requireNonNull(stateDir, "stateDir");
        Path baseAbs = configDir.toAbsolutePath().normalize();
        Path candidateAbs = stateDir.toAbsolutePath().normalize();
        if (!candidateAbs.startsWith(baseAbs) || candidateAbs.equals(baseAbs)) {
            throw new IOException("State directory must be a subdirectory strictly inside the config directory");
        }
        Path relative = baseAbs.relativize(candidateAbs);
        Path walk = configDir;
        for (Path part : relative) {
            walk = walk.resolve(part);
            if (isLinkOrReparsePoint(walk)) {
                throw new IOException("Refusing to use symbolic link in state directory path: " + walk.toAbsolutePath());
            }
        }
        if (!Files.exists(stateDir, LinkOption.NOFOLLOW_LINKS)
            || !Files.isDirectory(stateDir, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("State directory is missing or not a directory: " + stateDir.toAbsolutePath());
        }
        Path baseReal = configDir.toRealPath();
        Path candidateReal = stateDir.toRealPath();
        if (!candidateReal.startsWith(baseReal) || candidateReal.equals(baseReal)) {
            throw new IOException("State directory escapes the config directory");
        }
        tightenPrivateDirPermissions(stateDir);
        verifyStateDirEntries(stateDir);
        return stateDir;
    }

    /**
     * Requires {@link #TSNET_STATE_FILES} to be regular files if they exist, and rejects links (including hard links)
     * and special files under any other name, since {@code tsnet} also keeps profile data and similar here. Opening a
     * FIFO, for one, would block the helper forever.
     */
    private static void verifyStateDirEntries(Path stateDir) throws IOException {
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(stateDir)) {
            for (Path entry : entries) {
                String name = entry.getFileName().toString();
                BasicFileAttributes attributes;
                boolean hardLinked;
                try {
                    attributes = Files.readAttributes(entry, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                    hardLinked = attributes.isRegularFile() && hasOtherHardLinks(entry);
                } catch (NoSuchFileException e) {
                    continue; // A temporary file that was just removed.
                }
                boolean managed = TSNET_STATE_FILES.stream().anyMatch(name::equalsIgnoreCase); // Windows ignores case.
                boolean plainDirectory = attributes.isDirectory() && !attributes.isOther();
                if (!attributes.isRegularFile() && (managed || !plainDirectory)) {
                    throw new IOException(
                        name + " inside the state directory must be a regular file, not a symbolic link, directory, "
                            + "or special file"
                    );
                }
                if (hardLinked) {
                    throw new IOException(name + " inside the state directory must not have other hard links");
                }
            }
        } catch (DirectoryIteratorException e) {
            throw e.getCause();
        }
    }

    /**
     * Writing to a hard-linked file also changes it under its other names, which may be outside the state directory.
     * Java cannot read the link count on Windows; {@code tsbridge} checks it there, before {@code tsnet} opens anything.
     */
    private static boolean hasOtherHardLinks(Path file) throws IOException {
        try {
            return ((Number) Files.getAttribute(file, "unix:nlink", LinkOption.NOFOLLOW_LINKS)).longValue() > 1;
        } catch (UnsupportedOperationException | IllegalArgumentException e) {
            return false; // No "unix" attribute view, or no link count in it.
        }
    }

    /** Java reports Windows junctions and other non-symlink reparse points as "other". */
    private static boolean isLinkOrReparsePoint(Path path) throws IOException {
        try {
            BasicFileAttributes attributes =
                Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return attributes.isSymbolicLink() || (attributes.isDirectory() && attributes.isOther());
        } catch (NoSuchFileException e) {
            return false;
        }
    }

    private static Path resolveConfinedStateDir(Path configDir, String relativeStateDir) throws ConfigIssueException {
        Path rawPath;
        try {
            rawPath = Path.of(relativeStateDir);
        } catch (InvalidPathException e) {
            throw new ConfigIssueException("StateDir is not a valid relative path");
        }
        if (rawPath.isAbsolute()) {
            throw new ConfigIssueException("StateDir must be a relative path inside the config directory");
        }
        Path baseAbs = configDir.toAbsolutePath().normalize();
        Path candidateAbs = baseAbs.resolve(rawPath).normalize();
        if (!candidateAbs.startsWith(baseAbs) || candidateAbs.equals(baseAbs)) {
            throw new ConfigIssueException("StateDir must be a subdirectory strictly inside the config directory");
        }

        Path relative = baseAbs.relativize(candidateAbs);
        Path target = configDir.resolve(relative);
        try {
            Path walk = configDir;
            for (Path part : relative) {
                walk = walk.resolve(part);
                if (isLinkOrReparsePoint(walk)) {
                    throw new ConfigIssueException("StateDir must not traverse or target a symbolic link or junction");
                }
                if (Files.exists(walk, LinkOption.NOFOLLOW_LINKS) && !Files.isDirectory(walk, LinkOption.NOFOLLOW_LINKS)) {
                    throw new ConfigIssueException("StateDir path collides with a non-directory file");
                }
            }
            createPrivateDirectoryHierarchy(configDir, relative);
            verifyConfinedStateDir(configDir, target);
        } catch (IOException | SecurityException e) {
            throw new ConfigIssueException(
                "StateDir could not be prepared securely inside the config directory: " + e.getMessage()
            );
        }
        return target;
    }

    private static void createPrivateDirectoryHierarchy(Path configDir, Path relative) throws IOException {
        Path walk = configDir;
        for (Path part : relative) {
            walk = walk.resolve(part);
            if (isLinkOrReparsePoint(walk)) {
                throw new IOException("Symbolic link or junction detected in state directory path");
            }
            if (!Files.exists(walk, LinkOption.NOFOLLOW_LINKS)) {
                try {
                    Files.createDirectory(walk, PosixFilePermissions.asFileAttribute(PRIVATE_DIR_PERMS));
                } catch (UnsupportedOperationException e) {
                    Files.createDirectory(walk);
                }
            } else if (!Files.isDirectory(walk, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Expected directory in state directory path");
            }
        }
    }

    private static void tightenPrivateDirPermissions(Path dir) throws IOException {
        PosixFileAttributeView view =
            Files.getFileAttributeView(dir, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (view != null) { // null on non-POSIX filesystems
            view.setPermissions(PRIVATE_DIR_PERMS);
        }
    }

    private static boolean hasPersistedState(Path stateDir) {
        Path stateFile = stateDir.resolve(STATE_FILE_NAME);
        if (!Files.isRegularFile(stateFile, LinkOption.NOFOLLOW_LINKS)) {
            return false;
        }
        try {
            return Files.size(stateFile) > 0;
        } catch (IOException e) {
            return false;
        }
    }

    /** Reads a config file without following a symlink swapped in after earlier checks. */
    static String readConfig(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            String content = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(in.readAllBytes())).toString();
            return content.startsWith("\uFEFF") ? content.substring(1) : content;
        } catch (CharacterCodingException e) {
            throw new IOException(file.getFileName() + " is not valid UTF-8 text", e);
        }
    }

    private static boolean isReadableByOthers(Path file) throws IOException {
        try {
            Set<PosixFilePermission> perms = Files.getPosixFilePermissions(file, LinkOption.NOFOLLOW_LINKS);
            return perms.contains(PosixFilePermission.GROUP_READ) || perms.contains(PosixFilePermission.OTHERS_READ);
        } catch (UnsupportedOperationException e) {
            return false; // Non-POSIX filesystem
        }
    }

    private static void rejectSymlink(Path path, String description) throws IOException {
        if (Files.isSymbolicLink(path)) {
            throw new IOException("Refusing to use symbolic link for " + description + ": " + path.toAbsolutePath());
        }
    }

    /**
     * Atomically writes {@code content} with private {@code 0600} permissions on POSIX filesystems.
     */
    private static void writePrivateFile(Path target, byte[] content) throws IOException {
        rejectSymlink(target, target.getFileName().toString());
        Path temp = Files.createTempFile(target.getParent(), ".tsbridge-", ".tmp");
        try {
            try (OutputStream out = Files.newOutputStream(temp, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                out.write(content);
            }
            rejectSymlink(target, target.getFileName().toString());
            try {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    public static void cleanupRuntimeConfig(Path configDir) {
        if (configDir == null) {
            return;
        }
        Path runtime = configDir.resolve(RUNTIME_CONFIG_FILE_NAME);
        if (Files.isSymbolicLink(runtime)) {
            return;
        }
        try {
            Files.deleteIfExists(runtime);
        } catch (IOException ignored) {
            // Best-effort cleanup
        }
    }

    public static String defaultTemplate() {
        return """
            # Tailscale Minecraft (tsbridge) configuration
            # Allowed sections: [Tailscale], [TCPForward], [InboundTCP], [InboundUDP].
            # Outbound by default: local TCP forwards bind only to numeric loopback addresses
            # (127.0.0.0/8 or [::1]) and dial tailnet targets through the embedded node.
            # No inbound tailnet listeners are opened unless an [InboundTCP] or [InboundUDP] section below
            # is switched to Enabled = true.
            # Outbound UDP is not supported in v0.1.
            # Restrict inbound tailnet-level access to this node using Tailnet ACLs/grants and tags.
            #
            # Container/Pterodactyl deployments may override values via environment variables:
            #   TS_AUTHKEY, TS_HOSTNAME, TS_CONTROL_URL, TS_EPHEMERAL,
            #   TS_STATE_DIR, TS_BIND_ADDRESS, TS_TARGET
            #
            # NEVER commit real Tailscale auth keys or state files to version control!

            [Tailscale]
            AuthKey = REPLACE_WITH_YOUR_AUTH_KEY
            Hostname = tailscale-minecraft
            # ControlURL = https://headscale.example.com
            # Ephemeral = false
            # StateDir = state

            # Outbound TCP forward (numeric loopback bind only -> tailnet IP:port or MagicDNS hostname:port)
            # Repeat [TCPForward] for multiple services.
            # [TCPForward]
            # BindAddress = 127.0.0.1:25566
            # Target = 100.64.0.10:25565

            # Opt-in inbound TCP / UDP: set Enabled = true to open ListenPort on this node's Tailscale IP to every peer
            # your Tailnet ACLs/grants allow, so restrict those first. (Leaving out Enabled means true.)
            # Target must be a numeric loopback address; adjust its port if your service uses another one.
            # TCP and UDP port spaces are independent. See the README for details.

            # Java Edition (players appear to connect from 127.0.0.1)
            [InboundTCP]
            Enabled = false
            ListenPort = 25565
            Target = 127.0.0.1:25565

            # Geyser / Bedrock: NetherNet with built-in signaling needs BOTH blocks below, and both tcp:19132 and
            # udp:19132 allowed in your Tailnet ACLs/grants. Keep bedrock.address = 0.0.0.0 in Geyser's config:
            # NetherNet does not work bound to 127.0.0.1. Geyser may also need to advertise the Tailscale IP.
            # NetherNet signaling (TCP)
            [InboundTCP]
            Enabled = false
            ListenPort = 19132
            Target = 127.0.0.1:19132

            # Gameplay (UDP)
            [InboundUDP]
            Enabled = false
            ListenPort = 19132
            Target = 127.0.0.1:19132

            # Simple Voice Chat on a standalone server (a proxy uses its own port instead)
            [InboundUDP]
            Enabled = false
            ListenPort = 24454
            Target = 127.0.0.1:24454
            """;
    }

    private static ResolutionResult unconfiguredResult(Path configFile, boolean createdDefault, String reason) {
        return new ResolutionResult(false, configFile, null, null, false, createdDefault, reason, List.of(), Set.of());
    }

    private Map<String, String> collectActiveOverrides() throws IOException {
        Map<String, String> active = new LinkedHashMap<>();
        putIfPresent(active, ENV_AUTH_KEY);
        putIfPresent(active, ENV_HOSTNAME);
        putIfPresent(active, ENV_CONTROL_URL);
        putIfPresent(active, ENV_EPHEMERAL);
        putIfPresent(active, ENV_STATE_DIR);
        putIfPresent(active, ENV_BIND_ADDRESS);
        putIfPresent(active, ENV_TARGET);
        return active;
    }

    private void putIfPresent(Map<String, String> map, String key) throws IOException {
        String value = env.get(key);
        if (value != null && !value.isBlank()) {
            if (value.chars().anyMatch(Character::isISOControl)) {
                throw new IOException(key + " must be a single line without control characters");
            }
            map.put(key, value.trim());
        }
    }

    private static void applyOverrides(
        List<Section> sections,
        Map<String, String> overrides,
        Map<String, String> directives,
        String targetSectionName
    ) {
        Map<String, String> values = new LinkedHashMap<>();
        directives.forEach((variable, directive) -> {
            if (overrides.containsKey(variable)) {
                values.put(directive, overrides.get(variable));
            }
        });
        if (values.isEmpty()) {
            return;
        }
        for (Section section : sections) {
            if (targetSectionName.equals(section.name())) {
                section.values().putAll(values);
                return;
            }
        }
        sections.add(new Section(targetSectionName, 0, values));
    }
}
