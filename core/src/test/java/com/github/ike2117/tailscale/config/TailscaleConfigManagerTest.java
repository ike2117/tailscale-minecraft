package com.github.ike2117.tailscale.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.ike2117.tailscale.binary.HostPlatform;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class TailscaleConfigManagerTest {
    private static final String SAMPLE_KEY = "tskey-auth-k1234567890CNTRL-abcdef1234567890";

    @TempDir
    Path tempDir;

    @Test
    void generatesDefaultTemplateAndHaltsUnconfiguredOnFirstBoot() throws Exception {
        TailscaleConfigManager mgr = new TailscaleConfigManager(Map.of());
        TailscaleConfigManager.ResolutionResult res = mgr.prepareConfig(tempDir);

        assertFalse(res.configured());
        assertTrue(res.createdDefaultFile());
        assertTrue(Files.exists(tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME)));
        assertFalse(Files.exists(tempDir.resolve(TailscaleConfigManager.RUNTIME_CONFIG_FILE_NAME)));
        assertTrue(res.unconfiguredReason().toLowerCase().contains("placeholder"));
    }

    @Test
    void writesPrivateSnapshotAndStateDirForValidConfig() throws Exception {
        String conf = """
            [Tailscale]
            AuthKey = %s
            Hostname = MC-Proxy-1
            ControlURL = https://headscale.example.com:8443
            Ephemeral = true
            StateDir = custom-state

            [TCPForward]
            BindAddress = 127.0.0.1:25566
            Target = 100.64.0.10:25565

            [TCPForward]
            BindAddress = [::1]:25567
            Target = db-server.tail1234.ts.net:5432
            """.formatted(SAMPLE_KEY);
        Files.writeString(tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), conf, StandardCharsets.UTF_8);

        restrictConfig("rw-------");

        TailscaleConfigManager mgr = new TailscaleConfigManager(Map.of());
        TailscaleConfigManager.ResolutionResult res = mgr.prepareConfig(tempDir);

        assertTrue(res.configured(), res.unconfiguredReason());
        assertTrue(res.warnings().isEmpty());
        assertEquals(Set.of(SAMPLE_KEY), res.redactSecrets());
        assertNotNull(res.snapshotSha256());
        assertEquals(tempDir.resolve(TailscaleConfigManager.RUNTIME_CONFIG_FILE_NAME), res.effectiveConfigPath());
        assertEquals(tempDir.resolve("custom-state"), res.stateDirectory());
        assertTrue(Files.isDirectory(res.stateDirectory()));

        String json = Files.readString(res.effectiveConfigPath(), StandardCharsets.UTF_8);
        assertTrue(json.contains("\"hostname\": \"mc-proxy-1\""));
        assertTrue(json.contains("\"authKey\": \"" + SAMPLE_KEY + "\""));
        assertTrue(json.contains("\"controlUrl\": \"https://headscale.example.com:8443\""));
        assertTrue(json.contains("\"ephemeral\": true"));
        assertTrue(json.contains("\"bindAddress\": \"127.0.0.1:25566\""));
        assertTrue(json.contains("\"target\": \"100.64.0.10:25565\""));
        assertTrue(json.contains("\"bindAddress\": \"[::1]:25567\""));
        assertTrue(json.contains("\"target\": \"db-server.tail1234.ts.net:5432\""));

        try {
            Set<PosixFilePermission> snapPerms = Files.getPosixFilePermissions(res.effectiveConfigPath());
            assertEquals(PosixFilePermissions.fromString("rw-------"), snapPerms);
            Set<PosixFilePermission> statePerms = Files.getPosixFilePermissions(res.stateDirectory());
            assertEquals(PosixFilePermissions.fromString("rwx------"), statePerms);
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX filesystem
        }
    }

    @Test
    void environmentOverridesReplacePlaceholdersAndCreateTcpForward() throws Exception {
        TailscaleConfigManager mgr = new TailscaleConfigManager(Map.of(
            TailscaleConfigManager.ENV_AUTH_KEY, SAMPLE_KEY,
            TailscaleConfigManager.ENV_HOSTNAME, "mc-env-node",
            TailscaleConfigManager.ENV_CONTROL_URL, "https://control.example.org",
            TailscaleConfigManager.ENV_EPHEMERAL, "true",
            TailscaleConfigManager.ENV_STATE_DIR, "env-state",
            TailscaleConfigManager.ENV_BIND_ADDRESS, "127.0.0.2:25566",
            TailscaleConfigManager.ENV_TARGET, "100.100.1.5:25565"
        ));

        TailscaleConfigManager.ResolutionResult res = mgr.prepareConfig(tempDir);
        assertTrue(res.configured(), res.unconfiguredReason());
        assertTrue(res.createdDefaultFile());
        assertEquals(tempDir.resolve("env-state"), res.stateDirectory());

        String json = Files.readString(res.effectiveConfigPath(), StandardCharsets.UTF_8);
        assertTrue(json.contains("\"hostname\": \"mc-env-node\""));
        assertTrue(json.contains("\"bindAddress\": \"127.0.0.2:25566\""));
        assertTrue(json.contains("\"target\": \"100.100.1.5:25565\""));
    }

    @Test
    void allowsOmittedAuthKeyWhenPersistedStateExistsAndRejectsWithoutState() throws Exception {
        String confWithoutKey = """
            [Tailscale]
            Hostname = persisted-node

            [TCPForward]
            BindAddress = 127.0.0.1:25566
            Target = 100.64.0.10:25565
            """;
        Files.writeString(
            tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), confWithoutKey, StandardCharsets.UTF_8
        );

        TailscaleConfigManager mgr = new TailscaleConfigManager(Map.of());
        TailscaleConfigManager.ResolutionResult withoutState = mgr.prepareConfig(tempDir);
        assertFalse(withoutState.configured());
        assertTrue(withoutState.unconfiguredReason().contains("AuthKey is required"));

        // Create non-empty tailscaled.state file inside default state dir
        Path stateDir = tempDir.resolve("state");
        Files.createDirectories(stateDir);
        Files.writeString(stateDir.resolve(TailscaleConfigManager.STATE_FILE_NAME), "{\"state\":true}");

        TailscaleConfigManager.ResolutionResult withState = mgr.prepareConfig(tempDir);
        assertTrue(withState.configured(), withState.unconfiguredReason());
        assertTrue(withState.redactSecrets().isEmpty());
    }

    @Test
    void rejectsInboundProxyUdpAndUnknownSections() throws Exception {
        String[] disallowed = {
            "[Serve]\nPort = 25565\n",
            "[Funnel]\nPort = 443\n",
            "[Socks5]\nBindAddress = 127.0.0.1:1080\n",
            "[HTTP]\nBindAddress = 127.0.0.1:8080\n",
            "[TCPServerTunnel]\nListenPort = 25565\nTarget = 127.0.0.1:25565\n",
            "[UDPForward]\nBindAddress = 127.0.0.1:24454\nTarget = 100.64.0.1:24454\n",
            "[Mystery]\nFoo = Bar\n"
        };
        TailscaleConfigManager mgr = new TailscaleConfigManager(Map.of());
        for (String extra : disallowed) {
            String conf = "[Tailscale]\nAuthKey = " + SAMPLE_KEY + "\n" + extra;
            Files.writeString(tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), conf, StandardCharsets.UTF_8);
            TailscaleConfigManager.ResolutionResult res = mgr.prepareConfig(tempDir);
            assertFalse(res.configured(), "Expected rejection for:\n" + extra);
            assertFalse(res.unconfiguredReason().contains(SAMPLE_KEY));
            if (extra.startsWith("[UDPForward]")) {
                assertTrue(res.unconfiguredReason().contains("UDP"), res.unconfiguredReason());
            }
        }
    }

    @Test
    void rejectsNonLoopbackBindsDuplicateBindsAndInvalidTargets() throws Exception {
        String[] badBinds = {
            "0.0.0.0:25566",
            "[::]:25566",
            "192.168.1.10:25566",
            "100.64.0.1:25566",
            "localhost:25566",
            "127.0.0.1:0",
            "127.0.0.1:025566",
            "[::ffff:127.0.0.1]:25566"
        };
        TailscaleConfigManager mgr = new TailscaleConfigManager(Map.of());
        for (String bind : badBinds) {
            String conf = """
                [Tailscale]
                AuthKey = %s

                [TCPForward]
                BindAddress = %s
                Target = 100.64.0.10:25565
                """.formatted(SAMPLE_KEY, bind);
            Files.writeString(tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), conf, StandardCharsets.UTF_8);
            TailscaleConfigManager.ResolutionResult res = mgr.prepareConfig(tempDir);
            assertFalse(res.configured(), "Expected non-loopback/invalid bind rejection: " + bind);
        }

        // Duplicate bind rejection
        String dupConf = """
            [Tailscale]
            AuthKey = %s

            [TCPForward]
            BindAddress = 127.0.0.1:25566
            Target = 100.64.0.10:25565

            [TCPForward]
            BindAddress = 127.0.0.1:25566
            Target = 100.64.0.11:25565
            """.formatted(SAMPLE_KEY);
        Files.writeString(tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), dupConf, StandardCharsets.UTF_8);
        TailscaleConfigManager.ResolutionResult dupRes = mgr.prepareConfig(tempDir);
        assertFalse(dupRes.configured());
        assertTrue(dupRes.unconfiguredReason().contains("duplicates"));

        // Invalid targets
        for (String target : new String[] { "127.0.0.1:25565", "[::1]:25565", "localhost:25565", "0.0.0.0:25565", "[::]:25565" }) {
            String conf = """
                [Tailscale]
                AuthKey = %s

                [TCPForward]
                BindAddress = 127.0.0.1:25566
                Target = %s
                """.formatted(SAMPLE_KEY, target);
            Files.writeString(tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), conf, StandardCharsets.UTF_8);
            assertFalse(mgr.prepareConfig(tempDir).configured(), "Expected target rejection: " + target);
        }
    }

    @Test
    void rejectsInvalidControlUrlsAndStateDirEscapes() throws Exception {
        TailscaleConfigManager mgr = new TailscaleConfigManager(Map.of());
        for (String url : new String[] {
            "http://headscale.example.com",
            "https://user:pass@headscale.example.com",
            "https://headscale.example.com?q=1",
            "https://headscale.example.com#frag",
            "https://headscale.example.com:0443",
            "https://0.0.0.0:443"
        }) {
            String conf = "[Tailscale]\nAuthKey = " + SAMPLE_KEY + "\nControlURL = " + url + "\n";
            Files.writeString(tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), conf, StandardCharsets.UTF_8);
            assertFalse(mgr.prepareConfig(tempDir).configured(), "Expected ControlURL rejection: " + url);
        }

        for (String badStateDir : new String[] { "../escape", "/tmp/outside-state", "." }) {
            String conf = "[Tailscale]\nAuthKey = " + SAMPLE_KEY + "\nStateDir = " + badStateDir + "\n";
            Files.writeString(tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), conf, StandardCharsets.UTF_8);
            assertFalse(mgr.prepareConfig(tempDir).configured(), "Expected StateDir rejection: " + badStateDir);
        }
    }

    @Test
    void rejectsSymlinksForConfigSnapshotStateDirAndStateFile() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX symlinks");
        Path outside = tempDir.resolve("outside");
        Files.createDirectories(outside);
        Path outsideFile = outside.resolve("secret.txt");
        Files.writeString(outsideFile, "untouched");

        // 1. Symlinked tailscale.conf
        Path case1 = tempDir.resolve("case1");
        Files.createDirectories(case1);
        Files.createSymbolicLink(case1.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), outsideFile);
        assertThrows(IOException.class, () -> new TailscaleConfigManager(Map.of()).prepareConfig(case1));

        // 2. Symlinked stateDir
        Path case2 = tempDir.resolve("case2");
        Files.createDirectories(case2);
        Files.createSymbolicLink(case2.resolve("state"), outside);
        Files.writeString(
            case2.resolve(TailscaleConfigManager.CONFIG_FILE_NAME),
            "[Tailscale]\nAuthKey = " + SAMPLE_KEY + "\n"
        );
        TailscaleConfigManager.ResolutionResult res2 = new TailscaleConfigManager(Map.of()).prepareConfig(case2);
        assertFalse(res2.configured());
        assertTrue(res2.unconfiguredReason().contains("symbolic link"));

        // 3. Symlinked runtime snapshot
        Path case3 = tempDir.resolve("case3");
        Files.createDirectories(case3);
        Files.createSymbolicLink(case3.resolve(TailscaleConfigManager.RUNTIME_CONFIG_FILE_NAME), outsideFile);
        Files.writeString(
            case3.resolve(TailscaleConfigManager.CONFIG_FILE_NAME),
            "[Tailscale]\nAuthKey = " + SAMPLE_KEY + "\n"
        );
        assertThrows(IOException.class, () -> new TailscaleConfigManager(Map.of()).prepareConfig(case3));
        assertEquals("untouched", Files.readString(outsideFile));

        // 4. Symlinked tailscaled.state inside state dir
        Path case4 = tempDir.resolve("case4");
        Files.createDirectories(case4.resolve("state"));
        Files.createSymbolicLink(case4.resolve("state").resolve(TailscaleConfigManager.STATE_FILE_NAME), outsideFile);
        Files.writeString(
            case4.resolve(TailscaleConfigManager.CONFIG_FILE_NAME),
            "[Tailscale]\nHostname = node4\n"
        );
        TailscaleConfigManager.ResolutionResult res4 = new TailscaleConfigManager(Map.of()).prepareConfig(case4);
        assertFalse(res4.configured());
    }

    @Test
    void rejectsControlCharactersInEnvironmentVariables() {
        TailscaleConfigManager mgr = new TailscaleConfigManager(Map.of(
            TailscaleConfigManager.ENV_AUTH_KEY, "tskey-auth-abc\nEvil = true"
        ));
        assertThrows(IOException.class, () -> mgr.prepareConfig(tempDir));
    }

    @Test
    void warnsWhenNoTcpForwardsAreConfigured() throws Exception {
        Files.writeString(
            tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME),
            "[Tailscale]\nAuthKey = " + SAMPLE_KEY + "\n"
        );
        restrictConfig("rw-------");
        TailscaleConfigManager.ResolutionResult res = new TailscaleConfigManager(Map.of()).prepareConfig(tempDir);
        assertTrue(res.configured());
        assertEquals(1, res.warnings().size());
        assertTrue(res.warnings().get(0).contains("[TCPForward]"));
    }

    @Test
    void warnsWhenAuthKeyInConfigFileIsReadableByOthers() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX permissions");
        String forward = "[TCPForward]\nBindAddress = 127.0.0.1:25566\nTarget = 100.64.0.10:25565\n";
        Path conf = tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME);

        Files.writeString(conf, "[Tailscale]\nAuthKey = " + SAMPLE_KEY + "\n" + forward);
        restrictConfig("rw-r--r--");
        TailscaleConfigManager.ResolutionResult res = new TailscaleConfigManager(Map.of()).prepareConfig(tempDir);
        assertTrue(res.configured(), res.unconfiguredReason());
        assertEquals(1, res.warnings().size());
        assertTrue(res.warnings().get(0).contains("chmod 600"));
        assertFalse(res.warnings().get(0).contains(SAMPLE_KEY));

        // The key comes from the environment, so the file holds no secret.
        Files.writeString(conf, "[Tailscale]\n" + forward);
        res = new TailscaleConfigManager(Map.of(TailscaleConfigManager.ENV_AUTH_KEY, SAMPLE_KEY)).prepareConfig(tempDir);
        assertTrue(res.configured(), res.unconfiguredReason());
        assertTrue(res.warnings().isEmpty(), res.warnings().toString());
    }

    private void restrictConfig(String permissions) throws IOException {
        try {
            Files.setPosixFilePermissions(
                tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), PosixFilePermissions.fromString(permissions)
            );
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX filesystem
        }
    }

    @Test
    void rejectsLinksAndSpecialFilesAmongTsnetStateFiles() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX symlinks and mkfifo");
        Path precious = Files.writeString(tempDir.resolve("precious"), "untouched");
        TailscaleConfigManager mgr = new TailscaleConfigManager(Map.of());

        int n = 0;
        for (String name : TailscaleConfigManager.TSNET_STATE_FILES) {
            for (String kind : List.of("symlink", "dangling", "fifo", "directory")) {
                Path configDir = Files.createDirectories(tempDir.resolve("case-" + n++));
                Path stateDir = Files.createDirectory(configDir.resolve("state"));
                Files.setPosixFilePermissions(stateDir, PosixFilePermissions.fromString("rwxrwxrwx"));
                // An auth key is present, so nothing depends on whether usable state exists.
                Files.writeString(
                    configDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME),
                    "[Tailscale]\nAuthKey = " + SAMPLE_KEY + "\n"
                );
                Path file = stateDir.resolve(name);
                switch (kind) {
                    case "symlink" -> Files.createSymbolicLink(file, precious);
                    case "dangling" -> Files.createSymbolicLink(file, tempDir.resolve("missing"));
                    case "fifo" -> {
                        Process mkfifo = new ProcessBuilder("mkfifo", file.toString()).start();
                        assertTrue(mkfifo.waitFor(10, TimeUnit.SECONDS));
                        assertEquals(0, mkfifo.exitValue());
                    }
                    default -> Files.createDirectory(file);
                }

                TailscaleConfigManager.ResolutionResult res = mgr.prepareConfig(configDir);
                assertFalse(res.configured(), name + " " + kind);
                assertTrue(res.unconfiguredReason().contains(name), res.unconfiguredReason());
                assertFalse(Files.exists(configDir.resolve(TailscaleConfigManager.RUNTIME_CONFIG_FILE_NAME)));
                assertThrows(
                    IOException.class, () -> TailscaleConfigManager.verifyConfinedStateDir(configDir, stateDir)
                );
                // The directory is made private before its contents are inspected.
                assertEquals(PosixFilePermissions.fromString("rwx------"), Files.getPosixFilePermissions(stateDir));
            }
        }
        assertEquals("untouched", Files.readString(precious));
        assertFalse(Files.exists(tempDir.resolve("missing")));
    }

    @Test
    void rejectsHardLinkedStateFiles() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Java cannot read link counts on Windows");
        Path precious = Files.writeString(tempDir.resolve("precious"), "untouched");
        TailscaleConfigManager mgr = new TailscaleConfigManager(Map.of());

        List<String> names = new ArrayList<>(TailscaleConfigManager.TSNET_STATE_FILES);
        names.add("profile-data");
        for (String name : names) {
            Path configDir = Files.createDirectories(tempDir.resolve("hardlink-" + name));
            Path stateDir = Files.createDirectory(configDir.resolve("state"));
            Files.writeString(
                configDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), "[Tailscale]\nAuthKey = " + SAMPLE_KEY + "\n"
            );
            Path link = Files.createLink(stateDir.resolve(name), precious);

            TailscaleConfigManager.ResolutionResult res = mgr.prepareConfig(configDir);
            assertFalse(res.configured(), name);
            assertTrue(res.unconfiguredReason().contains(name + " inside the state directory must not have other hard links"),
                res.unconfiguredReason());
            assertThrows(IOException.class, () -> TailscaleConfigManager.verifyConfinedStateDir(configDir, stateDir));
            assertEquals("untouched", Files.readString(precious));

            // With the extra link gone, a regular file of the same name is accepted.
            Files.delete(link);
            Files.writeString(link, "{}");
            res = mgr.prepareConfig(configDir);
            assertTrue(res.configured(), res.unconfiguredReason());
        }
        assertEquals("untouched", Files.readString(precious));
    }

    /** Uses a junction on Windows, which Java does not report as a symbolic link and which needs no privilege. */
    @Test
    void neverCreatesStateDirThroughLinkedParent() throws Exception {
        Path outside = Files.createDirectory(tempDir.resolve("outside"));
        Path configDir = Files.createDirectory(tempDir.resolve("config"));
        Path parent = configDir.resolve("parent");
        if (HostPlatform.detect().isPosix()) {
            Files.createSymbolicLink(parent, outside);
        } else {
            Process mklink = new ProcessBuilder("cmd", "/c", "mklink", "/J", parent.toString(), outside.toString())
                .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
            assertTrue(mklink.waitFor(10, TimeUnit.SECONDS));
            assertEquals(0, mklink.exitValue());
        }
        Files.writeString(
            configDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME),
            "[Tailscale]\nAuthKey = " + SAMPLE_KEY + "\nStateDir = parent/missing/state\n"
        );

        TailscaleConfigManager.ResolutionResult res = new TailscaleConfigManager(Map.of()).prepareConfig(configDir);
        assertFalse(res.configured());
        assertTrue(res.unconfiguredReason().contains("symbolic link or junction"), res.unconfiguredReason());
        try (Stream<Path> created = Files.list(outside)) {
            assertEquals(List.of(), created.toList(), "created a directory outside the config directory");
        }
    }

    @Test
    void acceptsNormalTsnetStateDirectory() throws Exception {
        Path stateDir = Files.createDirectory(tempDir.resolve("state"));
        for (String name : TailscaleConfigManager.TSNET_STATE_FILES) {
            Files.writeString(stateDir.resolve(name), "{}");
        }
        Files.createDirectory(stateDir.resolve("tka-profiles"));
        assertEquals(stateDir, TailscaleConfigManager.verifyConfinedStateDir(tempDir, stateDir));
    }

    @Test
    void rejectsConfigurationWhoseSnapshotExceedsHelperLimit() throws Exception {
        Path conf = tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME);
        // Each host has the maximum of 253 characters, so about 3300 forwards are needed.
        String label = "a".repeat(63);
        String host = label + "." + label + "." + label + "." + "a".repeat(61);
        StringBuilder text = new StringBuilder("[Tailscale]\nAuthKey = " + SAMPLE_KEY + "\n");
        for (int i = 1; i <= 2500; i++) {
            text.append("[TCPForward]\nBindAddress = 127.0.0.1:").append(i)
                .append("\nTarget = ").append(host).append(":1\n");
        }
        Files.writeString(conf, text);
        TailscaleConfigManager mgr = new TailscaleConfigManager(Map.of());
        TailscaleConfigManager.ResolutionResult accepted = mgr.prepareConfig(tempDir);
        assertTrue(accepted.configured(), accepted.unconfiguredReason());
        assertTrue(Files.size(accepted.effectiveConfigPath()) <= TailscaleConfigManager.MAX_RUNTIME_CONFIG_BYTES);

        for (int i = 2501; i <= 4000; i++) {
            text.append("[TCPForward]\nBindAddress = 127.0.0.1:").append(i)
                .append("\nTarget = ").append(host).append(":1\n");
        }
        Files.writeString(conf, text);
        TailscaleConfigManager.ResolutionResult rejected = mgr.prepareConfig(tempDir);
        assertFalse(rejected.configured());
        assertTrue(rejected.unconfiguredReason().contains("too large"), rejected.unconfiguredReason());
        assertFalse(Files.exists(tempDir.resolve(TailscaleConfigManager.RUNTIME_CONFIG_FILE_NAME)));
    }

    @Test
    void inboundTcpAndUdpSectionsAreOptInAndAllowSharedPorts() throws Exception {
        Path conf = tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME);
        TailscaleConfigManager mgr = new TailscaleConfigManager(Map.of());
        String base = "[Tailscale]\nAuthKey = " + SAMPLE_KEY + "\n";

        Files.writeString(conf, base + "[TCPForward]\nBindAddress = 127.0.0.1:25566\nTarget = 100.64.0.10:25565\n");
        TailscaleConfigManager.ResolutionResult res = mgr.prepareConfig(tempDir);
        assertTrue(res.configured(), res.unconfiguredReason());
        String defaultJson = Files.readString(res.effectiveConfigPath());
        assertFalse(defaultJson.contains("inboundTcp"));
        assertFalse(defaultJson.contains("inboundUdp"));

        // InboundTCP alone omits inboundUdp and suppresses the no-forwards warning.
        Files.writeString(conf, base
            + "[InboundTCP]\nListenPort = 19132\nTarget = 127.0.0.1:19132\n"
            + "[inboundtcp]\nlistenport = 65535 ; ipv6\ntarget = [::1]:1\n");
        restrictConfig("rw-------");
        res = mgr.prepareConfig(tempDir);
        assertTrue(res.configured(), res.unconfiguredReason());
        assertEquals(List.of(), res.warnings());
        String tcpOnlyJson = Files.readString(res.effectiveConfigPath());
        assertTrue(tcpOnlyJson.contains("\"inboundTcp\""), tcpOnlyJson);
        assertTrue(tcpOnlyJson.contains("{\"listenPort\": 19132, \"target\": \"127.0.0.1:19132\"}"), tcpOnlyJson);
        assertTrue(tcpOnlyJson.contains("{\"listenPort\": 65535, \"target\": \"[::1]:1\"}"), tcpOnlyJson);
        assertFalse(tcpOnlyJson.contains("inboundUdp"), tcpOnlyJson);

        // Same port 19132 is allowed in both [InboundTCP] and [InboundUDP].
        Files.writeString(conf, base
            + "[InboundTCP]\nListenPort = 19132\nTarget = 127.0.0.1:19132\n"
            + "[InboundUDP]\nListenPort = 19132\nTarget = 127.0.0.1:19132\n"
            + "[inboundudp]\nlistenport = 65535 ; voice\ntarget = [::1]:1\n");
        restrictConfig("rw-------");
        res = mgr.prepareConfig(tempDir);
        assertTrue(res.configured(), res.unconfiguredReason());
        assertEquals(List.of(), res.warnings());
        String bothJson = Files.readString(res.effectiveConfigPath());
        assertTrue(bothJson.contains("\"inboundTcp\""), bothJson);
        assertTrue(bothJson.contains("\"inboundUdp\""), bothJson);
        assertTrue(bothJson.contains("{\"listenPort\": 19132, \"target\": \"127.0.0.1:19132\"}"), bothJson);
        assertTrue(bothJson.contains("{\"listenPort\": 65535, \"target\": \"[::1]:1\"}"), bothJson);
    }

    @Test
    void defaultTemplateShipsDisabledInboundSectionsThatOpenNothing() throws Exception {
        List<StrictIniParser.Section> inbound =
            StrictIniParser.parse(TailscaleConfigManager.defaultTemplate(), "default").stream()
                .filter(section -> section.name().startsWith("inbound")).toList();
        assertEquals(
            List.of("inboundtcp 25565", "inboundtcp 19132", "inboundudp 19132", "inboundudp 24454"),
            inbound.stream().map(section -> section.name() + " " + section.values().get("listenport")).toList()
        );
        for (StrictIniParser.Section section : inbound) {
            assertEquals("false", section.values().get("enabled"));
            assertEquals("127.0.0.1:" + section.values().get("listenport"), section.values().get("target"));
        }

        TailscaleConfigManager.ResolutionResult res =
            new TailscaleConfigManager(Map.of(TailscaleConfigManager.ENV_AUTH_KEY, SAMPLE_KEY)).prepareConfig(tempDir);
        assertTrue(res.configured(), res.unconfiguredReason());
        assertTrue(res.createdDefaultFile());
        // Disabled sections do not count as forwarding anything.
        assertEquals(1, res.warnings().size(), res.warnings().toString());
        assertTrue(res.warnings().get(0).contains("enabled [InboundTCP]"), res.warnings().toString());
        String json = Files.readString(res.effectiveConfigPath());
        assertFalse(json.contains("inbound"), json);
        assertTrue(json.length() < 4096, json);
    }

    @Test
    void enablingOneDefaultInboundSectionLeavesItsSiblingsOut() throws Exception {
        String disabledJava = "[InboundTCP]\nEnabled = false\nListenPort = 25565\n";
        String template = TailscaleConfigManager.defaultTemplate();
        assertTrue(template.contains(disabledJava), template);
        Files.writeString(
            tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME),
            template.replace(disabledJava, disabledJava.replace("false", "true"))
        );
        restrictConfig("rw-------");
        TailscaleConfigManager.ResolutionResult res =
            new TailscaleConfigManager(Map.of(TailscaleConfigManager.ENV_AUTH_KEY, SAMPLE_KEY)).prepareConfig(tempDir);
        assertTrue(res.configured(), res.unconfiguredReason());
        assertEquals(List.of(), res.warnings());
        String json = Files.readString(res.effectiveConfigPath());
        assertTrue(json.contains("{\"listenPort\": 25565, \"target\": \"127.0.0.1:25565\"}"), json);
        assertEquals(2, json.split("listenPort", -1).length, json);
        assertFalse(json.contains("inboundUdp"), json);
    }

    @Test
    void inboundEnabledDefaultsToTrueAndDisabledSectionsReserveNoPort() throws Exception {
        TailscaleConfigManager mgr = new TailscaleConfigManager(Map.of());
        for (String sectionHeader : List.of("[InboundTCP]", "[InboundUDP]")) {
            for (String enabled : List.of("", "Enabled = true\n", "enabled = TRUE ; on\n")) {
                Files.writeString(
                    tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME),
                    "[Tailscale]\nAuthKey = " + SAMPLE_KEY + "\n"
                        + sectionHeader + "\nEnabled = False\nListenPort = 19132\nTarget = 127.0.0.1:1001\n"
                        + sectionHeader + "\n" + enabled + "ListenPort = 19132\nTarget = 127.0.0.1:1002\n"
                        + sectionHeader + "\nEnabled = false\nListenPort = 19132\nTarget = 127.0.0.1:1003\n"
                );
                TailscaleConfigManager.ResolutionResult res = mgr.prepareConfig(tempDir);
                assertTrue(res.configured(), res.unconfiguredReason());
                String json = Files.readString(res.effectiveConfigPath());
                assertTrue(json.contains("{\"listenPort\": 19132, \"target\": \"127.0.0.1:1002\"}"), json);
                assertEquals(2, json.split("listenPort", -1).length, json);
            }
        }
    }

    @Test
    void rejectsInvalidInboundTcpAndUdpSections() throws Exception {
        for (String sectionHeader : List.of("[InboundTCP]", "[InboundUDP]")) {
            Map<String, List<String>> invalid = Map.of(
                "numeric loopback", List.of(
                    "0.0.0.0:19132", "[::]:19132", "192.168.1.10:19132", "100.64.0.1:19132", "8.8.8.8:19132",
                    "[fd7a:115c:a1e0::1]:19132", "[::ffff:127.0.0.1]:19132", "localhost:19132", "geyser.example.com:19132",
                    "127.0.0.1", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:019132", "127.1:19132", "[::1%lo]:19132"
                ).stream().map(target -> "ListenPort = 19132\nTarget = " + target).toList(),
                "ListenPort must be", Stream.of("0", "65536", "-1", "+1", "019132", "0x1", "19132-19140", "127.0.0.1:19132", "tcp")
                    .map(port -> "ListenPort = " + port + "\nTarget = 127.0.0.1:19132").toList(),
                "missing ListenPort", List.of("Target = 127.0.0.1:19132", "ListenPort =\nTarget = 127.0.0.1:19132"),
                "missing Target", List.of("ListenPort = 19132"),
                "Enabled must be 'true' or 'false'", Stream.of("yes", "no", "1", "0", "on", "maybe", "")
                    .map(value -> "Enabled = " + value + "\nListenPort = 19132\nTarget = 127.0.0.1:19132").toList(),
                "Duplicate directive", List.of(
                    "Enabled = false\nenabled = true\nListenPort = 19132\nTarget = 127.0.0.1:19132"
                ),
                "Unknown directive", List.of("BindAddress = 0.0.0.0:19132\nListenPort = 19132\nTarget = 127.0.0.1:19132"),
                "section #2 duplicates an earlier ListenPort", List.of(
                    "ListenPort = 19132\nTarget = 127.0.0.1:19132\n" + sectionHeader + "\nListenPort = 19132\nTarget = 127.0.0.1:19133"
                )
            );
            TailscaleConfigManager mgr = new TailscaleConfigManager(Map.of());
            for (Map.Entry<String, List<String>> group : invalid.entrySet()) {
                for (String section : group.getValue()) {
                    Files.writeString(
                        tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME),
                        "[Tailscale]\nAuthKey = " + SAMPLE_KEY + "\n" + sectionHeader + "\n" + section + "\n"
                    );
                    TailscaleConfigManager.ResolutionResult res = mgr.prepareConfig(tempDir);
                    assertFalse(res.configured(), "Expected rejection for " + sectionHeader + ":\n" + section);
                    assertTrue(
                        res.unconfiguredReason().contains(group.getKey()),
                        sectionHeader + " " + section + "\n" + res.unconfiguredReason()
                    );
                    assertFalse(Files.exists(tempDir.resolve(TailscaleConfigManager.RUNTIME_CONFIG_FILE_NAME)));
                }
            }
        }
    }

    @Test
    void validatesDisabledInboundSections() throws Exception {
        Map<String, String> invalid = Map.of(
            "ListenPort = 65536\nTarget = 127.0.0.1:19132", "ListenPort must be",
            "Target = 127.0.0.1:19132", "missing ListenPort",
            "ListenPort = 19132\nTarget = 192.168.1.10:19132", "numeric loopback",
            "ListenPort = 19132\nTarget = localhost:19132", "numeric loopback",
            "ListenPort = 19132", "missing Target",
            "ListenPort = 19132\nTarget = 127.0.0.1:19132\nBindAddress = 127.0.0.1:1", "Unknown directive"
        );
        TailscaleConfigManager mgr = new TailscaleConfigManager(Map.of());
        for (String sectionHeader : List.of("[InboundTCP]", "[InboundUDP]")) {
            for (Map.Entry<String, String> entry : invalid.entrySet()) {
                Files.writeString(
                    tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME),
                    "[Tailscale]\nAuthKey = " + SAMPLE_KEY + "\n" + sectionHeader + "\nEnabled = false\n"
                        + entry.getKey() + "\n"
                );
                TailscaleConfigManager.ResolutionResult res = mgr.prepareConfig(tempDir);
                assertFalse(res.configured(), sectionHeader + "\n" + entry.getKey());
                assertTrue(res.unconfiguredReason().contains(entry.getValue()), res.unconfiguredReason());
                assertFalse(Files.exists(tempDir.resolve(TailscaleConfigManager.RUNTIME_CONFIG_FILE_NAME)));
            }
        }
    }

    @Test
    void inboundTcpAndUdpEntriesCountTowardsSnapshotLimit() throws Exception {
        for (String sectionHeader : List.of("[InboundTCP]", "[InboundUDP]")) {
            StringBuilder text = new StringBuilder("[Tailscale]\nAuthKey = " + SAMPLE_KEY + "\n");
            for (int port = 10001; port <= 30000; port++) { // About 60 bytes each.
                text.append(sectionHeader).append("\nListenPort = ").append(port)
                    .append("\nTarget = 127.100.100.100:65535\n");
            }
            Files.writeString(tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), text);
            TailscaleConfigManager.ResolutionResult res = new TailscaleConfigManager(Map.of()).prepareConfig(tempDir);
            assertFalse(res.configured(), sectionHeader);
            assertTrue(res.unconfiguredReason().contains("too large"), res.unconfiguredReason());
            assertFalse(Files.exists(tempDir.resolve(TailscaleConfigManager.RUNTIME_CONFIG_FILE_NAME)));
        }
    }

    /** {@code TestLoadsJavaGeneratedSnapshot} in {@code tsbridge/config_test.go} loads the same file. */
    @Test
    void snapshotMatchesFixtureLoadedByGoHelper() throws Exception {
        Files.writeString(tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), """
            [Tailscale]
            AuthKey = tskey-auth-"quoted"\\key
            Hostname = MC-Proxy-1
            ControlURL = https://headscale.example.com:8443/base
            Ephemeral = true
            StateDir = data/state

            [TCPForward]
            BindAddress = 127.0.0.1:25566
            Target = 100.64.0.10:25565

            [TCPForward]
            BindAddress = [::1]:25567
            Target = [fd7a:115c:a1e0::2]:5432

            [TCPForward]
            BindAddress = 127.0.0.2:25566
            Target = DB-Server.tail1234.ts.net:5432

            [InboundTCP]
            ListenPort = 19132
            Target = 127.0.0.1:19132

            [InboundTCP]
            ListenPort = 25565
            Target = [0:0:0:0:0:0:0:1]:25565

            [InboundUDP]
            ListenPort = 19132
            Target = 127.0.0.1:19132

            [InboundUDP]
            ListenPort = 24454
            Target = [0:0:0:0:0:0:0:1]:24455
            """);
        TailscaleConfigManager.ResolutionResult res = new TailscaleConfigManager(Map.of()).prepareConfig(tempDir);
        assertTrue(res.configured(), res.unconfiguredReason());
        String stateDir = TailscaleClientConfig.jsonString(res.stateDirectory().toAbsolutePath().toString());
        assertEquals(
            Files.readString(Path.of("../tsbridge/testdata/java-snapshot.json")).replace("\r\n", "\n"),
            Files.readString(res.effectiveConfigPath()).replace(stateDir, "\"@STATE_DIR@\"")
        );
    }
}
