package com.github.ike2117.tailscale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.ike2117.tailscale.binary.BinaryExtractor;
import com.github.ike2117.tailscale.binary.HostPlatform;
import com.github.ike2117.tailscale.config.TailscaleConfigManager;
import com.github.ike2117.tailscale.platform.TailscaleLogger;
import com.github.ike2117.tailscale.platform.TailscalePlatform;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class TailscaleManagerTest {
    private static final String AUTH_KEY = "tskey-auth-k1234567890CNTRL-secretTailscaleKey999";

    private static final String VALID_CONF = """
        [Tailscale]
        AuthKey = %s
        Hostname = mc-test-node

        [TCPForward]
        BindAddress = 127.0.0.1:25566
        Target = 100.64.0.10:25565
        """.formatted(AUTH_KEY);

    @TempDir
    Path tempDir;

    private static final class RecordingLogger implements TailscaleLogger {
        final List<String> infos = new CopyOnWriteArrayList<>();
        final List<String> warns = new CopyOnWriteArrayList<>();
        final List<String> errors = new CopyOnWriteArrayList<>();

        @Override
        public void info(String message) {
            infos.add(message);
        }

        @Override
        public void warn(String message) {
            warns.add(message);
        }

        @Override
        public void error(String message, Throwable throwable) {
            errors.add(message);
        }
    }

    private TailscalePlatform platform(Path dir, TailscaleLogger logger) {
        return new TailscalePlatform() {
            @Override
            public String platformName() {
                return "test";
            }

            @Override
            public Path configDirectory() {
                return dir;
            }

            @Override
            public TailscaleLogger logger() {
                return logger;
            }
        };
    }

    private TailscaleManager scriptManager(
        String script,
        TailscaleLogger logger,
        Map<String, String> env,
        Duration grace
    ) throws Exception {
        Files.writeString(tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), VALID_CONF, StandardCharsets.UTF_8);
        byte[] binary = script.getBytes(StandardCharsets.UTF_8);
        return new TailscaleManager(
            platform(tempDir, logger),
            new BinaryExtractor(p -> p.endsWith(".sha256") ? null : new ByteArrayInputStream(binary)),
            new TailscaleConfigManager(env),
            HostPlatform.detect(),
            env,
            List.of(Duration.ofMillis(30)),
            Duration.ofSeconds(60),
            grace
        );
    }

    @Test
    void placeholderConfigHaltsGracefullyWithoutCrashing() {
        RecordingLogger logger = new RecordingLogger();
        try (TailscaleManager manager = new TailscaleManager(
            platform(tempDir, logger),
            new BinaryExtractor(p -> null),
            new TailscaleConfigManager(Map.of()),
            HostPlatform.LINUX_AMD64,
            Map.of(),
            List.of(Duration.ofMillis(50)),
            Duration.ofSeconds(10),
            Duration.ofSeconds(1)
        )) {
            manager.start();
            assertEquals(TailscaleState.UNCONFIGURED, manager.state());
            assertTrue(Files.exists(tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME)));
            assertTrue(logger.warns.stream().anyMatch(w -> w.contains("not configured")));
            assertTrue(logger.errors.isEmpty());
        }
    }

    @Test
    void pipesStdoutAndStderrStripsTsEnvAndStopsCleanly() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        Files.writeString(tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), VALID_CONF, StandardCharsets.UTF_8);

        byte[] fakeBinary = """
            #!/bin/sh
            echo "booting with args: $*"
            echo "ts-env-count=$(env | grep -c '^TS_' || true)"
            echo "stderr-notice" >&2
            exec cat
            """.getBytes(StandardCharsets.UTF_8);

        RecordingLogger logger = new RecordingLogger();
        try (TailscaleManager manager = new TailscaleManager(
            platform(tempDir, logger),
            new BinaryExtractor(p -> p.endsWith(".sha256") ? null : new ByteArrayInputStream(fakeBinary)),
            new TailscaleConfigManager(Map.of()),
            HostPlatform.detect(),
            Map.of(),
            List.of(Duration.ofMillis(100), Duration.ofMillis(200)),
            Duration.ofSeconds(10),
            Duration.ofSeconds(2)
        )) {
            manager.start();
            waitUntil(() -> manager.state() == TailscaleState.RUNNING, 3000);
            waitUntil(
                () -> logger.infos.stream().anyMatch(l -> l.startsWith("[Tailscale] booting with args: -config ")
                    && l.contains(TailscaleConfigManager.RUNTIME_CONFIG_FILE_NAME))
                    && logger.infos.contains("[Tailscale] ts-env-count=0")
                    && logger.warns.contains("[Tailscale] stderr-notice"),
                3000
            );

            TailscaleStatus status = manager.status();
            assertTrue(status.pid() > 0);
            assertEquals(0, status.restartCount());

            manager.stop();
            assertEquals(TailscaleState.STOPPED, manager.state());
            assertFalse(Files.exists(tempDir.resolve(TailscaleConfigManager.RUNTIME_CONFIG_FILE_NAME)));
            Thread.sleep(150);
            assertEquals(TailscaleState.STOPPED, manager.state());
            assertEquals(0, manager.status().restartCount());
        }
    }

    @Test
    void watchdogRestartsUnexpectedExitAndReverifiesSnapshot() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        Files.writeString(tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), VALID_CONF, StandardCharsets.UTF_8);

        byte[] crashScript = """
            #!/bin/sh
            echo "crash-run"
            exit 42
            """.getBytes(StandardCharsets.UTF_8);

        RecordingLogger logger = new RecordingLogger();
        try (TailscaleManager manager = new TailscaleManager(
            platform(tempDir, logger),
            new BinaryExtractor(p -> p.endsWith(".sha256") ? null : new ByteArrayInputStream(crashScript)),
            new TailscaleConfigManager(Map.of()),
            HostPlatform.detect(),
            Map.of(),
            List.of(Duration.ofMillis(50), Duration.ofMillis(100), Duration.ofMillis(150)),
            Duration.ofSeconds(60),
            Duration.ofSeconds(1)
        )) {
            manager.start();
            waitUntil(() -> manager.status().restartCount() >= 2, 4000);
            assertEquals(42, manager.status().lastExitCode());
            assertTrue(logger.warns.stream().anyMatch(w -> w.contains("exited unexpectedly (exitCode=42)")));

            // Tampering with the runtime snapshot causes watchdog pre-launch verification to fail cleanly
            Files.writeString(
                tempDir.resolve(TailscaleConfigManager.RUNTIME_CONFIG_FILE_NAME),
                "{\"hostname\":\"tampered\"}\n"
            );
            waitUntil(() -> manager.state() == TailscaleState.FAILED, 3000);
            assertTrue(manager.status().detailMessage().contains("modified unexpectedly"));

            manager.stop();
            assertEquals(TailscaleState.STOPPED, manager.state());
        }
    }

    @Test
    void escalatesToDestroyForciblyWhenProcessIgnoresSigterm() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        Files.writeString(tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), VALID_CONF, StandardCharsets.UTF_8);

        byte[] stubbornScript = """
            #!/bin/sh
            trap '' TERM
            echo "ignoring-term"
            while true; do sleep 1; done
            """.getBytes(StandardCharsets.UTF_8);

        RecordingLogger logger = new RecordingLogger();
        try (TailscaleManager manager = new TailscaleManager(
            platform(tempDir, logger),
            new BinaryExtractor(p -> p.endsWith(".sha256") ? null : new ByteArrayInputStream(stubbornScript)),
            new TailscaleConfigManager(Map.of()),
            HostPlatform.detect(),
            Map.of(),
            List.of(Duration.ofMillis(50)),
            Duration.ofSeconds(60),
            Duration.ofMillis(250)
        )) {
            manager.start();
            waitUntil(() -> logger.infos.contains("[Tailscale] ignoring-term"), 3000);
            long pid = manager.status().pid();
            assertTrue(pid > 0);

            manager.stop();
            assertEquals(TailscaleState.STOPPED, manager.state());
            assertTrue(logger.warns.stream().anyMatch(w -> w.contains("destroyForcibly()")));
            assertFalse(ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false));
        }
    }

    @Test
    void failedTerminationReportsFailedAndPreventsOverlappingLaunch() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        Files.writeString(tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), VALID_CONF, StandardCharsets.UTF_8);

        byte[] stubbornScript = """
            #!/bin/sh
            trap '' TERM
            echo "still-alive"
            while true; do sleep 1; done
            """.getBytes(StandardCharsets.UTF_8);

        RecordingLogger logger = new RecordingLogger();
        AtomicReference<Process> captured = new AtomicReference<>();
        TailscaleManager manager = new TailscaleManager(
            platform(tempDir, logger),
            new BinaryExtractor(p -> p.endsWith(".sha256") ? null : new ByteArrayInputStream(stubbornScript)),
            new TailscaleConfigManager(Map.of()),
            HostPlatform.detect(),
            Map.of(),
            List.of(Duration.ofMillis(50)),
            Duration.ofSeconds(60),
            Duration.ofMillis(150),
            proc -> {
                captured.set(proc);
                return false;
            }
        );

        try {
            manager.start();
            waitUntil(() -> logger.infos.contains("[Tailscale] still-alive"), 3000);
            long livePid = manager.status().pid();
            assertTrue(livePid > 0);

            manager.stop();
            assertEquals(TailscaleState.FAILED, manager.state());
            assertEquals(livePid, manager.status().pid());
            assertTrue(manager.status().detailMessage().contains("remained alive"));

            manager.start();
            assertEquals(TailscaleState.FAILED, manager.state());
            assertTrue(manager.status().detailMessage().contains("overlapping"));
            assertEquals(livePid, manager.status().pid());
        } finally {
            Process p = captured.get();
            if (p != null) {
                p.destroyForcibly();
                p.waitFor(2, TimeUnit.SECONDS);
            }
            manager.close();
        }
    }

    @Test
    void redactsAuthKeysTskeyTokensAndSensitiveAssignments() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        RecordingLogger logger = new RecordingLogger();
        String script = """
            #!/bin/sh
            echo "auth failed with key=%s" >&2
            echo "another token tskey-client-k999999-supersecret" >&2
            echo "AuthKey = leaked-value-1" >&2
            echo "TS_AUTHKEY: leaked-value-2" >&2
            echo "DEBUG: magicsock ready" >&2
            exec cat
            """.formatted(AUTH_KEY);

        try (TailscaleManager manager = scriptManager(script, logger, Map.of(), Duration.ofSeconds(2))) {
            manager.start();
            waitUntil(() -> logger.infos.contains("[Tailscale] DEBUG: magicsock ready"), 3000);
            String allLogs = logger.warns.toString() + logger.infos;
            assertFalse(allLogs.contains(AUTH_KEY), allLogs);
            assertFalse(allLogs.contains("supersecret"), allLogs);
            assertFalse(allLogs.contains("leaked-value-1"), allLogs);
            assertFalse(allLogs.contains("leaked-value-2"), allLogs);
            assertTrue(allLogs.contains("[REDACTED]"), allLogs);
        }

        assertEquals(
            "connected cleanly to 100.64.0.10:25565",
            TailscaleManager.redactLogLine("connected cleanly to 100.64.0.10:25565", Set.of())
        );
    }

    @Test
    void rejectsSymlinkedAndNonExecutableTailscaleBin() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX permissions");
        Files.writeString(tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME), VALID_CONF, StandardCharsets.UTF_8);

        Path link = Files.createSymbolicLink(tempDir.resolve("tsbridge-link"), Path.of("/bin/sh").toRealPath());
        try (TailscaleManager manager = scriptManager(
            "unused", new RecordingLogger(), Map.of(TailscaleManager.ENV_TAILSCALE_BIN, link.toString()), Duration.ofSeconds(1)
        )) {
            manager.start();
            assertEquals(TailscaleState.FAILED, manager.state());
            assertTrue(manager.status().detailMessage().contains("symbolic link"));
        }

        Path nonExec = tempDir.resolve("not-executable-tsbridge");
        Files.writeString(nonExec, "#!/bin/sh\necho hi\n");
        Files.setPosixFilePermissions(nonExec, PosixFilePermissions.fromString("rw-r--r--"));
        try (TailscaleManager manager = new TailscaleManager(
            platform(tempDir, new RecordingLogger()),
            new BinaryExtractor(p -> null),
            new TailscaleConfigManager(Map.of()),
            HostPlatform.detect(),
            Map.of(TailscaleManager.ENV_TAILSCALE_BIN, nonExec.toString()),
            List.of(Duration.ofMillis(50)),
            Duration.ofSeconds(10),
            Duration.ofSeconds(1)
        )) {
            manager.start();
            assertEquals(TailscaleState.FAILED, manager.state());
            assertTrue(manager.status().detailMessage().contains("not executable"));
            assertNull(manager.status().binaryPath());
            assertNull(manager.status().configPath());
        }
    }

    @Test
    void closePreventsAnyLaterStartAndConcurrentCallsLeaveNoOrphans() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        RecordingLogger logger = new RecordingLogger();
        TailscaleManager manager = scriptManager("#!/bin/sh\nexec cat\n", logger, Map.of(), Duration.ofSeconds(2));

        List<Thread> threads = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            Thread t = new Thread(() -> {
                for (int n = 0; n < 10; n++) {
                    manager.start();
                    manager.reload();
                    manager.stop();
                }
            });
            t.start();
            threads.add(t);
        }
        for (Thread t : threads) {
            t.join(30_000);
            assertFalse(t.isAlive());
        }

        assertEquals(TailscaleState.STOPPED, manager.state());
        assertFalse(Files.exists(tempDir.resolve(TailscaleConfigManager.RUNTIME_CONFIG_FILE_NAME)));

        manager.close();
        manager.start();
        manager.reload();
        assertEquals(TailscaleState.STOPPED, manager.state());
        assertEquals(-1L, manager.status().pid());
    }

    private static void waitUntil(BooleanSupplier condition, long timeoutMillis) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
        while (System.nanoTime() < deadline) {
            if (condition.getAsBoolean()) {
                return;
            }
            Thread.sleep(20);
        }
        assertTrue(condition.getAsBoolean(), "Condition not satisfied within " + timeoutMillis + "ms");
    }

    @Test
    void holdsStdinOpenUntilStopSoHelperCanDetectJvmDeath() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        RecordingLogger logger = new RecordingLogger();
        String script = """
            #!/bin/sh
            echo "args: $*"
            cat
            echo "stdin-closed"
            """;
        try (TailscaleManager manager = scriptManager(script, logger, Map.of(), Duration.ofSeconds(2))) {
            manager.start();
            waitUntil(() -> logger.infos.stream().anyMatch(l -> l.startsWith("[Tailscale] args: ")), 3000);
            assertTrue(logger.infos.stream().anyMatch(l -> l.endsWith(" -exit-on-stdin-close")), logger.infos.toString());
            Thread.sleep(200);
            assertFalse(logger.infos.contains("[Tailscale] stdin-closed"));
            assertEquals(TailscaleState.RUNNING, manager.state());
        }
    }

    @Test
    void stripsUnvalidatedTailscaleEnvironmentButKeepsLogOptOut() {
        for (String name : List.of(
            "TS_AUTHKEY", "ts_control_url", "TSNET_FORCE_LOGIN", "TAILSCALE_USE_WIP_CODE", "SSLKEYLOGFILE"
        )) {
            assertTrue(TailscaleManager.isStrippedFromChild(name), name);
        }
        for (String name : List.of("PATH", "HTTPS_PROXY", "TSX", "TS_NO_LOGS_NO_SUPPORT")) {
            assertFalse(TailscaleManager.isStrippedFromChild(name), name);
        }
    }

    @Test
    void startAfterIntegrityFailureRunsAgain() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        RecordingLogger logger = new RecordingLogger();
        String script = """
            #!/bin/sh
            [ -e keep-running ] && exec cat
            exit 1
            """;
        try (TailscaleManager manager = scriptManager(script, logger, Map.of(), Duration.ofSeconds(2))) {
            manager.start();
            waitUntil(() -> manager.status().restartCount() >= 1, 3000);
            Files.writeString(tempDir.resolve(TailscaleConfigManager.RUNTIME_CONFIG_FILE_NAME), "{}");
            waitUntil(() -> manager.state() == TailscaleState.FAILED, 3000);

            Files.createFile(tempDir.resolve("keep-running"));
            manager.start();
            waitUntil(() -> manager.state() == TailscaleState.RUNNING, 3000);
            Thread.sleep(150);
            assertEquals(TailscaleState.RUNNING, manager.state());
            assertEquals(0, manager.status().restartCount());
        }
    }

    @Test
    void stopLetsHelperFinishItsCleanupBeforeSignallingIt() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        RecordingLogger logger = new RecordingLogger();
        String script = """
            #!/bin/sh
            trap 'touch got-term; exit 1' TERM
            echo "ready"
            cat
            echo "closing node" >&2
            sleep 1
            echo "cleanup complete"
            """;
        try (TailscaleManager manager = scriptManager(script, logger, Map.of(), Duration.ofSeconds(7))) {
            manager.start();
            waitUntil(() -> logger.infos.contains("[Tailscale] ready"), 3000);
            manager.stop();

            assertEquals(TailscaleState.STOPPED, manager.state());
            assertEquals(0, manager.status().lastExitCode());
            assertTrue(logger.infos.contains("[Tailscale] cleanup complete"), logger.infos.toString());
            assertTrue(logger.warns.contains("[Tailscale] closing node"), logger.warns.toString());
            assertFalse(logger.warns.toString().contains("escalating"), logger.warns.toString());
            assertFalse(Files.exists(tempDir.resolve("got-term")));
        }
        // tsnet's own cleanup may take 5 seconds.
        assertTrue(TailscaleManager.DEFAULT_GRACEFUL_SHUTDOWN_TIMEOUT.compareTo(Duration.ofSeconds(6)) >= 0);
    }

    @Test
    void stopSignalsHelperThatIgnoresStdinBeforeKillingIt() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        RecordingLogger logger = new RecordingLogger();
        String script = """
            #!/bin/sh
            trap 'touch got-term; exit 0' TERM
            echo "ready"
            while true; do sleep 0.05; done
            """;
        try (TailscaleManager manager = scriptManager(script, logger, Map.of(), Duration.ofSeconds(1))) {
            manager.start();
            waitUntil(() -> logger.infos.contains("[Tailscale] ready"), 3000);
            manager.stop();
            assertEquals(TailscaleState.STOPPED, manager.state());
            assertTrue(Files.exists(tempDir.resolve("got-term")));
            assertFalse(logger.warns.toString().contains("destroyForcibly()"), logger.warns.toString());
        }
    }

    @Test
    void watchdogRejectsStateFileReplacedByLinkBeforeRestart() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX symlinks");
        Path precious = Files.writeString(tempDir.resolve("precious"), "untouched");
        RecordingLogger logger = new RecordingLogger();
        String script = """
            #!/bin/sh
            [ -e state/tailscaled.log1.txt ] && echo "launched-with-link"
            ln -s ../precious state/tailscaled.log1.txt
            exit 1
            """;
        try (TailscaleManager manager = scriptManager(script, logger, Map.of(), Duration.ofSeconds(1))) {
            manager.start();
            waitUntil(() -> manager.state() == TailscaleState.FAILED, 3000);
            assertTrue(manager.status().detailMessage().contains("tailscaled.log1.txt"), manager.status().detailMessage());
            assertFalse(logger.infos.contains("[Tailscale] launched-with-link"));
        }
        assertEquals("untouched", Files.readString(precious));
    }

    @Test
    void redactsInteractiveLoginUrls() {
        assertEquals(
            "AuthURL is https://login.tailscale.com/[REDACTED]",
            TailscaleManager.redactLogLine("AuthURL is https://login.tailscale.com/a/s3cret", Set.of())
        );
        assertEquals(
            "go to: \"https://headscale.example.com:8443/[REDACTED]\" now",
            TailscaleManager.redactLogLine(
                "go to: \"https://headscale.example.com:8443/register/s3cret?x=1#y\" now", Set.of()
            )
        );
        assertEquals(
            "control server https://headscale.example.com",
            TailscaleManager.redactLogLine("control server https://headscale.example.com", Set.of())
        );
    }
}
