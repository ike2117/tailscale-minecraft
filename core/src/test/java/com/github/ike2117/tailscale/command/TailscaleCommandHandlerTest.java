package com.github.ike2117.tailscale.command;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.ike2117.tailscale.TailscaleManager;
import com.github.ike2117.tailscale.TailscaleState;
import com.github.ike2117.tailscale.binary.BinaryExtractor;
import com.github.ike2117.tailscale.binary.HostPlatform;
import com.github.ike2117.tailscale.config.TailscaleConfigManager;
import com.github.ike2117.tailscale.platform.TailscaleLogger;
import com.github.ike2117.tailscale.platform.TailscalePlatform;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class TailscaleCommandHandlerTest {
    private static final String SECRET_KEY = "tskey-auth-kNEVERLOGTHIS-secretAuthKeyValue123";
    private static final String VALID_CONF = """
        [Tailscale]
        AuthKey = %s
        Hostname = cmd-test-node

        [TCPForward]
        BindAddress = 127.0.0.1:25566
        Target = 100.64.0.10:25565
        """.formatted(SECRET_KEY);

    @TempDir
    Path tempDir;

    private TailscalePlatform platform(Path dir) {
        return new TailscalePlatform() {
            @Override
            public String platformName() {
                return "test-cmd";
            }

            @Override
            public Path configDirectory() {
                return dir;
            }

            @Override
            public TailscaleLogger logger() {
                return new TailscaleLogger() {
                    @Override
                    public void info(String message) {}

                    @Override
                    public void warn(String message) {}

                    @Override
                    public void error(String message, Throwable throwable) {}
                };
            }
        };
    }

    @Test
    void tabCompletionAndUsage() {
        TailscalePlatform p = platform(tempDir);
        try (TailscaleManager manager = new TailscaleManager(
            p,
            new BinaryExtractor(r -> null),
            new TailscaleConfigManager(Map.of()),
            HostPlatform.LINUX_AMD64,
            Map.of(),
            List.of(Duration.ofMillis(50)),
            Duration.ofSeconds(10),
            Duration.ofSeconds(1)
        )) {
            TailscaleCommandHandler handler = new TailscaleCommandHandler(p, manager, Runnable::run);

            assertEquals(List.of("start", "stop", "restart", "status", "reload"), handler.tabComplete(new String[0]));
            assertEquals(List.of("start", "stop", "status"), handler.tabComplete(new String[] { "st" }));
            assertEquals(List.of("restart", "reload"), handler.tabComplete(new String[] { "re" }));
            assertEquals(List.of(), handler.tabComplete(new String[] { "status", "extra" }));

            List<String> replies = new ArrayList<>();
            handler.execute(new String[] { "unknown" }, replies::add);
            assertEquals(List.of(TailscaleCommandHandler.USAGE), replies);
        }
    }

    @Test
    void placeholderConfigRejectedGracefullyOnStartAndReload() {
        TailscalePlatform p = platform(tempDir);
        try (TailscaleManager manager = new TailscaleManager(
            p,
            new BinaryExtractor(r -> null),
            new TailscaleConfigManager(Map.of()),
            HostPlatform.LINUX_AMD64,
            Map.of(),
            List.of(Duration.ofMillis(50)),
            Duration.ofSeconds(10),
            Duration.ofSeconds(1)
        )) {
            TailscaleCommandHandler handler = new TailscaleCommandHandler(p, manager, Runnable::run);

            List<String> startReplies = new ArrayList<>();
            handler.execute(new String[] { "start" }, startReplies::add);
            assertEquals(TailscaleState.UNCONFIGURED, manager.state());
            assertTrue(startReplies.stream().anyMatch(m -> m.contains("configuration incomplete")));

            List<String> reloadReplies = new ArrayList<>();
            handler.execute(new String[] { "reload" }, reloadReplies::add);
            assertEquals(TailscaleState.UNCONFIGURED, manager.state());
            assertTrue(reloadReplies.stream().anyMatch(m -> m.contains("halted gracefully")));
        }
    }

    @Test
    void fullCommandLifecycleStartStatusRestartReloadStopAndThrowingReplyIsolation() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        Path confFile = tempDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME);
        Files.writeString(confFile, VALID_CONF, StandardCharsets.UTF_8);

        byte[] fakeBinary = """
            #!/bin/sh
            echo "ready"
            exec sleep 30
            """.getBytes(StandardCharsets.UTF_8);

        TailscalePlatform p = platform(tempDir);
        try (TailscaleManager manager = new TailscaleManager(
            p,
            new BinaryExtractor(r -> r.endsWith(".sha256") ? null : new ByteArrayInputStream(fakeBinary)),
            new TailscaleConfigManager(Map.of()),
            HostPlatform.detect(),
            Map.of(),
            List.of(Duration.ofMillis(50)),
            Duration.ofSeconds(10),
            Duration.ofSeconds(2)
        )) {
            TailscaleCommandHandler handler = new TailscaleCommandHandler(p, manager, Runnable::run);

            handler.execute(new String[] { "start" }, msg -> {
                throw new RuntimeException("disconnected player");
            });
            waitUntil(() -> manager.state() == TailscaleState.RUNNING, 3000);
            long firstPid = manager.status().pid();
            assertTrue(firstPid > 0);

            List<String> replies = new ArrayList<>();
            handler.execute(new String[] { "status" }, replies::add);
            assertEquals(1, replies.size());
            String statusLine = replies.get(0);
            assertTrue(statusLine.contains("state=RUNNING"));
            assertTrue(statusLine.contains("tailnet connectivity not verified"));
            assertTrue(statusLine.contains("pid=" + firstPid));
            assertTrue(statusLine.contains("binary="));
            assertTrue(statusLine.contains("config="));
            assertFalse(statusLine.contains(SECRET_KEY));

            replies.clear();
            handler.execute(new String[] { "start" }, replies::add);
            assertTrue(replies.get(0).contains("already active"));

            replies.clear();
            handler.execute(new String[] { "restart" }, replies::add);
            waitUntil(() -> manager.state() == TailscaleState.RUNNING && manager.status().pid() != firstPid, 3000);
            long secondPid = manager.status().pid();
            assertTrue(secondPid > 0);
            assertNotEquals(firstPid, secondPid);

            Files.writeString(confFile, TailscaleConfigManager.defaultTemplate(), StandardCharsets.UTF_8);
            replies.clear();
            handler.execute(new String[] { "reload" }, replies::add);
            assertEquals(TailscaleState.UNCONFIGURED, manager.state());
            assertTrue(replies.stream().anyMatch(m -> m.contains("halted gracefully")));

            Files.writeString(confFile, VALID_CONF, StandardCharsets.UTF_8);
            replies.clear();
            handler.execute(new String[] { "reload" }, replies::add);
            waitUntil(() -> manager.state() == TailscaleState.RUNNING, 3000);

            handler.execute(new String[] { "stop" }, msg -> {
                throw new RuntimeException("disconnected player");
            });
            assertEquals(TailscaleState.STOPPED, manager.state());

            replies.clear();
            handler.execute(new String[] { "stop" }, replies::add);
            assertTrue(replies.get(0).contains("already stopped"));
        }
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
}
