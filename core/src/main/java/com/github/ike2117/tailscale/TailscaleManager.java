package com.github.ike2117.tailscale;

import com.github.ike2117.tailscale.binary.BinaryExtractor;
import com.github.ike2117.tailscale.binary.HostPlatform;
import com.github.ike2117.tailscale.config.TailscaleConfigManager;
import com.github.ike2117.tailscale.platform.TailscalePlatform;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * Manages the full lifecycle of the userspace {@code tsbridge} ({@code tsnet}) subprocess:
 * binary extraction &amp; SHA-256 verification, config (outbound TCP and opt-in inbound TCP/UDP) &amp; env var resolution into a
 * private {@code 0600} JSON snapshot, confined private state directory verification, asynchronous
 * daemon stdout/stderr log forwarding with secret redaction, exponential-backoff watchdog restarts
 * (re-verifying binary, snapshot, and state dir before every launch), and confirmed graceful-to-forced
 * teardown.
 *
 * <p>Performs zero privileged operations (never invokes {@code tailscaled}, {@code ip},
 * {@code iptables}, or {@code /dev/net/tun}) and never blocks Minecraft main/region threads.
 */
public final class TailscaleManager implements AutoCloseable {
    public static final String ENV_TAILSCALE_BIN = "TAILSCALE_BIN";
    public static final String LOG_PREFIX = "[Tailscale] ";

    public static final List<Duration> DEFAULT_BACKOFF_SCHEDULE = List.of(
        Duration.ofSeconds(3),
        Duration.ofSeconds(6),
        Duration.ofSeconds(15)
    );
    public static final Duration DEFAULT_STABLE_RESET_DURATION = Duration.ofSeconds(60);
    /** Longer than the 5 seconds {@code tsnet} allows itself to flush logs and state when it closes. */
    public static final Duration DEFAULT_GRACEFUL_SHUTDOWN_TIMEOUT = Duration.ofSeconds(7);
    private static final Duration MAX_SIGTERM_TIMEOUT = Duration.ofSeconds(2);
    private static final Duration FORCIBLE_SHUTDOWN_TIMEOUT = Duration.ofSeconds(2);

    /** Matches Tailscale auth keys, OAuth client secrets, and API keys (e.g. {@code tskey-auth-...}). */
    private static final Pattern TSKEY_TOKEN = Pattern.compile("tskey-[A-Za-z0-9_-]+");

    /**
     * Matches the part of a URL after its host. Interactive login URLs are credentials, and their paths differ between
     * control servers.
     */
    private static final Pattern URL_PATH = Pattern.compile("(?i)\\b(https?://[^\\s/?#\"'<>]+)[/?#][^\\s\"'<>]+");

    /** Matches sensitive key assignments echoed in logs or config parse failures. */
    private static final Pattern SENSITIVE_ASSIGNMENT = Pattern.compile(
        "(?is)\\b(AuthKey|TS_AUTHKEY|auth_key)[\\s\\p{Z}\"'`]*[:=].*"
    );

    /** Matches JSON/config parser errors that might echo quoted values. */
    private static final Pattern QUOTED_ECHO = Pattern.compile(
        "(?is)\\b(parsing|unmarshal|invalid character|unknown field)[\\s(]*\".*"
    );

    private final TailscalePlatform platform;
    private final BinaryExtractor binaryExtractor;
    private final TailscaleConfigManager configManager;
    private final HostPlatform explicitHostPlatform;
    private final Map<String, String> env;
    private final List<Duration> backoffSchedule;
    private final Duration stableResetDuration;
    private final Duration gracefulShutdownTimeout;
    private final Predicate<Process> forcibleTerminator;

    /**
     * One supervised run between {@code start()} and {@code stop()}. Each run owns its stop flag,
     * process handle, snapshot checksum, state directory, and redaction set so a watchdog that outlives
     * its run can neither revive itself nor touch the state of a newer one.
     */
    private static final class Session {
        boolean stopRequested;
        Process process;
        long startedNanos;
        Thread watchdog;
        boolean temporaryConfig;
        Path snapshotPath;
        Path stateDir;
        String snapshotSha256;
        Set<String> redactSecrets = Set.of();
    }

    /** Guards {@link #session}, its fields and {@link #state}; never held while blocking. */
    private final Object stateLock = new Object();
    private final AtomicInteger restartCount = new AtomicInteger(0);

    private Session session;
    private Thread shutdownHook;
    private volatile TailscaleState state = TailscaleState.STOPPED;
    private volatile boolean closed;
    private volatile Path activeBinaryPath;
    private volatile Path activeConfigPath;
    private volatile Integer lastExitCode;
    private volatile String detailMessage;

    public TailscaleManager(TailscalePlatform platform) {
        this(
            platform,
            new BinaryExtractor(),
            new TailscaleConfigManager(),
            null,
            System.getenv(),
            DEFAULT_BACKOFF_SCHEDULE,
            DEFAULT_STABLE_RESET_DURATION,
            DEFAULT_GRACEFUL_SHUTDOWN_TIMEOUT
        );
    }

    public TailscaleManager(
        TailscalePlatform platform,
        BinaryExtractor binaryExtractor,
        TailscaleConfigManager configManager,
        HostPlatform explicitHostPlatform,
        Map<String, String> env,
        List<Duration> backoffSchedule,
        Duration stableResetDuration,
        Duration gracefulShutdownTimeout
    ) {
        this(
            platform,
            binaryExtractor,
            configManager,
            explicitHostPlatform,
            env,
            backoffSchedule,
            stableResetDuration,
            gracefulShutdownTimeout,
            TailscaleManager::defaultForcibleTerminate
        );
    }

    /** Package-private constructor allowing deterministic tests of failed forcible termination. */
    TailscaleManager(
        TailscalePlatform platform,
        BinaryExtractor binaryExtractor,
        TailscaleConfigManager configManager,
        HostPlatform explicitHostPlatform,
        Map<String, String> env,
        List<Duration> backoffSchedule,
        Duration stableResetDuration,
        Duration gracefulShutdownTimeout,
        Predicate<Process> forcibleTerminator
    ) {
        this.platform = Objects.requireNonNull(platform, "platform");
        this.binaryExtractor = Objects.requireNonNull(binaryExtractor, "binaryExtractor");
        this.configManager = Objects.requireNonNull(configManager, "configManager");
        this.explicitHostPlatform = explicitHostPlatform;
        this.env = Objects.requireNonNull(env, "env");
        if (backoffSchedule == null || backoffSchedule.isEmpty()) {
            throw new IllegalArgumentException("backoffSchedule must not be empty");
        }
        this.backoffSchedule = List.copyOf(backoffSchedule);
        this.stableResetDuration = Objects.requireNonNull(stableResetDuration, "stableResetDuration");
        this.gracefulShutdownTimeout = Objects.requireNonNull(gracefulShutdownTimeout, "gracefulShutdownTimeout");
        this.forcibleTerminator = Objects.requireNonNull(forcibleTerminator, "forcibleTerminator");
    }

    public TailscaleState state() {
        return state;
    }

    public TailscaleStatus status() {
        synchronized (stateLock) {
            long pid = -1L;
            long uptimeSeconds = 0L;
            if (session != null && session.process != null && session.process.isAlive()) {
                pid = session.process.pid();
                uptimeSeconds = TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - session.startedNanos);
            }
            return new TailscaleStatus(
                state,
                pid,
                restartCount.get(),
                uptimeSeconds,
                activeBinaryPath,
                activeConfigPath,
                lastExitCode,
                detailMessage
            );
        }
    }

    /**
     * Prepares configuration, verifies/extracts the {@code tsbridge} binary, and launches the daemon watchdog.
     *
     * <p>Never throws unchecked crashes into the Minecraft server lifecycle for configuration or extraction errors;
     * instead logs clear diagnostics and halts in {@link TailscaleState#UNCONFIGURED} or {@link TailscaleState#FAILED}.
     */
    public synchronized void start() {
        synchronized (stateLock) {
            if (closed
                || state == TailscaleState.STARTING
                || state == TailscaleState.RUNNING
                || state == TailscaleState.RESTARTING) {
                return;
            }
            if (session != null && session.process != null && session.process.isAlive()) {
                detailMessage = "Previous tsbridge subprocess (pid=" + session.process.pid()
                    + ") is still alive; refusing to start an overlapping process";
                state = TailscaleState.FAILED;
                platform.logger().error(detailMessage, null);
                return;
            }
        }
        if (!registerShutdownHook()) {
            return; // JVM is already shutting down; a process started now would be orphaned.
        }

        synchronized (stateLock) {
            session = null; // A failed run's exiting watchdog must not overwrite the new run's state.
            restartCount.set(0);
            lastExitCode = null;
            detailMessage = null;
            activeBinaryPath = null;
            activeConfigPath = null;
            state = TailscaleState.STARTING;
        }

        Path configDir = platform.configDirectory();
        try {
            launch(configDir);
        } catch (IOException | RuntimeException e) {
            TailscaleConfigManager.cleanupRuntimeConfig(configDir);
            activeBinaryPath = null;
            activeConfigPath = null;
            detailMessage = e.getMessage() != null ? e.getMessage() : e.toString();
            state = TailscaleState.FAILED;
            platform.logger().error("Cannot start tsbridge: " + detailMessage, e);
        }
    }

    private void launch(Path configDir) throws IOException {
        Path configFile = configDir.resolve(TailscaleConfigManager.CONFIG_FILE_NAME).toAbsolutePath();
        TailscaleConfigManager.ResolutionResult config = configManager.prepareConfig(configDir);
        activeConfigPath = config.effectiveConfigPath();

        if (config.createdDefaultFile()) {
            platform.logger().info("Generated default Tailscale configuration at " + configFile);
        }
        for (String warning : config.warnings()) {
            platform.logger().warn(warning);
        }
        if (!config.configured()) {
            activeBinaryPath = null;
            detailMessage = config.unconfiguredReason();
            state = TailscaleState.UNCONFIGURED;
            platform.logger().warn(
                "Tailscale tunnel halted (not configured): " + detailMessage + ". Edit " + configFile
                    + " or set TS_AUTHKEY (and optional TS_HOSTNAME / TS_CONTROL_URL / TS_BIND_ADDRESS / TS_TARGET) "
                    + "environment variables."
            );
            return;
        }

        Path binaryPath = resolveAndVerifyBinary(configDir, true);
        activeBinaryPath = binaryPath;

        Session run = new Session();
        run.temporaryConfig = config.temporaryRuntimeFile();
        run.snapshotPath = config.effectiveConfigPath();
        run.stateDir = config.stateDirectory();
        run.snapshotSha256 = config.snapshotSha256();
        run.redactSecrets = config.redactSecrets();
        run.watchdog = new Thread(
            () -> supervise(run, configDir),
            "tailscale-watchdog-" + platform.platformName()
        );
        run.watchdog.setDaemon(true);
        synchronized (stateLock) {
            session = run;
        }
        run.watchdog.start();
    }

    /**
     * Stops the subprocess and reloads configuration from disk/environment.
     */
    public synchronized void reload() {
        stop();
        synchronized (stateLock) {
            if (session != null && session.process != null && session.process.isAlive()) {
                return; // Previous child is still alive; refuse to overlap.
            }
        }
        start();
    }

    /**
     * Asks {@code tsbridge} to exit by closing its stdin and waits up to the graceful shutdown timeout, escalating to
     * {@code destroy()} and then {@code destroyForcibly()} if it does not exit in time, confirms child exit, and cleans
     * up the runtime configuration snapshot.
     *
     * <p>If the child process remains alive even after forcible termination, leaves the session attached,
     * sets state to {@link TailscaleState#FAILED}, and refuses overlapping launches until it exits.
     */
    public synchronized void stop() {
        Session run;
        Process process = null;
        synchronized (stateLock) {
            run = session;
            if (run != null) {
                run.stopRequested = true;
                process = run.process;
                state = TailscaleState.STOPPING;
            }
        }

        if (run != null) {
            if (process != null) {
                boolean terminated = terminateProcess(process);
                if (!terminated || process.isAlive()) {
                    long pid = process.pid();
                    String msg = "tsbridge subprocess (pid=" + pid
                        + ") remained alive after destroyForcibly(); refusing to mark STOPPED";
                    platform.logger().error(msg, null);
                    synchronized (stateLock) {
                        detailMessage = msg;
                        state = TailscaleState.FAILED;
                    }
                    return;
                }
            } else if (run.watchdog != null) {
                run.watchdog.interrupt(); // sleeping between restarts
            }
            if (run.watchdog != null) {
                joinQuietly(run.watchdog, gracefulShutdownTimeout.toMillis() + 2500L);
            }
            if (run.temporaryConfig) {
                TailscaleConfigManager.cleanupRuntimeConfig(platform.configDirectory());
            }
        }

        synchronized (stateLock) {
            session = null;
            detailMessage = null;
            state = TailscaleState.STOPPED;
        }
    }

    /**
     * Stops the subprocess for good: any later {@code start()}, including one already queued, is ignored.
     */
    @Override
    public void close() {
        closed = true;
        synchronized (this) {
            stop();
            if (shutdownHook != null) {
                try {
                    Runtime.getRuntime().removeShutdownHook(shutdownHook);
                } catch (IllegalStateException ignored) {
                    // JVM is already shutting down.
                }
                shutdownHook = null;
            }
        }
    }

    private Path resolveAndVerifyBinary(Path configDir, boolean logCached) throws IOException {
        String customBin = env.get(ENV_TAILSCALE_BIN);
        if (customBin != null && !customBin.isBlank()) {
            Path override = Path.of(customBin.trim());
            if (Files.isSymbolicLink(override)) {
                throw new IOException(
                    ENV_TAILSCALE_BIN + " must not be a symbolic link; set it to the real path of the binary: "
                        + override.toAbsolutePath()
                );
            }
            if (!Files.isRegularFile(override, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException(
                    ENV_TAILSCALE_BIN + " points to missing file: " + override.toAbsolutePath()
                );
            }
            HostPlatform host = (explicitHostPlatform != null) ? explicitHostPlatform : detectHostOrNull();
            if ((host == null || host.isPosix()) && !Files.isExecutable(override)) {
                throw new IOException(
                    ENV_TAILSCALE_BIN + " is not executable: " + override.toAbsolutePath()
                );
            }
            if (logCached) {
                platform.logger().info("Using external tsbridge binary from " + ENV_TAILSCALE_BIN + ": " + override);
            }
            return override;
        }

        HostPlatform host = (explicitHostPlatform != null) ? explicitHostPlatform : HostPlatform.detect();
        BinaryExtractor.ExtractionResult extraction = binaryExtractor.extractIfNeeded(configDir, host);
        if (extraction.extracted()) {
            platform.logger().info(
                "Extracted tsbridge (" + host.id() + ", sha256=" + extraction.sha256Hex().substring(0, 12)
                    + "...) to " + extraction.binaryPath().toAbsolutePath()
            );
        } else if (logCached) {
            platform.logger().info(
                "Verified cached tsbridge (" + host.id() + ", sha256=" + extraction.sha256Hex().substring(0, 12)
                    + "...) at " + extraction.binaryPath().toAbsolutePath()
            );
        }
        return extraction.binaryPath();
    }

    private static HostPlatform detectHostOrNull() {
        try {
            return HostPlatform.detect();
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static void verifySnapshotAndStateIntegrity(Path configDir, Session run) throws IOException {
        Path snapshot = run.snapshotPath;
        if (snapshot == null || Files.isSymbolicLink(snapshot)
            || !Files.isRegularFile(snapshot, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Runtime tsbridge configuration snapshot is missing or invalid");
        }
        if (run.snapshotSha256 != null) {
            String currentSha = BinaryExtractor.sha256(snapshot);
            if (!run.snapshotSha256.equalsIgnoreCase(currentSha)) {
                throw new IOException("Runtime tsbridge configuration snapshot was modified unexpectedly");
            }
        }
        if (run.stateDir != null) {
            TailscaleConfigManager.verifyConfinedStateDir(configDir, run.stateDir);
        }
    }

    private void supervise(Session run, Path configDir) {
        try {
            runWatchdogLoop(run, configDir);
        } catch (RuntimeException e) {
            platform.logger().error("tsbridge watchdog failed", e);
        } finally {
            Process leftover;
            synchronized (stateLock) {
                leftover = run.process;
                if (session == run && !run.stopRequested && state != TailscaleState.FAILED) {
                    // Interrupted or crashed without stop(): do not keep reporting a live tunnel.
                    detailMessage = "Watchdog terminated unexpectedly";
                    state = TailscaleState.FAILED;
                }
            }
            if (leftover != null && leftover.isAlive()) {
                forcibleTerminator.test(leftover);
            }
        }
    }

    private void runWatchdogLoop(Session run, Path configDir) {
        int backoffIndex = 0;

        while (true) {
            Path verifiedBinary;
            try {
                // Re-verify snapshot, confined state dir, and binary before every launch/restart.
                verifySnapshotAndStateIntegrity(configDir, run);
                verifiedBinary = resolveAndVerifyBinary(configDir, false);
                activeBinaryPath = verifiedBinary;
            } catch (IOException | RuntimeException e) {
                String msg = "Pre-launch integrity check failed: " + e.getMessage();
                synchronized (stateLock) {
                    if (run.stopRequested) {
                        return; // stop() interrupted the check; nothing is wrong with the files.
                    }
                    if (session == run) {
                        detailMessage = msg;
                        state = TailscaleState.FAILED;
                    }
                }
                platform.logger().error(msg, e);
                return;
            }

            ProcessBuilder builder = new ProcessBuilder(
                verifiedBinary.toAbsolutePath().toString(),
                "-config",
                run.snapshotPath.toAbsolutePath().toString(),
                // The JVM holds the stdin pipe open, so the helper also exits if the JVM is killed.
                "-exit-on-stdin-close"
            ).directory(configDir.toFile());
            builder.environment().keySet().removeIf(TailscaleManager::isStrippedFromChild);

            Process proc = null;
            IOException launchFailure = null;
            synchronized (stateLock) {
                if (run.stopRequested) {
                    return;
                }
                // Spawned under the lock so stop() either prevents the launch or sees the process.
                try {
                    proc = builder.start();
                    run.process = proc;
                    run.startedNanos = System.nanoTime();
                    detailMessage = null;
                    state = TailscaleState.RUNNING;
                } catch (IOException e) {
                    launchFailure = e;
                }
            }
            if (launchFailure != null) {
                platform.logger().error("Failed to launch tsbridge: " + launchFailure.getMessage(), launchFailure);
            }

            int exitCode = -1;
            if (proc != null) {
                platform.logger().info(
                    "Started tsbridge subprocess (pid=" + proc.pid() + ", platform=" + platform.platformName() + ")"
                );
                Thread stdoutPipe = startLogPipe(
                    proc.getInputStream(), "tailscale-stdout-", run.redactSecrets, platform.logger()::info
                );
                Thread stderrPipe = startLogPipe(
                    proc.getErrorStream(), "tailscale-stderr-", run.redactSecrets, this::logStderr
                );
                try {
                    exitCode = proc.waitFor();
                } catch (InterruptedException e) {
                    return; // supervise() disposes of the process if it is still alive.
                }
                joinQuietly(stdoutPipe, 500L);
                joinQuietly(stderrPipe, 500L);

                boolean stopping;
                synchronized (stateLock) {
                    run.process = null;
                    stopping = run.stopRequested;
                    if (session == run) {
                        lastExitCode = exitCode;
                    }
                }
                if (stopping) {
                    platform.logger().info("tsbridge subprocess stopped (exitCode=" + exitCode + ")");
                    return;
                }
                if (System.nanoTime() - run.startedNanos >= stableResetDuration.toNanos()) {
                    backoffIndex = 0;
                }
            }

            if (!sleepBackoff(run, backoffIndex, exitCode)) {
                return;
            }
            backoffIndex = Math.min(backoffIndex + 1, backoffSchedule.size() - 1);
        }
    }

    /**
     * Whether an environment variable is withheld from the helper, so tsnet cannot consume unvalidated settings
     * (e.g. {@code TS_CONTROL_URL}, {@code TS_AUTH_KEY}, {@code TSNET_FORCE_LOGIN}) or write TLS session keys to
     * disk. Tailscale's log upload opt-out is kept: dropping it would silently re-enable uploads.
     */
    static boolean isStrippedFromChild(String name) {
        String upper = name.toUpperCase(Locale.ROOT);
        if (upper.equals("TS_NO_LOGS_NO_SUPPORT")) {
            return false;
        }
        return upper.startsWith("TS_")
            || upper.startsWith("TSNET_")
            || upper.startsWith("TAILSCALE_")
            || upper.equals("SSLKEYLOGFILE");
    }

    private boolean sleepBackoff(Session run, int backoffIndex, int exitCode) {
        Duration delay = backoffSchedule.get(backoffIndex);
        int attempt;
        synchronized (stateLock) {
            if (run.stopRequested) {
                return false;
            }
            attempt = restartCount.incrementAndGet();
            detailMessage = "Last exit code " + exitCode + "; restarting after " + delay.toMillis() + "ms";
            state = TailscaleState.RESTARTING;
        }
        platform.logger().warn(
            "tsbridge exited unexpectedly (exitCode=" + exitCode + "); restarting in "
                + formatDuration(delay) + " (restart #" + attempt + ")"
        );
        try {
            Thread.sleep(Math.max(1L, delay.toMillis()));
            return true;
        } catch (InterruptedException e) {
            return false;
        }
    }

    /** tsbridge routes verbose tsnet internal logs to stderr prefixed with {@code DEBUG: }. */
    private void logStderr(String line) {
        if (line.startsWith(LOG_PREFIX + "DEBUG: ")) {
            platform.logger().info(line);
        } else {
            platform.logger().warn(line);
        }
    }

    /**
     * Closes the helper's stdin, which it treats as a request to shut down, then escalates to {@code destroy()} and
     * {@code destroyForcibly()} and confirms termination. Returns {@code true} iff the process is confirmed no longer
     * alive.
     *
     * <p>{@code destroy()} is not used first because it kills the helper outright on Windows and closes the output
     * pipes on POSIX, losing the helper's shutdown messages.
     */
    private boolean terminateProcess(Process proc) {
        if (!proc.isAlive()) {
            return true;
        }
        platform.logger().info("Stopping tsbridge subprocess (pid=" + proc.pid() + ")...");
        try {
            proc.getOutputStream().close();
        } catch (IOException ignored) {
            // The helper already closed its end.
        }
        try {
            if (exitsWithin(proc, gracefulShutdownTimeout)) {
                return true;
            }
            platform.logger().warn(
                "tsbridge (pid=" + proc.pid() + ") did not exit within "
                    + formatDuration(gracefulShutdownTimeout) + "; escalating to destroy()"
            );
            proc.destroy();
            Duration sigtermTimeout = gracefulShutdownTimeout.compareTo(MAX_SIGTERM_TIMEOUT) < 0
                ? gracefulShutdownTimeout
                : MAX_SIGTERM_TIMEOUT;
            if (exitsWithin(proc, sigtermTimeout)) {
                return true;
            }
            platform.logger().warn(
                "tsbridge (pid=" + proc.pid() + ") ignored destroy(); escalating to destroyForcibly()"
            );
            return forcibleTerminator.test(proc);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return forcibleTerminator.test(proc);
        }
    }

    private static boolean exitsWithin(Process proc, Duration timeout) throws InterruptedException {
        return proc.waitFor(Math.max(1L, timeout.toMillis()), TimeUnit.MILLISECONDS) && !proc.isAlive();
    }

    private static boolean defaultForcibleTerminate(Process proc) {
        proc.destroyForcibly();
        try {
            boolean exited = proc.waitFor(FORCIBLE_SHUTDOWN_TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
            return exited && !proc.isAlive();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return !proc.isAlive();
        }
    }

    private Thread startLogPipe(
        InputStream stream,
        String threadPrefix,
        Set<String> redactSecrets,
        Consumer<String> sink
    ) {
        Thread thread = new Thread(() -> {
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (!line.isEmpty()) {
                        sink.accept(LOG_PREFIX + redactLogLine(line, redactSecrets));
                    }
                }
            } catch (IOException ignored) {
                // Stream closed during process shutdown.
            }
        }, threadPrefix + platform.platformName());
        thread.setDaemon(true);
        thread.start();
        return thread;
    }

    static String redactLogLine(String line, Set<String> knownSecrets) {
        String sanitized = line;
        if (knownSecrets != null) {
            for (String secret : knownSecrets) {
                if (secret != null && !secret.isEmpty() && sanitized.contains(secret)) {
                    sanitized = sanitized.replace(secret, "[REDACTED]");
                }
            }
        }
        sanitized = TSKEY_TOKEN.matcher(sanitized).replaceAll("[REDACTED]");
        sanitized = URL_PATH.matcher(sanitized).replaceAll("$1/[REDACTED]");
        sanitized = SENSITIVE_ASSIGNMENT.matcher(sanitized).replaceAll("$1 = [REDACTED]");
        sanitized = QUOTED_ECHO.matcher(sanitized).replaceFirst("$1 [REDACTED]");
        return sanitized;
    }

    private static void joinQuietly(Thread thread, long millis) {
        try {
            thread.join(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static String formatDuration(Duration duration) {
        long ms = duration.toMillis();
        if (ms >= 1000L && ms % 1000L == 0L) {
            return (ms / 1000L) + "s";
        }
        return ms + "ms";
    }

    private boolean registerShutdownHook() {
        if (shutdownHook != null) {
            return true;
        }
        Thread hook = new Thread(this::close, "tailscale-shutdown-" + platform.platformName());
        try {
            Runtime.getRuntime().addShutdownHook(hook);
        } catch (IllegalStateException e) {
            return false;
        }
        shutdownHook = hook;
        return true;
    }
}
