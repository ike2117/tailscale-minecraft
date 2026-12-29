package com.github.ike2117.tailscale.command;

import com.github.ike2117.tailscale.TailscaleManager;
import com.github.ike2117.tailscale.TailscaleState;
import com.github.ike2117.tailscale.TailscaleStatus;
import com.github.ike2117.tailscale.platform.TailscaleBootstrapSupport;
import com.github.ike2117.tailscale.platform.TailscalePlatform;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Consumer;

/**
 * Platform-agnostic admin command handler shared across Bukkit/Spigot/Paper/Purpur/Folia,
 * Fabric/Quilt, Forge, NeoForge, and Velocity.
 *
 * <p>Supports {@code start}, {@code stop}, {@code restart}, {@code status}, and {@code reload}.
 * All blocking lifecycle operations run asynchronously on a daemon executor, and reply callbacks are
 * isolated with {@code try/catch} so a failing sender never aborts lifecycle execution. Never outputs
 * auth keys or secrets.
 */
public final class TailscaleCommandHandler implements AutoCloseable {
    public static final List<String> SUBCOMMANDS = List.of("start", "stop", "restart", "status", "reload");
    public static final String USAGE = "Usage: /tailscale <start|stop|restart|status|reload>";

    private final TailscalePlatform platform;
    private final TailscaleManager manager;
    private final Executor executor;
    private final boolean ownsExecutor;

    public TailscaleCommandHandler(TailscalePlatform platform, TailscaleBootstrapSupport support) {
        this(platform, support.manager());
    }

    public TailscaleCommandHandler(TailscalePlatform platform, TailscaleManager manager) {
        this.platform = Objects.requireNonNull(platform, "platform");
        this.manager = Objects.requireNonNull(manager, "manager");
        this.executor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "tailscale-cmd-" + platform.platformName());
            t.setDaemon(true);
            return t;
        });
        this.ownsExecutor = true;
    }

    public TailscaleCommandHandler(TailscalePlatform platform, TailscaleManager manager, Executor executor) {
        this.platform = Objects.requireNonNull(platform, "platform");
        this.manager = Objects.requireNonNull(manager, "manager");
        this.executor = Objects.requireNonNull(executor, "executor");
        this.ownsExecutor = false;
    }

    /**
     * Starts the tunnel on the command executor, so server boot never waits for binary hashing or extraction.
     */
    public void startAsync() {
        try {
            executor.execute(manager::start);
        } catch (RejectedExecutionException ignored) {
            // Shutting down before startup task ran.
        }
    }

    /**
     * Executes a {@code /tailscale} (or {@code /ts}) command invocation.
     */
    public void execute(String[] args, Consumer<String> reply) {
        Objects.requireNonNull(reply, "reply");
        String sub = (args == null || args.length == 0 || args[0] == null || args[0].isBlank())
            ? "status"
            : args[0].trim().toLowerCase(Locale.ROOT);

        switch (sub) {
            case "status" -> safeReply(reply, formatDetailedStatus(manager.status()));
            case "start" -> handleStart(reply);
            case "stop" -> handleStop(reply);
            case "restart" -> handleRestart(reply);
            case "reload" -> handleReload(reply);
            default -> safeReply(reply, USAGE);
        }
    }

    /**
     * Computes tab completions for the first argument of {@code /tailscale <subcommand>}.
     */
    public List<String> tabComplete(String[] args) {
        if (args == null || args.length == 0) {
            return SUBCOMMANDS;
        }
        if (args.length == 1) {
            String prefix = args[0] == null ? "" : args[0].trim().toLowerCase(Locale.ROOT);
            return SUBCOMMANDS.stream()
                .filter(cmd -> cmd.startsWith(prefix))
                .toList();
        }
        return List.of();
    }

    public String formatDetailedStatus(TailscaleStatus s) {
        StringBuilder sb = new StringBuilder();
        sb.append("Tailscale [").append(platform.platformName()).append("] ")
            .append("state=").append(s.state());
        if (s.state() == TailscaleState.RUNNING) {
            sb.append(" (tsbridge process running; tailnet connectivity not verified)");
        }
        if (s.pid() > 0) {
            sb.append(", pid=").append(s.pid())
                .append(", uptime=").append(s.uptimeSeconds()).append('s');
        }
        sb.append(", restarts=").append(s.restartCount());
        if (s.binaryPath() != null) {
            sb.append(", binary=").append(s.binaryPath());
        }
        if (s.configPath() != null) {
            sb.append(", config=").append(s.configPath());
        }
        if (s.lastExitCode() != null) {
            sb.append(", lastExit=").append(s.lastExitCode());
        }
        if (s.detailMessage() != null && !s.detailMessage().isBlank()) {
            sb.append(", detail=").append(s.detailMessage());
        }
        return sb.toString();
    }

    private void safeReply(Consumer<String> reply, String message) {
        try {
            reply.accept(message);
        } catch (Throwable t) {
            platform.logger().warn("Failed to deliver command reply: " + t.getClass().getSimpleName());
        }
    }

    private void submit(Consumer<String> reply, Runnable operation) {
        try {
            executor.execute(operation);
        } catch (RejectedExecutionException e) {
            safeReply(reply, "Tailscale is shutting down.");
        }
    }

    // The current state is inspected on the executor so that it reflects commands queued before this one.
    private void handleStart(Consumer<String> reply) {
        submit(reply, () -> {
            TailscaleStatus before = manager.status();
            if (before.state() == TailscaleState.RUNNING
                || before.state() == TailscaleState.STARTING
                || before.state() == TailscaleState.RESTARTING) {
                safeReply(reply, "Tailscale (tsbridge) is already active: " + formatDetailedStatus(before));
                return;
            }
            safeReply(reply, "Starting Tailscale (tsbridge)...");
            manager.start();
            TailscaleStatus after = manager.status();
            if (after.state() == TailscaleState.UNCONFIGURED) {
                safeReply(reply, "Tailscale not started (configuration incomplete): " + after.detailMessage());
            } else if (after.state() == TailscaleState.FAILED) {
                safeReply(reply, "Tailscale failed to start: " + after.detailMessage());
            } else {
                safeReply(reply, "Tailscale start initiated: " + formatDetailedStatus(after));
            }
        });
    }

    private void handleStop(Consumer<String> reply) {
        submit(reply, () -> {
            if (manager.state() == TailscaleState.STOPPED) {
                safeReply(reply, "Tailscale (tsbridge) is already stopped.");
                return;
            }
            safeReply(reply, "Stopping Tailscale (tsbridge)...");
            manager.stop();
            TailscaleStatus after = manager.status();
            if (after.state() == TailscaleState.FAILED) {
                safeReply(reply, "Tailscale stop failed: " + formatDetailedStatus(after));
            } else {
                safeReply(reply, "Tailscale (tsbridge) stopped cleanly. " + formatDetailedStatus(after));
            }
        });
    }

    private void handleRestart(Consumer<String> reply) {
        safeReply(reply, "Restarting Tailscale (tsbridge)...");
        submit(reply, () -> {
            manager.reload();
            TailscaleStatus after = manager.status();
            if (after.state() == TailscaleState.UNCONFIGURED) {
                safeReply(reply, "Tailscale stopped; not restarted (configuration incomplete): " + after.detailMessage());
            } else if (after.state() == TailscaleState.FAILED) {
                safeReply(reply, "Tailscale restart failed: " + after.detailMessage());
            } else {
                safeReply(reply, "Tailscale restarted: " + formatDetailedStatus(after));
            }
        });
    }

    private void handleReload(Consumer<String> reply) {
        safeReply(reply, "Reloading tailscale.conf and environment overrides...");
        submit(reply, () -> {
            manager.reload();
            TailscaleStatus after = manager.status();
            if (after.state() == TailscaleState.UNCONFIGURED) {
                safeReply(
                    reply,
                    "Tailscale reloaded and halted gracefully (configuration incomplete): " + after.detailMessage()
                );
            } else if (after.state() == TailscaleState.FAILED) {
                safeReply(reply, "Tailscale reload failed: " + after.detailMessage());
            } else {
                safeReply(reply, "Tailscale reloaded: " + formatDetailedStatus(after));
            }
        });
    }

    @Override
    public void close() {
        if (ownsExecutor && executor instanceof ExecutorService service) {
            service.shutdownNow();
        }
    }
}
