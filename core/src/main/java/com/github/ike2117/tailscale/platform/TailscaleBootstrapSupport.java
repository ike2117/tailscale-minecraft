package com.github.ike2117.tailscale.platform;

import com.github.ike2117.tailscale.TailscaleManager;
import com.github.ike2117.tailscale.TailscaleState;
import com.github.ike2117.tailscale.TailscaleStatus;
import java.util.Objects;

/**
 * Shared lifecycle facade used by all Minecraft platform adapters (Fabric, Forge, NeoForge,
 * Bukkit/Spigot/Paper/Purpur/Folia, Velocity) so platform glue remains minimal and version-independent.
 */
public final class TailscaleBootstrapSupport {
    private final TailscalePlatform platform;
    private final TailscaleManager manager;

    public TailscaleBootstrapSupport(TailscalePlatform platform) {
        this.platform = Objects.requireNonNull(platform, "platform");
        this.manager = new TailscaleManager(platform);
    }

    public TailscaleManager manager() {
        return manager;
    }

    public void startFromConfig() {
        manager.start();
    }

    public void reloadFromConfig() {
        manager.reload();
    }

    public void restart() {
        manager.reload();
    }

    public void stop() {
        manager.stop();
    }

    /** Permanently stops the tunnel; later or still-queued starts are ignored. */
    public void close() {
        manager.close();
    }

    public String formatStatus() {
        TailscaleStatus s = manager.status();
        StringBuilder sb = new StringBuilder();
        sb.append("Tailscale[").append(platform.platformName()).append("]: state=").append(s.state());
        if (s.state() == TailscaleState.RUNNING) {
            sb.append(" (tsbridge process running; tailnet connectivity not verified)");
        }
        if (s.pid() > 0) {
            sb.append(", pid=").append(s.pid()).append(", uptime=").append(s.uptimeSeconds()).append('s');
        }
        sb.append(", restarts=").append(s.restartCount());
        if (s.lastExitCode() != null) {
            sb.append(", lastExit=").append(s.lastExitCode());
        }
        if (s.detailMessage() != null && !s.detailMessage().isBlank()) {
            sb.append(" (").append(s.detailMessage()).append(')');
        }
        return sb.toString();
    }
}
