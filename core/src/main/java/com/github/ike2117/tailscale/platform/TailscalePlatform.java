package com.github.ike2117.tailscale.platform;

import java.nio.file.Path;

/**
 * Host platform adapter implemented by each Minecraft loader/server/proxy module
 * (Fabric, Forge, NeoForge, Bukkit/Spigot/Paper/Purpur/Folia, Velocity).
 */
public interface TailscalePlatform {
    /**
     * Human-readable platform identifier (e.g., "fabric", "neoforge", "bukkit", "velocity").
     */
    String platformName();

    /**
     * Directory where Tailscale configuration, private state, and helper binaries should be stored.
     */
    Path configDirectory();

    /**
     * Logger bridged to the host platform's logging backend.
     */
    TailscaleLogger logger();
}
