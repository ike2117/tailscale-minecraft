package com.github.ike2117.tailscale;

import java.nio.file.Path;

/**
 * Immutable status snapshot of the managed {@code tsbridge} subprocess.
 */
public record TailscaleStatus(
    TailscaleState state,
    long pid,
    int restartCount,
    long uptimeSeconds,
    Path binaryPath,
    Path configPath,
    Integer lastExitCode,
    String detailMessage
) {}
