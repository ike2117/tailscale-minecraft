package com.github.ike2117.tailscale;

/**
 * Lifecycle state of the managed {@code tsbridge} subprocess.
 */
public enum TailscaleState {
    STOPPED,
    UNCONFIGURED,
    STARTING,
    RUNNING,
    RESTARTING,
    STOPPING,
    FAILED
}
