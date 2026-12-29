package com.github.ike2117.tailscale.config;

/**
 * A configuration issue the operator must fix.
 * Messages must NEVER include secret values or raw config lines.
 */
final class ConfigIssueException extends Exception {
    private static final long serialVersionUID = 1L;

    ConfigIssueException(String message) {
        super(message);
    }
}
