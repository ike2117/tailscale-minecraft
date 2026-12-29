package com.github.ike2117.tailscale.velocity;

import com.github.ike2117.tailscale.command.TailscaleCommandHandler;
import com.github.ike2117.tailscale.platform.TailscaleLogger;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.proxy.ConsoleCommandSource;
import java.util.List;
import java.util.Objects;
import net.kyori.adventure.text.Component;

/**
 * Velocity {@link SimpleCommand} adapter for {@code /tailscale} (alias {@code /ts}).
 *
 * <p>Fails closed: only console or sources explicitly granted {@code tailscale.admin} may execute
 * or tab-complete subcommands. Reply delivery failures never abort lifecycle operations and never
 * log command message contents.
 */
final class VelocityTailscaleCommand implements SimpleCommand {
    static final String ADMIN_PERMISSION = "tailscale.admin";

    private final TailscaleCommandHandler commandHandler;
    private final TailscaleLogger logger;

    VelocityTailscaleCommand(TailscaleCommandHandler commandHandler, TailscaleLogger logger) {
        this.commandHandler = commandHandler;
        this.logger = Objects.requireNonNull(logger, "logger");
    }

    @Override
    public void execute(Invocation invocation) {
        if (invocation == null) {
            return;
        }
        CommandSource source = invocation.source();
        if (source == null) {
            return;
        }
        if (!isAuthorized(source)) {
            deliverReplySafely(source, "You do not have permission to manage Tailscale.");
            return;
        }
        if (this.commandHandler == null) {
            deliverReplySafely(source, "Tailscale plugin is not initialized.");
            return;
        }
        String alias = invocation.alias();
        this.commandHandler.execute(
            invocation.arguments(),
            message -> deliverReplySafely(source, usageForAlias(message, alias))
        );
    }

    /** Only {@code /ts} may be registered, so usage must name the command that was actually invoked. */
    private static String usageForAlias(String message, String alias) {
        return TailscaleCommandHandler.USAGE.equals(message) && alias != null && !alias.isBlank()
            ? message.replace("/tailscale", "/" + alias)
            : message;
    }

    @Override
    public List<String> suggest(Invocation invocation) {
        if (invocation == null || !isAuthorized(invocation.source()) || this.commandHandler == null) {
            return List.of();
        }
        return this.commandHandler.tabComplete(invocation.arguments());
    }

    @Override
    public boolean hasPermission(Invocation invocation) {
        return invocation != null && isAuthorized(invocation.source());
    }

    static boolean isAuthorized(CommandSource source) {
        if (source == null) {
            return false;
        }
        if (source instanceof ConsoleCommandSource) {
            return true;
        }
        try {
            return source.hasPermission(ADMIN_PERMISSION);
        } catch (Throwable ignored) {
            return false;
        }
    }

    private void deliverReplySafely(CommandSource source, String message) {
        if (message == null) {
            return;
        }
        try {
            source.sendMessage(Component.text(message));
        } catch (Throwable t) {
            this.logger.warn("Failed to deliver command reply: " + t.getClass().getSimpleName());
        }
    }
}
