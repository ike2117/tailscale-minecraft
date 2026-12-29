package com.github.ike2117.tailscale.bukkit;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.lang.reflect.Proxy;
import org.bukkit.command.CommandSender;
import org.bukkit.command.ConsoleCommandSender;
import org.junit.jupiter.api.Test;

class BukkitAuthorizationTest {
    private static <T extends CommandSender> T sender(Class<T> type, boolean op, boolean permitted) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (proxy, method, args) ->
            switch (method.getName()) {
                case "isOp" -> op;
                case "hasPermission" -> permitted && "tailscale.admin".equals(args[0]);
                default -> throw new UnsupportedOperationException(method.toString());
            }
        ));
    }

    @Test
    void explicitDenialAppliesToOperators() {
        assertEquals(false, BukkitTailscaleBootstrap.isAuthorized(sender(CommandSender.class, true, false)));
        assertEquals(true, BukkitTailscaleBootstrap.isAuthorized(sender(CommandSender.class, true, true)));
        assertEquals(true, BukkitTailscaleBootstrap.isAuthorized(sender(CommandSender.class, false, true)));
        assertEquals(false, BukkitTailscaleBootstrap.isAuthorized(sender(CommandSender.class, false, false)));
        assertEquals(true, BukkitTailscaleBootstrap.isAuthorized(sender(ConsoleCommandSender.class, false, false)));
    }
}
