package com.github.ike2117.tailscale.neoforge;

import com.github.ike2117.tailscale.command.ReflectiveBrigadierRegistrar;
import com.github.ike2117.tailscale.command.TailscaleCommandHandler;
import com.github.ike2117.tailscale.platform.PublicReflection;
import com.github.ike2117.tailscale.platform.TailscaleBootstrapSupport;
import com.github.ike2117.tailscale.platform.TailscaleLogger;
import com.github.ike2117.tailscale.platform.TailscalePlatform;
import java.lang.reflect.Method;
import java.nio.file.Path;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;
import net.neoforged.fml.common.Mod;

/**
 * NeoForge mod entrypoint (MC 1.20.2–1.21+).
 * Uses reflection for FMLPaths, EventBus lifecycle hooks, and Brigadier command registration so
 * a single Java 17 bytecode build survives across NeoForge versions with zero NMS dependencies.
 */
@Mod("tailscale_minecraft")
public final class NeoForgeTailscaleBootstrap implements TailscalePlatform {
    private static final Logger LOGGER = Logger.getLogger("tailscale-minecraft-neoforge");

    private final TailscaleBootstrapSupport support = new TailscaleBootstrapSupport(this);
    private final TailscaleCommandHandler commandHandler = new TailscaleCommandHandler(this, support);

    public NeoForgeTailscaleBootstrap() {
        if (!PublicReflection.isDedicatedServer("net.neoforged.fml.loading.FMLEnvironment")) {
            logger().warn(
                "Tailscale Minecraft disabled on NeoForge: physical dedicated server environment not confirmed."
            );
            return;
        }
        if (!registerNeoForgeServerEvents()) {
            logger().warn(
                "Tailscale Minecraft disabled on NeoForge: server lifecycle hooks could not be registered; "
                    + "refusing to launch tsbridge from mod constructor."
            );
        }
    }

    public TailscaleBootstrapSupport support() {
        return support;
    }

    public TailscaleCommandHandler commandHandler() {
        return commandHandler;
    }

    @Override
    public String platformName() {
        return "neoforge";
    }

    @Override
    public Path configDirectory() {
        try {
            Class<?> fmlPaths = Class.forName("net.neoforged.fml.loading.FMLPaths");
            Object configDirEnum = fmlPaths.getField("CONFIGDIR").get(null);
            Method getMethod = configDirEnum.getClass().getMethod("get");
            Path base = (Path) getMethod.invoke(configDirEnum);
            return base.resolve("tailscale-minecraft");
        } catch (Throwable ignored) {
            return Path.of("config", "tailscale-minecraft");
        }
    }

    @Override
    public TailscaleLogger logger() {
        return new TailscaleLogger() {
            @Override
            public void info(String message) {
                LOGGER.info(message);
            }

            @Override
            public void warn(String message) {
                LOGGER.warning(message);
            }

            @Override
            public void error(String message, Throwable throwable) {
                LOGGER.log(Level.SEVERE, message, throwable);
            }
        };
    }

    private boolean registerNeoForgeServerEvents() {
        try {
            Class<?> startingClass = Class.forName("net.neoforged.neoforge.event.server.ServerStartingEvent");
            Class<?> stoppingClass = Class.forName("net.neoforged.neoforge.event.server.ServerStoppingEvent");
            addListener(stoppingClass, event -> {
                support.close();
                commandHandler.close();
            });
            addListener(startingClass, event -> commandHandler.startAsync());
        } catch (Throwable t) {
            logger().warn("Could not register server lifecycle listeners: " + PublicReflection.describe(t));
            return false;
        }
        try {
            addListener(Class.forName("net.neoforged.neoforge.event.RegisterCommandsEvent"), this::registerCommands);
        } catch (Throwable t) {
            logger().warn("Could not register /tailscale commands: " + PublicReflection.describe(t));
        }
        return true;
    }

    private void registerCommands(Object event) {
        try {
            Object dispatcher = event.getClass().getMethod("getDispatcher").invoke(event);
            ReflectiveBrigadierRegistrar.register(dispatcher, commandHandler, logger());
        } catch (Throwable t) {
            logger().warn("Could not register /tailscale commands: " + PublicReflection.describe(t));
        }
    }

    private static void addListener(Class<?> eventClass, Consumer<Object> listener)
        throws ReflectiveOperationException {
        Object bus = Class.forName("net.neoforged.neoforge.common.NeoForge").getField("EVENT_BUS").get(null);
        PublicReflection.findMethod(bus.getClass(), "addListener", Class.class, Consumer.class)
            .invoke(bus, eventClass, listener);
    }
}
