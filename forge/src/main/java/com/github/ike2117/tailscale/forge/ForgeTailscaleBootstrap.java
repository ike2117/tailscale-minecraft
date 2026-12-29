package com.github.ike2117.tailscale.forge;

import com.github.ike2117.tailscale.command.ReflectiveBrigadierRegistrar;
import com.github.ike2117.tailscale.command.TailscaleCommandHandler;
import com.github.ike2117.tailscale.platform.PublicReflection;
import com.github.ike2117.tailscale.platform.TailscaleBootstrapSupport;
import com.github.ike2117.tailscale.platform.TailscaleLogger;
import com.github.ike2117.tailscale.platform.TailscalePlatform;
import java.lang.reflect.Method;
import java.nio.file.Path;
import java.util.logging.Level;
import java.util.logging.Logger;
import net.minecraftforge.fml.common.Mod;

/**
 * Forge mod entrypoint (MC 1.18–1.21+).
 * Uses reflection for FMLPaths, EventBus lifecycle hooks, and Brigadier command registration so
 * a single Java 17 bytecode build survives across Forge versions with zero NMS dependencies.
 */
@Mod("tailscale_minecraft")
public final class ForgeTailscaleBootstrap implements TailscalePlatform {
    private static final Logger LOGGER = Logger.getLogger("tailscale-minecraft-forge");

    private final TailscaleBootstrapSupport support = new TailscaleBootstrapSupport(this);
    private final TailscaleCommandHandler commandHandler = new TailscaleCommandHandler(this, support);

    public ForgeTailscaleBootstrap() {
        if (!PublicReflection.isDedicatedServer("net.minecraftforge.fml.loading.FMLEnvironment")) {
            logger().warn(
                "Tailscale Minecraft disabled on Forge: physical dedicated server environment not confirmed."
            );
            return;
        }
        if (!registerForgeServerEvents()) {
            logger().warn(
                "Tailscale Minecraft disabled on Forge: server lifecycle hooks could not be registered; "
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
        return "forge";
    }

    @Override
    public Path configDirectory() {
        try {
            Class<?> fmlPaths = Class.forName("net.minecraftforge.fml.loading.FMLPaths");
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

    private boolean registerForgeServerEvents() {
        try {
            Class<?> startingClass = Class.forName("net.minecraftforge.event.server.ServerStartingEvent");
            Class<?> stoppingClass = Class.forName("net.minecraftforge.event.server.ServerStoppingEvent");
            PublicReflection.registerForgeListener(stoppingClass, event -> {
                support.close();
                commandHandler.close();
            });
            PublicReflection.registerForgeListener(startingClass, event -> commandHandler.startAsync());
        } catch (Throwable t) {
            logger().warn("Could not register server lifecycle listeners: " + PublicReflection.describe(t));
            return false;
        }
        try {
            PublicReflection.registerForgeListener(
                Class.forName("net.minecraftforge.event.RegisterCommandsEvent"),
                this::registerCommands
            );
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
}
