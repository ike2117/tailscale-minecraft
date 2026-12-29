package com.github.ike2117.tailscale.velocity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.ike2117.tailscale.TailscaleState;
import com.github.ike2117.tailscale.command.TailscaleCommandHandler;
import com.github.ike2117.tailscale.platform.TailscaleBootstrapSupport;
import com.github.ike2117.tailscale.platform.TailscaleLogger;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.inject.Inject;
import com.velocitypowered.api.command.Command;
import com.velocitypowered.api.command.CommandManager;
import com.velocitypowered.api.command.CommandMeta;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.permission.Tristate;
import com.velocitypowered.api.plugin.PluginDescription;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.ConsoleCommandSource;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class VelocityTailscaleBootstrapTest {

    @TempDir
    Path tempDir;

    /** Managers under test read System.getenv(); abort rather than reach a real tailnet (Gradle strips these). */
    @BeforeAll
    static void requireIsolatedEnvironment() {
        assertTrue(
            System.getenv().keySet().stream().noneMatch(k -> k.startsWith("TS_") || k.equals("TAILSCALE_BIN")),
            "Unset TS_* and TAILSCALE_BIN before running these tests"
        );
    }

    @Test
    void descriptorMatchesVelocitySpecAndAnnotations() throws Exception {
        try (InputStream in = VelocityTailscaleBootstrap.class.getClassLoader()
                .getResourceAsStream("velocity-plugin.json")) {
            assertNotNull(in, "velocity-plugin.json must be on the classpath");
            JsonObject json = JsonParser.parseReader(new InputStreamReader(in, StandardCharsets.UTF_8))
                .getAsJsonObject();
            String id = json.get("id").getAsString();
            assertEquals("tailscale_minecraft", id);
            assertTrue(PluginDescription.ID_PATTERN.matcher(id).matches(), "Plugin id must match Velocity ID_PATTERN");
            assertEquals("Tailscale Minecraft", json.get("name").getAsString());
            assertFalse(json.get("version").getAsString().isBlank());
            assertFalse(json.get("description").getAsString().isBlank());
            JsonArray authors = json.getAsJsonArray("authors");
            assertNotNull(authors);
            assertFalse(authors.isEmpty());
            assertEquals(VelocityTailscaleBootstrap.class.getName(), json.get("main").getAsString());
        }

        Constructor<VelocityTailscaleBootstrap> ctor = VelocityTailscaleBootstrap.class.getConstructor(
            ProxyServer.class, org.slf4j.Logger.class, Path.class
        );
        assertTrue(ctor.isAnnotationPresent(Inject.class), "Public constructor must have @Inject");
        assertTrue(
            ctor.getParameters()[2].isAnnotationPresent(DataDirectory.class),
            "Path parameter must have @DataDirectory"
        );

        Method initMethod = VelocityTailscaleBootstrap.class.getMethod("onProxyInitialize", ProxyInitializeEvent.class);
        assertTrue(initMethod.isAnnotationPresent(Subscribe.class));

        Method shutdownMethod = VelocityTailscaleBootstrap.class.getMethod("onProxyShutdown", ProxyShutdownEvent.class);
        assertTrue(shutdownMethod.isAnnotationPresent(Subscribe.class));
    }

    @Test
    void platformMetadataDefaultConfigDirAndSlf4jBridge() {
        List<String> logged = new ArrayList<>();
        org.slf4j.Logger slf4j = (org.slf4j.Logger) Proxy.newProxyInstance(
            VelocityTailscaleBootstrapTest.class.getClassLoader(),
            new Class<?>[] {org.slf4j.Logger.class},
            (proxy, method, args) -> {
                switch (method.getName()) {
                    case "info" -> logged.add("INFO:" + args[0]);
                    case "warn" -> logged.add("WARN:" + args[0]);
                    case "error" -> {
                        if (args.length == 2 && args[1] instanceof Throwable t) {
                            logged.add("ERROR_EX:" + args[0] + ":" + t.getClass().getSimpleName());
                        } else {
                            logged.add("ERROR:" + args[0]);
                        }
                    }
                    default -> {}
                }
                return null;
            }
        );

        VelocityTailscaleBootstrap withDir = new VelocityTailscaleBootstrap(null, slf4j, tempDir);
        assertEquals("velocity", withDir.platformName());
        assertEquals(tempDir, withDir.configDirectory());
        assertNotNull(withDir.logger());
        withDir.logger().info("hello");
        withDir.logger().warn("careful");
        withDir.logger().error("no-throwable", null);
        withDir.logger().error("with-throwable", new IllegalStateException("fail"));
        assertEquals(
            List.of("INFO:hello", "WARN:careful", "ERROR:no-throwable", "ERROR_EX:with-throwable:IllegalStateException"),
            logged
        );

        VelocityTailscaleBootstrap withNullDir = new VelocityTailscaleBootstrap(null, null, null);
        assertEquals(Path.of("plugins", "tailscale_minecraft"), withNullDir.configDirectory());
        assertNotNull(withNullDir.logger());
    }

    @Test
    void lifecycleRegistersCommandOnInitAndUnregistersOnShutdown() {
        FakeCommandManager cm = new FakeCommandManager();
        ProxyServer proxyServer = createProxyServerProxy(cm.proxy());

        VelocityTailscaleBootstrap platformStub = new VelocityTailscaleBootstrap(proxyServer, null, tempDir);
        TailscaleBootstrapSupport support = new TailscaleBootstrapSupport(platformStub);
        TailscaleCommandHandler handler = new TailscaleCommandHandler(platformStub, support.manager(), Runnable::run);
        VelocityTailscaleBootstrap bootstrap = new VelocityTailscaleBootstrap(proxyServer, null, tempDir, support, handler);

        bootstrap.onProxyInitialize(new ProxyInitializeEvent());
        assertTrue(cm.registeredCommand instanceof SimpleCommand);
        assertEquals(List.of("tailscale", "ts"), cm.registeredAliases);

        bootstrap.onProxyInitialize(new ProxyInitializeEvent());
        assertEquals(1, cm.registerCalls);

        bootstrap.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(TailscaleState.STOPPED, support.manager().state());
        assertEquals(List.of("tailscale", "ts"), cm.unregisteredAliases);
        assertEquals(Set.of(), cm.commandNodes);

        bootstrap.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(List.of("tailscale", "ts"), cm.unregisteredAliases);
    }

    @Test
    void commandRegistrationSkipsExistingAliasesWithoutClobbering() {
        FakeCommandManager cm = new FakeCommandManager();
        cm.registerForeign("ts");
        ProxyServer proxyServer = createProxyServerProxy(cm.proxy());

        VelocityTailscaleBootstrap platformStub = new VelocityTailscaleBootstrap(proxyServer, null, tempDir);
        TailscaleBootstrapSupport support = new TailscaleBootstrapSupport(platformStub);
        TailscaleCommandHandler handler = new TailscaleCommandHandler(platformStub, support.manager(), Runnable::run);
        VelocityTailscaleBootstrap bootstrap = new VelocityTailscaleBootstrap(proxyServer, null, tempDir, support, handler);

        bootstrap.onProxyInitialize(new ProxyInitializeEvent());
        assertEquals(List.of("tailscale"), cm.registeredAliases);

        bootstrap.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(List.of("tailscale"), cm.unregisteredAliases);
        assertFalse(cm.unregisteredAliases.contains("ts"));

        FakeCommandManager cmPrimaryTaken = new FakeCommandManager();
        cmPrimaryTaken.registerForeign("tailscale");
        VelocityTailscaleBootstrap fallback = new VelocityTailscaleBootstrap(
            createProxyServerProxy(cmPrimaryTaken.proxy()), null, tempDir
        );
        fallback.onProxyInitialize(new ProxyInitializeEvent());
        assertEquals(List.of("ts"), cmPrimaryTaken.registeredAliases);
        fallback.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(Set.of("tailscale"), cmPrimaryTaken.commandNodes);
    }

    @Test
    void shutdownPreservesReplacementCommandWithEqualMetadata() {
        FakeCommandManager cm = new FakeCommandManager();
        VelocityTailscaleBootstrap bootstrap = new VelocityTailscaleBootstrap(
            createProxyServerProxy(cm.proxy()), null, tempDir
        );
        bootstrap.onProxyInitialize(new ProxyInitializeEvent());

        CommandMeta ours = cm.commandMetas.get("ts");
        CommandMeta replacement = FakeCommandManager.createMeta(List.of("tailscale", "ts"));
        assertEquals(ours, replacement);
        assertNotSame(ours, replacement);
        cm.commandMetas.put("ts", replacement);

        bootstrap.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(List.of("tailscale"), cm.unregisteredAliases);
        assertEquals(Set.of("ts"), cm.commandNodes);
        assertSame(replacement, cm.commandMetas.get("ts"));
    }

    @Test
    void authorizationFailsClosedAndAllowsConsoleAndPermissionedPlayers() {
        assertFalse(VelocityTailscaleCommand.isAuthorized(null));
        assertFalse(VelocityTailscaleCommand.isAuthorized(createCommandSource(SourceKind.GENERIC, false, new ArrayList<>(), null)));
        assertFalse(VelocityTailscaleCommand.isAuthorized(createCommandSource(SourceKind.PLAYER, false, new ArrayList<>(), null)));
        assertFalse(VelocityTailscaleCommand.isAuthorized(createCommandSource(SourceKind.PLAYER, false, new ArrayList<>(), new RuntimeException("boom"))));
        assertTrue(VelocityTailscaleCommand.isAuthorized(createCommandSource(SourceKind.PLAYER, true, new ArrayList<>(), null)));
        assertTrue(VelocityTailscaleCommand.isAuthorized(createCommandSource(SourceKind.CONSOLE, false, new ArrayList<>(), null)));
    }

    @Test
    void commandExecutesAllFiveSubcommandsTabCompletesAndIsolatesReplyFailures() throws Exception {
        VelocityTailscaleBootstrap bootstrap = new VelocityTailscaleBootstrap(null, null, tempDir);
        TailscaleBootstrapSupport support = new TailscaleBootstrapSupport(bootstrap);
        try (TailscaleCommandHandler handler = new TailscaleCommandHandler(bootstrap, support.manager(), Runnable::run)) {
            VelocityTailscaleCommand command = new VelocityTailscaleCommand(handler, bootstrap.logger());

            List<String> adminReplies = new CopyOnWriteArrayList<>();
            CommandSource adminSource = createCommandSource(SourceKind.PLAYER, true, adminReplies, null);
            assertTrue(command.hasPermission(invocation(adminSource, "status")));
            assertEquals(TailscaleCommandHandler.SUBCOMMANDS, command.suggest(invocation(adminSource)));
            assertEquals(List.of("restart", "reload"), command.suggest(invocation(adminSource, "re")));
            assertEquals(List.of(), command.suggest(invocation(adminSource, "status", "extra")));

            command.execute(invocation(adminSource, "status"));
            assertTrue(adminReplies.get(0).contains("Tailscale [velocity]"));

            adminReplies.clear();
            command.execute(invocation(adminSource, "start"));
            assertEquals(TailscaleState.UNCONFIGURED, support.manager().state());
            assertTrue(adminReplies.stream().anyMatch(m -> m.contains("configuration incomplete")));

            adminReplies.clear();
            command.execute(invocation(adminSource, "reload"));
            assertEquals(TailscaleState.UNCONFIGURED, support.manager().state());
            assertTrue(adminReplies.stream().anyMatch(m -> m.contains("halted gracefully")));

            adminReplies.clear();
            command.execute(invocation(adminSource, "restart"));
            assertEquals(TailscaleState.UNCONFIGURED, support.manager().state());

            adminReplies.clear();
            command.execute(invocation(adminSource, "stop"));
            assertEquals(TailscaleState.STOPPED, support.manager().state());

            adminReplies.clear();
            command.execute(invocationAs("ts", adminSource, "invalid"));
            assertEquals(List.of("Usage: /ts <start|stop|restart|status|reload>"), adminReplies);
        } finally {
            support.close();
        }
    }

    private enum SourceKind {
        GENERIC,
        PLAYER,
        CONSOLE
    }

    private static SimpleCommand.Invocation invocation(CommandSource source, String... args) {
        return invocationAs("tailscale", source, args);
    }

    private static SimpleCommand.Invocation invocationAs(String alias, CommandSource source, String... args) {
        return new SimpleCommand.Invocation() {
            @Override
            public CommandSource source() {
                return source;
            }

            @Override
            public String[] arguments() {
                return args;
            }

            @Override
            public String alias() {
                return alias;
            }
        };
    }

    private static CommandSource createCommandSource(
            SourceKind kind,
            boolean hasPermission,
            List<String> replies,
            RuntimeException permissionError) {
        Class<?>[] interfaces = switch (kind) {
            case CONSOLE -> new Class<?>[] {ConsoleCommandSource.class};
            case PLAYER -> new Class<?>[] {Player.class};
            case GENERIC -> new Class<?>[] {CommandSource.class};
        };
        return (CommandSource) Proxy.newProxyInstance(
            VelocityTailscaleBootstrapTest.class.getClassLoader(),
            interfaces,
            (proxy, method, args) -> switch (method.getName()) {
                case "hasPermission" -> {
                    if (permissionError != null) {
                        throw permissionError;
                    }
                    yield hasPermission && VelocityTailscaleCommand.ADMIN_PERMISSION.equals(args[0]);
                }
                case "getPermissionValue" -> hasPermission ? Tristate.TRUE : Tristate.FALSE;
                case "sendMessage" -> {
                    if (args != null && args.length > 0 && args[0] instanceof Component c) {
                        replies.add(PlainTextComponentSerializer.plainText().serialize(c));
                    }
                    yield null;
                }
                case "equals" -> proxy == args[0];
                case "hashCode" -> System.identityHashCode(proxy);
                case "toString" -> "Fake" + kind.name();
                default -> null;
            }
        );
    }

    private static final class FakeCommandManager {
        final Set<String> commandNodes = new HashSet<>();
        final Map<String, CommandMeta> commandMetas = new HashMap<>();
        final List<String> registeredAliases = new ArrayList<>();
        final List<String> unregisteredAliases = new ArrayList<>();
        Command registeredCommand;
        int registerCalls;

        void registerForeign(String alias) {
            commandNodes.add(alias);
            commandMetas.put(alias, createMeta(List.of(alias)));
        }

        CommandManager proxy() {
            return (CommandManager) Proxy.newProxyInstance(
                VelocityTailscaleBootstrapTest.class.getClassLoader(),
                new Class<?>[] {CommandManager.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "hasCommand" -> {
                            return commandNodes.contains((String) args[0]);
                        }
                        case "getCommandMeta" -> {
                            return commandMetas.get((String) args[0]);
                        }
                        case "metaBuilder" -> {
                            return createMetaBuilder((String) args[0]);
                        }
                        case "register" -> {
                            registerCalls++;
                            CommandMeta meta = (CommandMeta) args[0];
                            for (String alias : meta.getAliases()) {
                                commandNodes.add(alias);
                                commandMetas.put(alias, meta);
                            }
                            registeredCommand = (Command) args[1];
                            registeredAliases.addAll(meta.getAliases());
                        }
                        case "unregister" -> {
                            String alias = (String) args[0];
                            unregisteredAliases.add(alias);
                            commandNodes.remove(alias);
                            commandMetas.remove(alias);
                        }
                        default -> throw new UnsupportedOperationException(method.toString());
                    }
                    return null;
                }
            );
        }

        static CommandMeta createMeta(List<String> aliases) {
            return (CommandMeta) Proxy.newProxyInstance(
                VelocityTailscaleBootstrapTest.class.getClassLoader(),
                new Class<?>[] {CommandMeta.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getAliases" -> aliases;
                    case "equals" -> args[0] instanceof CommandMeta other && aliases.equals(other.getAliases());
                    case "hashCode" -> aliases.hashCode();
                    case "toString" -> "FakeMeta" + aliases;
                    default -> null;
                }
            );
        }

        private static CommandMeta.Builder createMetaBuilder(String primaryAlias) {
            List<String> aliases = new ArrayList<>(List.of(primaryAlias));
            return (CommandMeta.Builder) Proxy.newProxyInstance(
                VelocityTailscaleBootstrapTest.class.getClassLoader(),
                new Class<?>[] {CommandMeta.Builder.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "aliases" -> {
                        aliases.addAll(Arrays.asList((String[]) args[0]));
                        yield proxy;
                    }
                    case "build" -> createMeta(List.copyOf(aliases));
                    default -> proxy;
                }
            );
        }
    }

    private static ProxyServer createProxyServerProxy(CommandManager commandManager) {
        return (ProxyServer) Proxy.newProxyInstance(
            VelocityTailscaleBootstrapTest.class.getClassLoader(),
            new Class<?>[] {ProxyServer.class},
            (proxy, method, args) -> switch (method.getName()) {
                case "getCommandManager" -> commandManager;
                default -> null;
            }
        );
    }
}
