package com.github.ike2117.tailscale.command;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.ike2117.tailscale.TailscaleManager;
import com.github.ike2117.tailscale.platform.TailscaleLogger;
import com.github.ike2117.tailscale.platform.TailscalePlatform;
import com.mojang.brigadier.CommandDispatcher;
import com.mojang.brigadier.builder.LiteralArgumentBuilder;
import com.mojang.brigadier.context.CommandContext;
import com.mojang.brigadier.exceptions.CommandSyntaxException;
import com.mojang.brigadier.tree.CommandNode;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ReflectiveBrigadierRegistrarTest {
    @TempDir
    Path tempDir;

    public record MojangSource(int level) {
        public boolean hasPermission(int required) {
            return level >= required;
        }
    }

    public record SrgSource(int level) {
        public boolean m_6761_(int required) {
            return level >= required;
        }
    }

    public record IntermediarySource(int level) {
        public boolean method_9259(int required) {
            return level >= required;
        }
    }

    public interface PermissionSet {
        boolean hasPermission(Object permission);
    }

    public record PermissionSetSource(PermissionSet permissions) {}

    public record UnknownSource() {}

    public static final class FakeServer {
        final AtomicInteger executed = new AtomicInteger();

        public void execute(Runnable task) {
            executed.incrementAndGet();
            task.run();
        }
    }

    public static final class ServerBoundSource {
        private final int level;
        private final FakeServer server;

        ServerBoundSource(int level, FakeServer server) {
            this.level = level;
            this.server = server;
        }

        public boolean hasPermission(int required) {
            return level >= required;
        }

        public FakeServer getServer() {
            return server;
        }
    }

    private TailscalePlatform testPlatform(List<String> infos, List<String> warns) {
        TailscaleLogger logger = new TailscaleLogger() {
            @Override
            public void info(String message) {
                infos.add(message);
            }

            @Override
            public void warn(String message) {
                warns.add(message);
            }

            @Override
            public void error(String message, Throwable throwable) {
                warns.add(message);
            }
        };
        return new TailscalePlatform() {
            @Override
            public String platformName() {
                return "test-brig";
            }

            @Override
            public Path configDirectory() {
                return tempDir;
            }

            @Override
            public TailscaleLogger logger() {
                return logger;
            }
        };
    }

    @Test
    void checksOperatorLevelAcrossMappings() {
        assertTrue(ReflectiveBrigadierRegistrar.hasOperatorPermission(new MojangSource(2)));
        assertFalse(ReflectiveBrigadierRegistrar.hasOperatorPermission(new MojangSource(1)));
        assertTrue(ReflectiveBrigadierRegistrar.hasOperatorPermission(new SrgSource(4)));
        assertFalse(ReflectiveBrigadierRegistrar.hasOperatorPermission(new SrgSource(0)));
        assertTrue(ReflectiveBrigadierRegistrar.hasOperatorPermission(new IntermediarySource(2)));
        assertFalse(ReflectiveBrigadierRegistrar.hasOperatorPermission(new IntermediarySource(1)));
        assertTrue(ReflectiveBrigadierRegistrar.hasOperatorPermission(
            new PermissionSetSource("commands.gamemaster"::equals)));
        assertFalse(ReflectiveBrigadierRegistrar.hasOperatorPermission(new PermissionSetSource(p -> false)));
        assertFalse(ReflectiveBrigadierRegistrar.hasOperatorPermission(new UnknownSource()));
        assertFalse(ReflectiveBrigadierRegistrar.hasOperatorPermission(null));
    }

    @Test
    void registersGatedCommandsAndRechecksAuthorizationInsideExecutionCallback() throws Exception {
        List<String> infos = new ArrayList<>();
        List<String> warns = new ArrayList<>();
        TailscalePlatform platform = testPlatform(infos, warns);
        TailscaleCommandHandler handler =
            new TailscaleCommandHandler(platform, new TailscaleManager(platform), Runnable::run);
        CommandDispatcher<Object> dispatcher = new CommandDispatcher<>();
        assertTrue(ReflectiveBrigadierRegistrar.register(dispatcher, handler, platform.logger()));
        assertTrue(warns.isEmpty(), "Missing PermissionProviderCheck is expected on older Minecraft: " + warns);

        for (String command : new String[] { "tailscale", "tailscale status", "ts status" }) {
            infos.clear();
            assertEquals(1, dispatcher.execute(command, new MojangSource(2)));
            assertTrue(infos.get(0).contains("state=STOPPED"), infos.toString());
        }
        assertThrows(CommandSyntaxException.class, () -> dispatcher.execute("ts stop", new MojangSource(1)));

        var root = dispatcher.getRoot();
        var stopNode = root.getChild("tailscale").getChild("stop");
        infos.clear();
        CommandContext<Object> forgedContext = new CommandContext<>(
            new MojangSource(1),
            "tailscale stop",
            java.util.Map.of(),
            stopNode.getCommand(),
            root,
            List.of(),
            com.mojang.brigadier.context.StringRange.at(0),
            null,
            null,
            false
        );
        assertEquals(0, stopNode.getCommand().run(forgedContext));
        assertTrue(infos.stream().anyMatch(m -> m.contains("do not have permission")), infos.toString());

        FakeServer server = new FakeServer();
        infos.clear();
        assertEquals(1, dispatcher.execute("tailscale status", new ServerBoundSource(2, server)));
        assertTrue(server.executed.get() >= 1);

        assertFalse(root.getChild("ts").getChild("start").equals(root.getChild("tailscale").getChild("start")));
        assertEquals(root.getChild("ts").hashCode(), root.getChild("ts").hashCode());
    }

    @Test
    void skipsPreExistingCommandAliasInsteadOfMergingIntoWeakerNode() throws Exception {
        List<String> infos = new ArrayList<>();
        List<String> warns = new ArrayList<>();
        TailscalePlatform platform = testPlatform(infos, warns);
        TailscaleCommandHandler handler =
            new TailscaleCommandHandler(platform, new TailscaleManager(platform), Runnable::run);
        CommandDispatcher<Object> dispatcher = new CommandDispatcher<>();

        dispatcher.register(LiteralArgumentBuilder.literal("ts").requires(s -> true).executes(ctx -> 99));

        assertTrue(ReflectiveBrigadierRegistrar.register(dispatcher, handler, platform.logger()));
        assertTrue(warns.stream().anyMatch(w -> w.contains("'/ts'")), warns.toString());

        assertNull(dispatcher.getRoot().getChild("ts").getChild("stop"));
        assertEquals(99, dispatcher.execute("ts", new MojangSource(0)));

        assertEquals(1, dispatcher.execute("tailscale status", new MojangSource(2)));
        assertThrows(CommandSyntaxException.class, () -> dispatcher.execute("tailscale status", new MojangSource(0)));
    }

    public static final class FeedbackSource {
        final List<Thread> feedbackThreads = new CopyOnWriteArrayList<>();
        final List<Thread> getServerThreads = new CopyOnWriteArrayList<>();
        private final Object server;

        FeedbackSource(Object server) {
            this.server = server;
        }

        public boolean hasPermission(int required) {
            return true;
        }

        public Object getServer() {
            getServerThreads.add(Thread.currentThread());
            return server;
        }

        public void sendSuccess(Supplier<?> message, boolean broadcast) {
            feedbackThreads.add(Thread.currentThread());
        }
    }

    public static final class RejectingServer {
        public void execute(Runnable task) {
            throw new RejectedExecutionException("server stopped");
        }
    }

    public static final class QueueingServer {
        final List<Runnable> queue = new CopyOnWriteArrayList<>();

        public void execute(Runnable task) {
            queue.add(task);
        }
    }

    @Test
    void repliesThroughLoggerWhenServerExecutorIsUnavailable() throws Exception {
        List<String> infos = new CopyOnWriteArrayList<>();
        TailscalePlatform platform = testPlatform(infos, new CopyOnWriteArrayList<>());
        List<Thread> workers = new ArrayList<>();
        TailscaleCommandHandler handler = new TailscaleCommandHandler(platform, new TailscaleManager(platform), task -> {
            Thread worker = new Thread(task, "async-worker");
            workers.add(worker);
            worker.start();
        });
        CommandDispatcher<Object> dispatcher = new CommandDispatcher<>();
        assertTrue(ReflectiveBrigadierRegistrar.register(dispatcher, handler, platform.logger()));

        for (Object server : new Object[] { null, new Object(), new RejectingServer(), new FakeServer() }) {
            infos.clear();
            FeedbackSource source = new FeedbackSource(server);
            dispatcher.execute("tailscale stop", source);
            for (Thread worker : workers) {
                worker.join(5000);
            }
            assertTrue(source.feedbackThreads.isEmpty(), "Source must not be touched off the server thread");
            assertEquals(List.of(Thread.currentThread()), source.getServerThreads);
            assertFalse(infos.isEmpty());
        }

        QueueingServer server = new QueueingServer();
        FeedbackSource source = new FeedbackSource(server);
        dispatcher.execute("tailscale stop", source);
        for (Thread worker : workers) {
            worker.join(5000);
        }
        assertEquals(List.of(Thread.currentThread()), source.getServerThreads);
        assertTrue(source.feedbackThreads.isEmpty());
        assertFalse(server.queue.isEmpty());
        server.queue.forEach(Runnable::run);
        assertTrue(source.feedbackThreads.stream().allMatch(Thread.currentThread()::equals));
        assertEquals(server.queue.size(), source.feedbackThreads.size());
    }

    /**
     * Compiles a minimal MC 26.4 permission API into a loader that cannot see the test classpath, whose
     * {@code Permissions} fixture and missing {@code PermissionProviderCheck} the fallback tests rely on.
     */
    private URLClassLoader compileNativePermissionApi(String gamemasterInitializer) throws Exception {
        Map<String, String> sources = Map.of(
            "Permission", "public record Permission(String id) {}",
            "Permissions", "public class Permissions { public static final Object COMMANDS_GAMEMASTER = "
                + gamemasterInitializer + "; }",
            "PermissionSet", "public interface PermissionSet { boolean hasPermission(Permission permission); }",
            "PermissionCheck", "public interface PermissionCheck { boolean check(PermissionSet permissions);"
                + " record Require(Permission permission) implements PermissionCheck {"
                + " public boolean check(PermissionSet permissions) { return permissions.hasPermission(permission); } } }",
            "PermissionProviderCheck", "public record PermissionProviderCheck(PermissionCheck test)"
                + " implements java.util.function.Predicate<Source> {"
                + " public boolean test(Source source) { return test.check(source.permissions()); } }",
            "Source", "public record Source(boolean gamemaster) { public PermissionSet permissions() {"
                + " return p -> gamemaster && p == Permissions.COMMANDS_GAMEMASTER; } }"
        );
        Path sourceDir = Files.createDirectories(tempDir.resolve("native-src"));
        Path classDir = Files.createDirectories(tempDir.resolve("native-classes"));
        List<String> args = new ArrayList<>(List.of("-proc:none", "-d", classDir.toString()));
        for (Map.Entry<String, String> source : sources.entrySet()) {
            Path file = sourceDir.resolve(source.getKey() + ".java");
            Files.writeString(file, "package net.minecraft.server.permissions;\n" + source.getValue());
            args.add(file.toString());
        }
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, args.toArray(String[]::new)));
        return new URLClassLoader(
            new URL[] { classDir.toUri().toURL() }, ClassLoader.getPlatformClassLoader());
    }

    private CommandDispatcher<Object> registerWithContextLoader(ClassLoader loader, List<String> warns) {
        TailscalePlatform platform = testPlatform(new ArrayList<>(), warns);
        TailscaleCommandHandler handler =
            new TailscaleCommandHandler(platform, new TailscaleManager(platform), Runnable::run);
        CommandDispatcher<Object> dispatcher = new CommandDispatcher<>();
        Thread thread = Thread.currentThread();
        ClassLoader previous = thread.getContextClassLoader();
        thread.setContextClassLoader(loader);
        try {
            assertTrue(ReflectiveBrigadierRegistrar.register(dispatcher, handler, platform.logger()));
        } finally {
            thread.setContextClassLoader(previous);
        }
        return dispatcher;
    }

    @Test
    void gatesEveryNodeWithNativePermissionProviderCheck() throws Exception {
        try (URLClassLoader loader = compileNativePermissionApi("new Permission(\"commands/gamemaster\")")) {
            List<String> warns = new ArrayList<>();
            CommandDispatcher<Object> dispatcher = registerWithContextLoader(loader, warns);
            assertTrue(warns.isEmpty(), warns.toString());

            Class<?> checkClass = loader.loadClass("net.minecraft.server.permissions.PermissionProviderCheck");
            var sourceConstructor = loader.loadClass("net.minecraft.server.permissions.Source")
                .getConstructor(boolean.class);
            Object authorized = sourceConstructor.newInstance(true);
            Object unauthorized = sourceConstructor.newInstance(false);

            for (String rootName : new String[] { "tailscale", "ts" }) {
                CommandNode<Object> root = dispatcher.getRoot().getChild(rootName);
                List<CommandNode<Object>> nodes = new ArrayList<>(root.getChildren());
                assertEquals(TailscaleCommandHandler.SUBCOMMANDS.size(), nodes.size());
                nodes.add(root);
                for (CommandNode<Object> node : nodes) {
                    assertInstanceOf(checkClass, node.getRequirement(), node.getName());
                    assertTrue(node.canUse(authorized), node.getName());
                    assertFalse(node.canUse(unauthorized), node.getName());
                }
            }
            assertEquals(1, dispatcher.execute("ts status", authorized));
            assertThrows(CommandSyntaxException.class, () -> dispatcher.execute("ts status", unauthorized));
        }
    }

    @Test
    void warnsAndFallsBackWhenNativePermissionCheckCannotBeCreated() throws Exception {
        Map<String, String> causeByInitializer = Map.of(
            "null", "not a Permission: null",
            "\"not a permission\"", "not a Permission: java.lang.String",
            "Integer.valueOf(\"broken\")", "NumberFormatException"
        );
        for (Map.Entry<String, String> entry : causeByInitializer.entrySet()) {
            try (URLClassLoader loader = compileNativePermissionApi(entry.getKey())) {
                List<String> warns = new ArrayList<>();
                CommandDispatcher<Object> dispatcher = registerWithContextLoader(loader, warns);
                assertEquals(1, warns.size(), warns.toString());
                assertTrue(warns.get(0).contains(entry.getValue()), warns.toString());

                CommandNode<Object> root = dispatcher.getRoot().getChild("tailscale");
                assertTrue(root.canUse(new MojangSource(2)));
                assertFalse(root.canUse(new MojangSource(1)));
            }
        }
    }
}
