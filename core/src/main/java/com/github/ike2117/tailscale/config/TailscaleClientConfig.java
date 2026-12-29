package com.github.ike2117.tailscale.config;

import com.github.ike2117.tailscale.config.NetworkSyntax.HostPort;
import java.net.URI;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Validated, immutable Tailscale configuration model.
 *
 * <p>Every {@link TcpForward} is strictly outbound: local {@code BindAddress} is validated numeric loopback
 * ({@code 127.0.0.0/8} or {@code [::1]}), and {@code Target} is a non-loopback, non-unspecified
 * tailnet {@code IP:port} or MagicDNS {@code hostname:port}.
 *
 * <p>Nothing is reachable from the tailnet unless an {@link InboundTcp} or {@link InboundUdp} entry opts in.
 * Sections with {@code Enabled = false} are validated but not kept as entries.
 * Their {@code Target} must be numeric loopback too, so tailnet peers cannot reach the host's LAN through them.
 */
final class TailscaleClientConfig {
    static final String DEFAULT_HOSTNAME = "tailscale-minecraft";
    static final String DEFAULT_STATE_DIR = "state";

    private static final Set<String> ALLOWED_TAILSCALE_KEYS = Set.of(
        "authkey", "hostname", "controlurl", "ephemeral", "statedir"
    );
    private static final Set<String> ALLOWED_FORWARD_KEYS = Set.of(
        "bindaddress", "target"
    );
    private static final Set<String> ALLOWED_INBOUND_KEYS = Set.of(
        "enabled", "listenport", "target"
    );

    record TcpForward(HostPort bindAddress, HostPort target) {}

    record InboundTcp(int listenPort, HostPort target) {}

    record InboundUdp(int listenPort, HostPort target) {}

    private final String authKey;
    private final String hostname;
    private final String controlUrl;
    private final boolean ephemeral;
    private final String stateDirName;
    private final Path resolvedStateDir;
    private final List<TcpForward> forwards;
    private final List<InboundTcp> inboundTcp;
    private final List<InboundUdp> inboundUdp;

    TailscaleClientConfig(
        String authKey,
        String hostname,
        String controlUrl,
        boolean ephemeral,
        String stateDirName,
        Path resolvedStateDir,
        List<TcpForward> forwards,
        List<InboundTcp> inboundTcp,
        List<InboundUdp> inboundUdp
    ) {
        this.authKey = authKey == null ? "" : authKey;
        this.hostname = Objects.requireNonNull(hostname, "hostname");
        this.controlUrl = controlUrl == null ? "" : controlUrl;
        this.ephemeral = ephemeral;
        this.stateDirName = Objects.requireNonNull(stateDirName, "stateDirName");
        this.resolvedStateDir = Objects.requireNonNull(resolvedStateDir, "resolvedStateDir");
        this.forwards = List.copyOf(forwards);
        this.inboundTcp = List.copyOf(inboundTcp);
        this.inboundUdp = List.copyOf(inboundUdp);
    }

    String authKey() {
        return authKey;
    }

    String hostname() {
        return hostname;
    }

    String controlUrl() {
        return controlUrl;
    }

    boolean ephemeral() {
        return ephemeral;
    }

    String stateDirName() {
        return stateDirName;
    }

    Path resolvedStateDir() {
        return resolvedStateDir;
    }

    List<TcpForward> forwards() {
        return forwards;
    }

    List<InboundTcp> inboundTcp() {
        return inboundTcp;
    }

    List<InboundUdp> inboundUdp() {
        return inboundUdp;
    }

    Set<String> secrets() {
        return authKey.isEmpty() ? Set.of() : Set.of(authKey);
    }

    /**
     * Validates parsed INI sections (after applying environment overrides) into a {@link TailscaleClientConfig}.
     */
    static TailscaleClientConfig validate(
        List<StrictIniParser.Section> sections,
        StateDirResolver stateDirResolver
    ) throws ConfigIssueException {
        StrictIniParser.Section tsSection = null;
        List<StrictIniParser.Section> forwardSections = new ArrayList<>();
        List<StrictIniParser.Section> inboundTcpSections = new ArrayList<>();
        List<StrictIniParser.Section> inboundUdpSections = new ArrayList<>();

        for (StrictIniParser.Section section : sections) {
            if (StrictIniParser.TAILSCALE.equals(section.name())) {
                if (tsSection != null) {
                    throw new ConfigIssueException("Multiple [Tailscale] sections are not permitted");
                }
                tsSection = section;
            } else if (StrictIniParser.TCP_FORWARD.equals(section.name())) {
                forwardSections.add(section);
            } else if (StrictIniParser.INBOUND_TCP.equals(section.name())) {
                inboundTcpSections.add(section);
            } else if (StrictIniParser.INBOUND_UDP.equals(section.name())) {
                inboundUdpSections.add(section);
            } else {
                throw new ConfigIssueException("Unsupported section: [" + section.name() + "]");
            }
        }

        if (tsSection == null) {
            throw new ConfigIssueException("Missing required [Tailscale] section");
        }

        Map<String, String> tsValues = tsSection.values();
        for (String key : tsValues.keySet()) {
            if (!ALLOWED_TAILSCALE_KEYS.contains(key)) {
                throw new ConfigIssueException(
                    "Unknown or disallowed directive '" + key + "' in [Tailscale] section"
                );
            }
        }

        String authKey = validateAuthKey(tsValues.get("authkey"));
        String hostname = validateHostname(tsValues.get("hostname"));
        String controlUrl = validateControlUrl(tsValues.get("controlurl"));
        boolean ephemeral = validateBoolean(tsValues.get("ephemeral"), "Ephemeral", false);
        String stateDirName = validateStateDirName(tsValues.get("statedir"));
        Path resolvedStateDir = stateDirResolver.resolveAndEnsure(stateDirName);

        List<TcpForward> forwards = new ArrayList<>(forwardSections.size());
        Set<String> seenBinds = new LinkedHashSet<>();
        for (int i = 0; i < forwardSections.size(); i++) {
            StrictIniParser.Section fwdSection = forwardSections.get(i);
            Map<String, String> vals = fwdSection.values();
            for (String key : vals.keySet()) {
                if (!ALLOWED_FORWARD_KEYS.contains(key)) {
                    throw new ConfigIssueException(
                        "Unknown directive '" + key + "' in [TCPForward] section #" + (i + 1)
                    );
                }
            }
            String rawBind = vals.get("bindaddress");
            String rawTarget = vals.get("target");
            if (rawBind == null || rawBind.isEmpty()) {
                throw new ConfigIssueException("[TCPForward] section #" + (i + 1) + " is missing BindAddress");
            }
            if (rawTarget == null || rawTarget.isEmpty()) {
                throw new ConfigIssueException("[TCPForward] section #" + (i + 1) + " is missing Target");
            }

            HostPort bind = NetworkSyntax.hostPort(rawBind, false);
            if (bind == null || !bind.isNumericLoopback()) {
                throw new ConfigIssueException(
                    "[TCPForward] section #" + (i + 1)
                        + " BindAddress must be a numeric loopback address (127.0.0.0/8 or [::1]) with port 1-65535"
                );
            }
            if (!seenBinds.add(bind.toString())) {
                throw new ConfigIssueException(
                    "[TCPForward] section #" + (i + 1) + " duplicates an earlier loopback BindAddress"
                );
            }

            HostPort target = NetworkSyntax.hostPort(rawTarget, true);
            if (target == null || target.isUnspecified() || target.isLoopbackOrLocalhost()) {
                throw new ConfigIssueException(
                    "[TCPForward] section #" + (i + 1)
                        + " Target must be a valid non-loopback tailnet IP:port or hostname:port"
                );
            }
            forwards.add(new TcpForward(bind, target));
        }

        return new TailscaleClientConfig(
            authKey,
            hostname,
            controlUrl,
            ephemeral,
            stateDirName,
            resolvedStateDir,
            forwards,
            validateInbound(inboundTcpSections, "[InboundTCP]", InboundTcp::new),
            validateInbound(inboundUdpSections, "[InboundUDP]", InboundUdp::new)
        );
    }

    @FunctionalInterface
    private interface InboundEntryFactory<T> {
        T create(int listenPort, HostPort target);
    }

    /**
     * Validates every section but returns only the enabled ones, so disabled sections never reach the snapshot.
     * Only enabled sections compete for a {@code ListenPort}.
     */
    private static <T> List<T> validateInbound(
        List<StrictIniParser.Section> sections,
        String sectionTitle,
        InboundEntryFactory<T> factory
    ) throws ConfigIssueException {
        List<T> entries = new ArrayList<>(sections.size());
        Set<Integer> seenPorts = new HashSet<>();
        for (int i = 0; i < sections.size(); i++) {
            String label = sectionTitle + " section #" + (i + 1);
            Map<String, String> vals = sections.get(i).values();
            for (String key : vals.keySet()) {
                if (!ALLOWED_INBOUND_KEYS.contains(key)) {
                    throw new ConfigIssueException("Unknown directive '" + key + "' in " + label);
                }
            }
            String rawEnabled = vals.get("enabled");
            if (rawEnabled != null && rawEnabled.isEmpty()) { // Never open a port because of a blank value.
                throw new ConfigIssueException(label + " Enabled must be 'true' or 'false'");
            }
            boolean enabled = validateBoolean(rawEnabled, label + " Enabled", true);
            String rawPort = vals.get("listenport");
            String rawTarget = vals.get("target");
            if (rawPort == null || rawPort.isEmpty()) {
                throw new ConfigIssueException(label + " is missing ListenPort");
            }
            if (rawTarget == null || rawTarget.isEmpty()) {
                throw new ConfigIssueException(label + " is missing Target");
            }
            Integer port = NetworkSyntax.decimal(rawPort, 1, 65535);
            if (port == null) {
                throw new ConfigIssueException(label + " ListenPort must be a plain port number between 1 and 65535");
            }
            if (enabled && !seenPorts.add(port)) {
                throw new ConfigIssueException(label + " duplicates an earlier ListenPort");
            }
            HostPort target = NetworkSyntax.hostPort(rawTarget, false);
            if (target == null || !target.isNumericLoopback()) {
                throw new ConfigIssueException(
                    label + " Target must be a numeric loopback address (127.0.0.0/8 or [::1]) with port 1-65535"
                );
            }
            if (enabled) {
                entries.add(factory.create(port, target));
            }
        }
        return entries;
    }

    @FunctionalInterface
    interface StateDirResolver {
        Path resolveAndEnsure(String relativeStateDir) throws ConfigIssueException;
    }

    private static String validateAuthKey(String raw) throws ConfigIssueException {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c <= 0x20 || c >= 0x7f) {
                throw new ConfigIssueException("AuthKey must not contain whitespace, control, or non-ASCII characters");
            }
        }
        String upper = raw.toUpperCase(Locale.ROOT);
        if (upper.contains("REPLACE_WITH")
            || upper.contains("YOUR_AUTH")
            || upper.contains("CHANGEME")
            || upper.equals("PLACEHOLDER")) {
            throw new ConfigIssueException("AuthKey is still a placeholder value");
        }
        return raw;
    }

    private static String validateHostname(String raw) throws ConfigIssueException {
        if (raw == null || raw.isEmpty()) {
            return DEFAULT_HOSTNAME;
        }
        String canonical = NetworkSyntax.singleDnsLabel(raw);
        if (canonical == null) {
            throw new ConfigIssueException(
                "Hostname must be a single DNS label (1-63 ASCII letters, digits, or hyphens)"
            );
        }
        return canonical;
    }

    private static String validateControlUrl(String raw) throws ConfigIssueException {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c <= 0x20 || c >= 0x7f) {
                throw new ConfigIssueException("ControlURL must not contain whitespace or control characters");
            }
        }
        URI uri;
        try {
            uri = URI.create(raw);
        } catch (IllegalArgumentException e) {
            throw new ConfigIssueException("ControlURL must be a valid https:// URL");
        }
        if (uri.getScheme() == null || !uri.getScheme().equalsIgnoreCase("https")) {
            throw new ConfigIssueException("ControlURL must use the https:// scheme");
        }
        if (uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new ConfigIssueException("ControlURL must not contain userinfo, query parameters, or fragments");
        }
        String rawAuthority = uri.getRawAuthority();
        if (rawAuthority == null || rawAuthority.isEmpty()) {
            throw new ConfigIssueException("ControlURL must specify a valid host");
        }
        String host = uri.getHost();
        if (host == null || host.isEmpty()) {
            throw new ConfigIssueException("ControlURL must specify a valid host");
        }
        String unbracketed = (host.startsWith("[") && host.endsWith("]"))
            ? host.substring(1, host.length() - 1)
            : host;
        String ip = NetworkSyntax.ip(unbracketed);
        if (ip != null) {
            if (ip.equals("0.0.0.0") || ip.equals("::")) {
                throw new ConfigIssueException("ControlURL host must not be an unspecified IP address");
            }
        } else if (NetworkSyntax.hostname(unbracketed) == null) {
            throw new ConfigIssueException("ControlURL host is not a valid hostname or IP address");
        }
        int port = uri.getPort();
        if (port != -1 && (port < 1 || port > 65535)) {
            throw new ConfigIssueException("ControlURL port must be between 1 and 65535");
        }
        // Reject leading-zero or empty ports in raw authority (e.g. https://host:0443 or https://host:)
        int colonIdx = host.startsWith("[") ? rawAuthority.indexOf("]:") : rawAuthority.indexOf(':');
        if (colonIdx >= 0) {
            String portPart = host.startsWith("[")
                ? rawAuthority.substring(colonIdx + 2)
                : rawAuthority.substring(colonIdx + 1);
            if (NetworkSyntax.decimal(portPart, 1, 65535) == null) {
                throw new ConfigIssueException("ControlURL port must be a plain decimal integer between 1 and 65535");
            }
        }
        return raw;
    }

    private static boolean validateBoolean(String raw, String fieldName, boolean defaultValue)
        throws ConfigIssueException {
        if (raw == null || raw.isEmpty()) {
            return defaultValue;
        }
        if ("true".equalsIgnoreCase(raw)) {
            return true;
        }
        if ("false".equalsIgnoreCase(raw)) {
            return false;
        }
        throw new ConfigIssueException(fieldName + " must be 'true' or 'false'");
    }

    private static String validateStateDirName(String raw) throws ConfigIssueException {
        if (raw == null || raw.isEmpty()) {
            return DEFAULT_STATE_DIR;
        }
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c < 0x20 || c >= 0x7f) {
                throw new ConfigIssueException("StateDir must not contain control or non-ASCII characters");
            }
        }
        return raw;
    }

    /**
     * Renders the canonical JSON runtime snapshot consumed by {@code tsbridge -config <path>}.
     */
    String renderRuntimeJson() {
        StringBuilder sb = new StringBuilder(256);
        sb.append("{\n");
        sb.append("  \"hostname\": ").append(jsonString(hostname)).append(",\n");
        sb.append("  \"stateDir\": ").append(jsonString(resolvedStateDir.toAbsolutePath().toString())).append(",\n");
        sb.append("  \"authKey\": ").append(jsonString(authKey)).append(",\n");
        sb.append("  \"controlUrl\": ").append(jsonString(controlUrl)).append(",\n");
        sb.append("  \"ephemeral\": ").append(ephemeral).append(",\n");
        sb.append("  \"forwards\": [");
        if (!forwards.isEmpty()) {
            sb.append('\n');
            for (int i = 0; i < forwards.size(); i++) {
                TcpForward fwd = forwards.get(i);
                sb.append("    {\"bindAddress\": ").append(jsonString(fwd.bindAddress().toString()))
                    .append(", \"target\": ").append(jsonString(fwd.target().toString())).append('}');
                if (i + 1 < forwards.size()) {
                    sb.append(',');
                }
                sb.append('\n');
            }
            sb.append("  ");
        }
        sb.append(']');
        if (!inboundTcp.isEmpty()) {
            sb.append(",\n  \"inboundTcp\": [\n");
            for (int i = 0; i < inboundTcp.size(); i++) {
                InboundTcp entry = inboundTcp.get(i);
                sb.append("    {\"listenPort\": ").append(entry.listenPort())
                    .append(", \"target\": ").append(jsonString(entry.target().toString())).append('}');
                if (i + 1 < inboundTcp.size()) {
                    sb.append(',');
                }
                sb.append('\n');
            }
            sb.append("  ]");
        }
        if (!inboundUdp.isEmpty()) {
            sb.append(",\n  \"inboundUdp\": [\n");
            for (int i = 0; i < inboundUdp.size(); i++) {
                InboundUdp entry = inboundUdp.get(i);
                sb.append("    {\"listenPort\": ").append(entry.listenPort())
                    .append(", \"target\": ").append(jsonString(entry.target().toString())).append('}');
                if (i + 1 < inboundUdp.size()) {
                    sb.append(',');
                }
                sb.append('\n');
            }
            sb.append("  ]");
        }
        sb.append('\n');
        sb.append("}\n");
        return sb.toString();
    }

    static String jsonString(String value) {
        StringBuilder sb = new StringBuilder(value.length() + 2);
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
        return sb.toString();
    }
}
