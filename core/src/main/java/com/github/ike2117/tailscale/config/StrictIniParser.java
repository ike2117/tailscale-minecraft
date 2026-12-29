package com.github.ike2117.tailscale.config;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Strict INI parser for {@code tailscale.conf}.
 *
 * <p>Permits only {@code [Tailscale]}, {@code [TCPForward]}, {@code [InboundTCP]}, and {@code [InboundUDP]} sections.
 * Rejects other inbound/server/proxy sections, outbound UDP sections, unknown sections, top-level directives,
 * duplicate keys, non-ASCII outside comments, control characters, line continuations, and inline comments without
 * preceding whitespace. Errors name only the file label and line number — never raw line content.
 */
final class StrictIniParser {
    static final String TAILSCALE = "tailscale";
    static final String TCP_FORWARD = "tcpforward";
    static final String INBOUND_TCP = "inboundtcp";
    static final String INBOUND_UDP = "inboundudp";

    private static final Set<String> UDP_SECTIONS = Set.of(
        "udpforward", "udpproxytunnel", "udpclienttunnel", "udp"
    );
    private static final Set<String> INBOUND_OR_PROXY_SECTIONS = Set.of(
        "serve", "funnel", "server", "tcpserver", "tcpservertunnel",
        "udpserver", "udpservertunnel", "socks5", "http", "https", "proxy", "sni"
    );

    record Section(String name, int lineNumber, Map<String, String> values) {}

    private StrictIniParser() {}

    static List<Section> parse(String content, String fileLabel) throws ConfigIssueException {
        List<Section> sections = new ArrayList<>();
        Section current = null;

        String[] lines = content.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            int lineNo = i + 1;
            String rawLine = lines[i];
            if (rawLine.endsWith("\r")) {
                rawLine = rawLine.substring(0, rawLine.length() - 1);
            }
            String trimmed = trimAsciiSpaces(rawLine);
            if (trimmed.isEmpty() || trimmed.charAt(0) == '#' || trimmed.charAt(0) == ';') {
                continue;
            }
            if (trimmed.charAt(0) == '[') {
                String sectionName = parseSectionHeader(trimmed, fileLabel, lineNo);
                current = new Section(sectionName, lineNo, new LinkedHashMap<>());
                sections.add(current);
                continue;
            }
            if (current == null) {
                throw new ConfigIssueException(
                    "Directive outside of any section in " + fileLabel + " at line " + lineNo
                );
            }
            parseDirective(trimmed, current, fileLabel, lineNo);
        }
        return sections;
    }

    private static String parseSectionHeader(String line, String fileLabel, int lineNo) throws ConfigIssueException {
        int close = line.indexOf(']');
        if (close < 0) {
            throw new ConfigIssueException("Unclosed section header in " + fileLabel + " at line " + lineNo);
        }
        String headerPart = line.substring(1, close);
        String trailing = trimAsciiSpaces(line.substring(close + 1));
        if (!trailing.isEmpty() && trailing.charAt(0) != '#' && trailing.charAt(0) != ';') {
            throw new ConfigIssueException(
                "Unexpected trailing characters after section header in " + fileLabel + " at line " + lineNo
            );
        }
        ensureStrictAsciiNoControl(headerPart, fileLabel, lineNo);
        String rawName = trimAsciiSpaces(headerPart);
        if (rawName.isEmpty()) {
            throw new ConfigIssueException("Empty section name in " + fileLabel + " at line " + lineNo);
        }
        String normalized = rawName.toLowerCase(Locale.ROOT);
        if (TAILSCALE.equals(normalized)
            || TCP_FORWARD.equals(normalized)
            || INBOUND_TCP.equals(normalized)
            || INBOUND_UDP.equals(normalized)) {
            return normalized;
        }
        if (UDP_SECTIONS.contains(normalized)) {
            throw new ConfigIssueException(
                "UDP forwarding section at line " + lineNo + " in " + fileLabel
                    + " is not supported in v0.1; outbound UDP is unavailable, and inbound UDP uses [InboundUDP]"
            );
        }
        if (INBOUND_OR_PROXY_SECTIONS.contains(normalized)) {
            throw new ConfigIssueException(
                "Disallowed inbound/proxy section at line " + lineNo + " in " + fileLabel
                    + " (only [Tailscale], [TCPForward], [InboundTCP], and [InboundUDP] are allowed)"
            );
        }
        throw new ConfigIssueException(
            "Unknown section at line " + lineNo + " in " + fileLabel
                + " (only [Tailscale], [TCPForward], [InboundTCP], and [InboundUDP] are allowed)"
        );
    }

    private static void parseDirective(String line, Section section, String fileLabel, int lineNo)
        throws ConfigIssueException {
        int eq = line.indexOf('=');
        if (eq <= 0) {
            throw new ConfigIssueException(
                "Expected 'Key = Value' assignment in " + fileLabel + " at line " + lineNo
            );
        }
        String keyPart = line.substring(0, eq);
        String valueRaw = line.substring(eq + 1);

        ensureStrictAsciiNoControl(keyPart, fileLabel, lineNo);
        String key = trimAsciiSpaces(keyPart);
        if (key.isEmpty()) {
            throw new ConfigIssueException("Empty directive key in " + fileLabel + " at line " + lineNo);
        }
        for (int i = 0; i < key.length(); i++) {
            char c = key.charAt(i);
            boolean validKeyChar = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
            if (!validKeyChar) {
                throw new ConfigIssueException(
                    "Invalid directive key syntax in " + fileLabel + " at line " + lineNo
                );
            }
        }

        String valuePart = stripInlineComment(valueRaw, fileLabel, lineNo);
        ensureStrictAsciiNoControl(valuePart, fileLabel, lineNo);
        String value = trimAsciiSpaces(valuePart);
        if (value.endsWith("\\")) {
            throw new ConfigIssueException(
                "Line continuation is not permitted in " + fileLabel + " at line " + lineNo
            );
        }
        if ((value.startsWith("\"") && value.endsWith("\""))
            || (value.startsWith("'") && value.endsWith("'"))
            || (value.startsWith("`") && value.endsWith("`"))) {
            throw new ConfigIssueException(
                "Quoted directive values are not permitted in " + fileLabel + " at line " + lineNo
            );
        }

        String normalizedKey = key.toLowerCase(Locale.ROOT);
        if (section.values().containsKey(normalizedKey)) {
            throw new ConfigIssueException(
                "Duplicate directive in [" + section.name() + "] at line " + lineNo + " in " + fileLabel
            );
        }
        section.values().put(normalizedKey, value);
    }

    /**
     * Strips an inline {@code #} or {@code ;} comment only when preceded by an ASCII space or tab.
     * Rejects unspaced inline {@code #} or {@code ;} because different INI parsers split them inconsistently.
     */
    private static String stripInlineComment(String valueRaw, String fileLabel, int lineNo) throws ConfigIssueException {
        for (int i = 0; i < valueRaw.length(); i++) {
            char c = valueRaw.charAt(i);
            if (c == '#' || c == ';') {
                if (i == 0 || valueRaw.charAt(i - 1) == ' ' || valueRaw.charAt(i - 1) == '\t') {
                    return valueRaw.substring(0, i);
                }
                throw new ConfigIssueException(
                    "Inline comments must be preceded by whitespace in " + fileLabel + " at line " + lineNo
                );
            }
        }
        return valueRaw;
    }

    private static void ensureStrictAsciiNoControl(String text, String fileLabel, int lineNo) throws ConfigIssueException {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\t') {
                continue;
            }
            if (c < 0x20 || c >= 0x7f) {
                throw new ConfigIssueException(
                    "Non-ASCII or control character in " + fileLabel + " at line " + lineNo
                );
            }
        }
    }

    private static String trimAsciiSpaces(String s) {
        int start = 0;
        int end = s.length();
        while (start < end && (s.charAt(start) == ' ' || s.charAt(start) == '\t')) {
            start++;
        }
        while (end > start && (s.charAt(end - 1) == ' ' || s.charAt(end - 1) == '\t')) {
            end--;
        }
        return s.substring(start, end);
    }
}
