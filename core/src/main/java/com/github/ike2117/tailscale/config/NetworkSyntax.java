package com.github.ike2117.tailscale.config;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Strict, resolver-free address syntax. Every method returns the canonical spelling of a valid input,
 * or {@code null} if the input is invalid or could be interpreted differently by another parser.
 */
final class NetworkSyntax {
    private static final Pattern HOST_LABEL = Pattern.compile("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?");
    private static final Pattern NUMERIC_LABEL = Pattern.compile("[0-9]+|0[xX][0-9A-Fa-f]*");
    private static final int MAX_HOSTNAME_LENGTH = 253;

    /** A canonical host and port; {@code host} has no brackets. */
    record HostPort(String host, int port, boolean ipv6) {
        @Override
        public String toString() {
            return (ipv6 ? "[" + host + "]" : host) + ":" + port;
        }

        /** Strict numeric loopback: {@code 127.0.0.0/8} or {@code ::1}. */
        boolean isNumericLoopback() {
            return ipv6 ? host.equals("::1") : isIpv4(host) && host.startsWith("127.");
        }

        /** Whether this host is loopback either numerically or via {@code localhost}. */
        boolean isLoopbackOrLocalhost() {
            return isNumericLoopback() || host.equals("localhost") || host.endsWith(".localhost");
        }

        /** Whether this host is the unspecified wildcard address ({@code 0.0.0.0} or {@code ::}). */
        boolean isUnspecified() {
            return ipv6 ? host.equals("::") : host.equals("0.0.0.0");
        }
    }

    private NetworkSyntax() {}

    /** Parses {@code IPv4:port}, {@code [IPv6]:port} or, if {@code allowHostname}, {@code hostname:port}. */
    static HostPort hostPort(String value, boolean allowHostname) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        String host;
        String portText;
        boolean bracketed = value.startsWith("[");
        if (bracketed) {
            int close = value.indexOf("]:");
            if (close < 0) {
                return null;
            }
            host = ipv6(value.substring(1, close));
            portText = value.substring(close + 2);
        } else {
            int colon = value.indexOf(':');
            if (colon < 0) {
                return null;
            }
            host = value.substring(0, colon);
            portText = value.substring(colon + 1);
            if (!isIpv4(host)) {
                host = allowHostname ? hostname(host) : null;
            }
        }
        Integer port = decimal(portText, 1, 65535);
        return host == null || port == null ? null : new HostPort(host, port, bracketed);
    }

    /** Validates a single DNS hostname label (1-63 ASCII alphanumerics/hyphens), returning lowercase or {@code null}. */
    static String singleDnsLabel(String value) {
        if (value == null || value.isEmpty() || value.length() > 63) {
            return null;
        }
        return HOST_LABEL.matcher(value).matches() ? value.toLowerCase(Locale.ROOT) : null;
    }

    /** Canonical unbracketed IP address, or {@code null}. */
    static String ip(String value) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        return isIpv4(value) ? value : ipv6(value);
    }

    /**
     * Plain decimal integer in range. Leading zeros and signs are rejected because parsers such as Go
     * or C may interpret leading zeros as octal.
     */
    static Integer decimal(String value, int min, int max) {
        if (value == null || value.isEmpty() || value.length() > 10 || (value.length() > 1 && value.charAt(0) == '0')) {
            return null;
        }
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) < '0' || value.charAt(i) > '9') {
                return null;
            }
        }
        long number = Long.parseLong(value);
        return number >= min && number <= max ? (int) number : null;
    }

    static boolean isIpv4(String value) {
        if (value == null) {
            return false;
        }
        String[] octets = value.split("\\.", -1);
        if (octets.length != 4) {
            return false;
        }
        for (String octet : octets) {
            if (decimal(octet, 0, 255) == null) {
                return false;
            }
        }
        return true;
    }

    /** RFC 1123 host name, lower-cased. Names ending in a numeric label are rejected as malformed IPv4. */
    static String hostname(String value) {
        if (value == null || value.isEmpty() || value.length() > MAX_HOSTNAME_LENGTH) {
            return null;
        }
        String[] labels = value.split("\\.", -1);
        for (String label : labels) {
            if (!HOST_LABEL.matcher(label).matches()) {
                return null;
            }
        }
        return NUMERIC_LABEL.matcher(labels[labels.length - 1]).matches() ? null : value.toLowerCase(Locale.ROOT);
    }

    /** RFC 5952 spelling of an IPv6 address; zones and IPv4-mapped addresses are rejected. */
    static String ipv6(String value) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        int gap = value.indexOf("::");
        int[] groups = new int[8];
        if (gap < 0) {
            if (parseGroups(value, groups, true) != 8) {
                return null;
            }
        } else {
            int[] tail = new int[8];
            int headCount = parseGroups(value.substring(0, gap), groups, false);
            int tailCount = parseGroups(value.substring(gap + 2), tail, true);
            if (headCount < 0 || tailCount < 0 || headCount + tailCount > 7) {
                return null;
            }
            System.arraycopy(tail, 0, groups, 8 - tailCount, tailCount);
        }
        if ((groups[0] | groups[1] | groups[2] | groups[3] | groups[4]) == 0 && groups[5] == 0xffff) {
            return null;
        }
        return formatIpv6(groups);
    }

    /** Fills {@code out} from colon-separated groups; returns their number, or {@code -1} if malformed. */
    private static int parseGroups(String text, int[] out, boolean allowIpv4Suffix) {
        if (text.isEmpty()) {
            return 0;
        }
        String[] parts = text.split(":", -1);
        int count = 0;
        for (int i = 0; i < parts.length; i++) {
            String part = parts[i];
            if (allowIpv4Suffix && i == parts.length - 1 && isIpv4(part)) {
                if (count > 6) {
                    return -1;
                }
                String[] octets = part.split("\\.");
                out[count++] = Integer.parseInt(octets[0]) << 8 | Integer.parseInt(octets[1]);
                out[count++] = Integer.parseInt(octets[2]) << 8 | Integer.parseInt(octets[3]);
                continue;
            }
            if (count > 7 || part.isEmpty() || part.length() > 4) {
                return -1;
            }
            int group = 0;
            for (int c = 0; c < part.length(); c++) {
                char ch = part.charAt(c);
                int digit = ch < 128 ? Character.digit(ch, 16) : -1;
                if (digit < 0) {
                    return -1;
                }
                group = group << 4 | digit;
            }
            out[count++] = group;
        }
        return count;
    }

    private static String formatIpv6(int[] groups) {
        int bestStart = -1;
        int bestLength = 1; // a single zero group is not compressed
        for (int i = 0; i < 8; i++) {
            int end = i;
            while (end < 8 && groups[end] == 0) {
                end++;
            }
            if (end - i > bestLength) {
                bestStart = i;
                bestLength = end - i;
            }
            i = Math.max(i, end);
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            if (i == bestStart) {
                sb.append("::");
                i += bestLength - 1;
                continue;
            }
            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != ':') {
                sb.append(':');
            }
            sb.append(Integer.toHexString(groups[i]));
        }
        return sb.toString();
    }
}
