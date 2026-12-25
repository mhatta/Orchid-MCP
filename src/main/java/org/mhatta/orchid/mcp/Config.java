package org.mhatta.orchid.mcp;

import java.io.File;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Settings, from the command line (which wins) or the environment.  Every
 * limit has a hard ceiling: a setting can make Orchid-MCP stricter than the
 * defaults, and looser only up to the ceiling.
 */
public final class Config {

    /** When Tor starts: at the first tool that needs it (default), or at once. */
    public enum StartMode { LAZY, EAGER }

    public static final int DEFAULT_TIMEOUT_SECONDS = 60;
    public static final int MAX_TIMEOUT_SECONDS = 180;
    public static final int DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
    public static final int MAX_RESPONSE_BYTES_CEILING = 16 * 1024 * 1024;
    public static final int DEFAULT_MAX_TEXT_CHARS = 50_000;
    public static final int MAX_TEXT_CHARS_CEILING = 500_000;
    public static final int DEFAULT_MAX_CONCURRENT = 4;
    public static final int MAX_CONCURRENT_CEILING = 8;
    public static final int DEFAULT_REQUESTS_PER_MINUTE = 30;
    public static final int REQUESTS_PER_MINUTE_CEILING = 120;
    public static final int MAX_REDIRECTS = 5;

    /*
     * Firefox ESR 153, the base of Tor Browser 16, on Windows.  Tor Browser
     * no longer reports one platform for all its users, so no value blends
     * in with every Tor user; a common browser's is still better than
     * "okhttp/5.x", which marks the request as a script.  Change it with
     * --user-agent.
     */
    public static final String DEFAULT_USER_AGENT =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:153.0) Gecko/20100101 Firefox/153.0";

    final File dataDirectory;
    final StartMode startMode;
    final int timeoutSeconds;
    final int maxResponseBytes;
    final int maxTextChars;
    final int maxConcurrent;
    final int requestsPerMinute;
    final Set<Integer> allowedPorts;
    final List<String> allowedHosts;
    final String userAgent;
    final boolean logInfo;
    final TorrcFile torrc;

    private Config(File dataDirectory, StartMode startMode, int timeoutSeconds, int maxResponseBytes,
            int maxTextChars, int maxConcurrent, int requestsPerMinute, Set<Integer> allowedPorts,
            List<String> allowedHosts, String userAgent, boolean logInfo, TorrcFile torrc) {
        this.dataDirectory = dataDirectory;
        this.startMode = startMode;
        this.timeoutSeconds = timeoutSeconds;
        this.maxResponseBytes = maxResponseBytes;
        this.maxTextChars = maxTextChars;
        this.maxConcurrent = maxConcurrent;
        this.requestsPerMinute = requestsPerMinute;
        this.allowedPorts = Collections.unmodifiableSet(allowedPorts);
        this.allowedHosts = List.copyOf(allowedHosts);
        this.userAgent = userAgent;
        this.logInfo = logInfo;
        this.torrc = torrc;
    }

    public File dataDirectory() { return dataDirectory; }

    /** These settings with another data directory: the one {@link DataDirectoryLock} gave this process. */
    public Config withDataDirectory(File dir) {
        return new Config(dir, startMode, timeoutSeconds, maxResponseBytes, maxTextChars, maxConcurrent,
                requestsPerMinute, allowedPorts, allowedHosts, userAgent, logInfo, torrc);
    }
    public StartMode startMode() { return startMode; }
    public int timeoutSeconds() { return timeoutSeconds; }
    public int maxResponseBytes() { return maxResponseBytes; }
    public int maxTextChars() { return maxTextChars; }
    public int maxConcurrent() { return maxConcurrent; }
    public int requestsPerMinute() { return requestsPerMinute; }
    public Set<Integer> allowedPorts() { return allowedPorts; }
    /** The hosts that may be reached, with their subdomains; empty for any (--allow-hosts). */
    public List<String> allowedHosts() { return allowedHosts; }
    public String userAgent() { return userAgent; }
    public boolean logInfo() { return logInfo; }
    /** Tor settings of the --config file; empty without one. */
    public TorrcFile torrc() { return torrc; }

    /** Thrown for a setting that cannot be used; the message says which and why. */
    public static final class ConfigException extends Exception {
        public ConfigException(String message) {
            super(message);
        }
    }

    public static final String USAGE = String.join("\n",
            "Usage: orchid-mcp [options]",
            "",
            "An MCP server (stdio) that fetches web pages and onion services through Tor.",
            "",
            "  --data-dir DIR          Orchid's data directory (ORCHID_MCP_DATA_DIR)",
            "  --config FILE           Tor settings, torrc-like: bridges, ExitNodes, ClientOnionAuthDir, ...",
            "  --start lazy|eager      start Tor at the first request (default) or at once (ORCHID_MCP_START)",
            "  --timeout SECONDS       time limit of one tool call, at most " + MAX_TIMEOUT_SECONDS
                    + " (default " + DEFAULT_TIMEOUT_SECONDS + ")",
            "  --max-response-bytes N  bytes read from a response, at most " + MAX_RESPONSE_BYTES_CEILING
                    + " (default " + DEFAULT_MAX_RESPONSE_BYTES + ")",
            "  --max-text-chars N      characters of text returned, at most " + MAX_TEXT_CHARS_CEILING
                    + " (default " + DEFAULT_MAX_TEXT_CHARS + ")",
            "  --max-concurrent N      requests at the same time, at most " + MAX_CONCURRENT_CEILING
                    + " (default " + DEFAULT_MAX_CONCURRENT + ")",
            "  --requests-per-minute N at most " + REQUESTS_PER_MINUTE_CEILING
                    + " (default " + DEFAULT_REQUESTS_PER_MINUTE + ")",
            "  --allow-ports LIST      destination ports, comma-separated (default 80,443)",
            "  --allow-hosts LIST      only these hosts and their subdomains, comma-separated",
            "                          (example.com,onion); default: any public host",
            "  --user-agent STRING     User-Agent header (default: Firefox ESR 153 on Windows)",
            "  --verbose               log Orchid's INFO messages to stderr (default: warnings only)",
            "  --help                  this text",
            "",
            "Each option can also be given as an environment variable: ORCHID_MCP_ and the option",
            "name in capitals with underscores, e.g. ORCHID_MCP_ALLOW_PORTS=80,443,8080.");

    public static Config defaults() {
        try {
            return parse(new String[0], Collections.<String, String>emptyMap());
        } catch (ConfigException e) {
            throw new IllegalStateException(e);
        }
    }

    /** @throws ConfigException for a bad value; {@code --help} gives a ConfigException with the usage */
    public static Config parse(String[] args, Map<String, String> env) throws ConfigException {
        final Map<String, String> values = new java.util.HashMap<>();
        // The environment first, so that the command line overrides it
        for (Map.Entry<String, String> e : env.entrySet()) {
            if (e.getKey().startsWith("ORCHID_MCP_")) {
                final String option = e.getKey().substring("ORCHID_MCP_".length())
                        .toLowerCase(Locale.ROOT).replace('_', '-');
                values.put(option, e.getValue());
            }
        }
        for (int i = 0; i < args.length; i++) {
            final String arg = args[i];
            if (arg.equals("--help") || arg.equals("-h")) {
                throw new ConfigException(USAGE);
            }
            if (arg.equals("--verbose")) {
                values.put("verbose", "true");
                continue;
            }
            if (!arg.startsWith("--")) {
                throw new ConfigException("Unexpected argument: " + arg + "\n\n" + USAGE);
            }
            String name = arg.substring(2);
            String value;
            final int eq = name.indexOf('=');
            if (eq >= 0) {
                value = name.substring(eq + 1);
                name = name.substring(0, eq);
            } else {
                if (i + 1 >= args.length) {
                    throw new ConfigException("Option --" + name + " needs a value");
                }
                value = args[++i];
            }
            values.put(name, value);
        }

        final Set<String> known = new TreeSet<>(java.util.Arrays.asList("data-dir", "start", "timeout",
                "max-response-bytes", "max-text-chars", "max-concurrent", "requests-per-minute",
                "allow-ports", "allow-hosts", "user-agent", "verbose", "config"));
        for (String name : values.keySet()) {
            if (!known.contains(name)) {
                throw new ConfigException("Unknown option: --" + name + "\n\n" + USAGE);
            }
        }

        final File dataDir = values.containsKey("data-dir")
                ? new File(values.get("data-dir")) : defaultDataDirectory(env);
        final StartMode start;
        final String s = values.getOrDefault("start", "lazy").toLowerCase(Locale.ROOT);
        if (s.equals("lazy")) {
            start = StartMode.LAZY;
        } else if (s.equals("eager")) {
            start = StartMode.EAGER;
        } else {
            throw new ConfigException("--start must be lazy or eager, not " + s);
        }
        final int timeout = intOption(values, "timeout", DEFAULT_TIMEOUT_SECONDS, 5, MAX_TIMEOUT_SECONDS);
        final int maxBytes = intOption(values, "max-response-bytes", DEFAULT_MAX_RESPONSE_BYTES, 1024,
                MAX_RESPONSE_BYTES_CEILING);
        final int maxChars = intOption(values, "max-text-chars", DEFAULT_MAX_TEXT_CHARS, 1000,
                MAX_TEXT_CHARS_CEILING);
        final int concurrent = intOption(values, "max-concurrent", DEFAULT_MAX_CONCURRENT, 1,
                MAX_CONCURRENT_CEILING);
        final int perMinute = intOption(values, "requests-per-minute", DEFAULT_REQUESTS_PER_MINUTE, 1,
                REQUESTS_PER_MINUTE_CEILING);
        final Set<Integer> ports = parsePorts(values.getOrDefault("allow-ports", "80,443"));
        final List<String> hosts = values.containsKey("allow-hosts")
                ? parseHosts(values.get("allow-hosts")) : List.of();
        final String ua = values.getOrDefault("user-agent", DEFAULT_USER_AGENT);
        if (ua.isEmpty() || ua.length() > 512 || !ua.chars().allMatch(c -> c >= 0x20 && c < 0x7F)) {
            throw new ConfigException("--user-agent must be 1 to 512 printable ASCII characters");
        }
        final boolean verbose = Boolean.parseBoolean(values.getOrDefault("verbose", "false"));
        final TorrcFile torrc = values.containsKey("config")
                ? TorrcFile.read(new File(values.get("config"))) : TorrcFile.empty();
        return new Config(dataDir, start, timeout, maxBytes, maxChars, concurrent, perMinute, ports, hosts, ua,
                verbose, torrc);
    }

    private static int intOption(Map<String, String> values, String name, int def, int min, int max)
            throws ConfigException {
        final String v = values.get(name);
        if (v == null) {
            return def;
        }
        final int n;
        try {
            n = Integer.parseInt(v.trim());
        } catch (NumberFormatException e) {
            throw new ConfigException("--" + name + " must be a number, not " + v);
        }
        if (n < min || n > max) {
            throw new ConfigException("--" + name + " must be from " + min + " to " + max + ", not " + n);
        }
        return n;
    }

    static Set<Integer> parsePorts(String list) throws ConfigException {
        final Set<Integer> ports = new TreeSet<>();
        for (String p : list.split(",")) {
            final String t = p.trim();
            if (t.isEmpty()) {
                continue;
            }
            final int port;
            try {
                port = Integer.parseInt(t);
            } catch (NumberFormatException e) {
                throw new ConfigException("--allow-ports: not a port number: " + t);
            }
            if (port < 1 || port > 65535) {
                throw new ConfigException("--allow-ports: out of range: " + port);
            }
            ports.add(port);
        }
        if (ports.isEmpty()) {
            throw new ConfigException("--allow-ports needs at least one port");
        }
        return ports;
    }

    /*
     * --allow-hosts: host names (with their subdomains) or address
     * literals, comma-separated; a leading dot is dropped, a name in
     * Unicode taken in its ASCII form.
     */
    static List<String> parseHosts(String list) throws ConfigException {
        final List<String> hosts = new java.util.ArrayList<>();
        for (String p : list.split(",")) {
            String t = p.trim().toLowerCase(Locale.ROOT);
            while (t.startsWith(".")) {
                t = t.substring(1);
            }
            if (t.isEmpty()) {
                continue;
            }
            final okhttp3.HttpUrl u = okhttp3.HttpUrl.parse("http://" + (t.indexOf(':') >= 0 ? "[" + t + "]" : t) + "/");
            if (u == null || t.indexOf('/') >= 0 || t.indexOf('@') >= 0) {
                throw new ConfigException("--allow-hosts: not a host name: " + t);
            }
            hosts.add(u.host());
        }
        if (hosts.isEmpty()) {
            throw new ConfigException("--allow-hosts needs at least one host");
        }
        return hosts;
    }

    /*
     * System properties under which the JDK itself connects to the network
     * while checking a TLS certificate: OCSP, CRL distribution points and
     * the CA issuers of the AIA extension (C17).  Those connections go
     * straight from this computer, around Tor, and tell which sites'
     * certificates are being checked.  All are off by default; given in
     * JAVA_OPTS, ORCHID_MCP_OPTS or JAVA_TOOL_OPTIONS they would be on.
     */
    static final List<String> DIRECT_FETCH_PROPERTIES = List.of("com.sun.net.ssl.checkRevocation",
            "ocsp.enable", "com.sun.security.enableCRLDP", "com.sun.security.enableAIAcaIssuers");

    /** Why the JVM's settings would take connections around Tor, or null if they would not. */
    public static String checkJvm(java.util.Properties props) {
        final List<String> on = new java.util.ArrayList<>();
        for (String p : DIRECT_FETCH_PROPERTIES) {
            if (Boolean.parseBoolean(props.getProperty(p, "false").trim())) {
                on.add(p);
            }
        }
        if (on.isEmpty()) {
            return null;
        }
        return "The JVM is set to check TLS certificates over the network itself (" + String.join(", ", on)
                + "=true): those connections would go around Tor.  Remove the setting (JAVA_OPTS, "
                + "ORCHID_MCP_OPTS, JAVA_TOOL_OPTIONS).";
    }

    /*
     * Per user, under the platform's place for application data.  Orchid
     * itself restricts the directory to its owner: it reveals the entry
     * guards.
     */
    static File defaultDataDirectory(Map<String, String> env) {
        final String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        final String home = System.getProperty("user.home", ".");
        if (os.startsWith("windows")) {
            final String local = env.get("LOCALAPPDATA");
            return new File(local != null ? local : home, "orchid-mcp");
        }
        if (os.startsWith("mac")) {
            return new File(home, "Library/Application Support/orchid-mcp");
        }
        final String xdg = env.get("XDG_DATA_HOME");
        if (xdg != null && new File(xdg).isAbsolute()) {
            return new File(xdg, "orchid-mcp");
        }
        return new File(home, ".local/share/orchid-mcp");
    }
}
