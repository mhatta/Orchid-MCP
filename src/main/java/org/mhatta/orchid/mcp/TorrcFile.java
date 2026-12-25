package org.mhatta.orchid.mcp;

import java.io.File;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import com.subgraph.orchid.TorClient;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.circuits.guards.Bridges;
import com.subgraph.orchid.config.TorConfigBridgeLine;
import com.subgraph.orchid.config.TorConfigProperties;

/**
 * Tor settings from a torrc-like file (--config): bridges, the countries
 * of exits, onion service client authorization, and Orchid's other options
 * as TorConfigProperties reads them ("UseBridges 1", "Bridge ...",
 * "ExitNodes {de},{nl}", "StrictNodes 1").  These are settings of the
 * user's, kept out of the tools' arguments: an agent cannot add a bridge
 * or a key.
 *
 * <p>The file is read and checked when the server starts; an option that
 * is unknown or has a bad value stops it, rather than being skipped.
 * The options that keep requests inside Tor and off the local network
 * cannot be set here (see {@link #FIXED}), and neither can those that have
 * a command-line option of their own.
 *
 * <p>"ClientOnionAuthDir DIR" is read as in Tor: every *.auth_private file
 * in DIR holds a line "&lt;address&gt;:descriptor:x25519:&lt;key&gt;".
 */
public final class TorrcFile {

    /* Canonical name (lower case) -> why it cannot be set here */
    static final Map<String, String> FIXED = Map.of(
            "datadirectory", "use --data-dir",
            "sockslistenaddress", "Orchid-MCP has no SOCKS port",
            "clientrejectinternaladdresses", "always on in Orchid-MCP",
            "clientrejectinternaladdress", "always on in Orchid-MCP",
            "enforcedistinctsubnets", "always on in Orchid-MCP",
            "safelogging", "always on in Orchid-MCP",
            "testingtornetwork", "for test networks only");

    private static final Pattern AUTH_LINE =
            Pattern.compile("([a-z2-7]{56})(?:\\.onion)?:descriptor:x25519:([A-Za-z2-7]{52})=*");

    /** A line of the file to hand to TorConfigProperties, with its number. */
    private record Line(int number, String text) {}

    private final List<Line> options;
    private final List<String[]> onionAuth;   // {address, key}

    private TorrcFile(List<Line> options, List<String[]> onionAuth) {
        this.options = options;
        this.onionAuth = onionAuth;
    }

    /** A file with no settings. */
    public static TorrcFile empty() {
        return new TorrcFile(Collections.emptyList(), Collections.emptyList());
    }

    /**
     * Reads and checks {@code file}.
     *
     * @throws Config.ConfigException naming the line and the problem (never
     *         the value: it may be a bridge line or a key)
     */
    public static TorrcFile read(File file) throws Config.ConfigException {
        final List<String> lines;
        try {
            lines = Files.readAllLines(file.toPath(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new Config.ConfigException("--config: cannot read " + file + " (" + e.getClass().getSimpleName() + ")");
        }
        final List<Line> options = new ArrayList<>();
        final List<String[]> onionAuth = new ArrayList<>();
        for (int i = 0; i < lines.size(); i++) {
            final String raw = lines.get(i);
            final int hash = raw.indexOf('#');
            final String s = (hash >= 0 ? raw.substring(0, hash) : raw).trim();
            if (s.isEmpty()) {
                continue;
            }
            final String[] nv = s.split("\\s+", 2);
            final String name = nv[0].toLowerCase(Locale.ROOT);
            final String where = "--config " + file.getName() + " line " + (i + 1) + ": ";
            if (FIXED.containsKey(name)) {
                throw new Config.ConfigException(where + nv[0] + " cannot be set here (" + FIXED.get(name) + ")");
            }
            if (name.equals("clientonionauthdir")) {
                if (nv.length < 2) {
                    throw new Config.ConfigException(where + "ClientOnionAuthDir needs a directory");
                }
                readAuthDir(new File(nv[1].trim()), where, onionAuth);
                continue;
            }
            options.add(new Line(i + 1, s));
        }
        warnIfReadableByOthers(file.toPath());
        final TorrcFile t = new TorrcFile(options, onionAuth);
        // Applied once to a client that is never started, to find bad options
        // now; closing it releases what it holds (Orchid 3.3.0)
        final List<String> problems;
        try (TorClient probe = new TorClient()) {
            problems = t.applyTo(probe.getConfig());
        }
        if (!problems.isEmpty()) {
            throw new Config.ConfigException("--config " + file.getName() + ": " + String.join("; ", problems));
        }
        return t;
    }

    private static void readAuthDir(File dir, String where, List<String[]> onionAuth) throws Config.ConfigException {
        final File[] files = dir.listFiles((d, n) -> n.endsWith(".auth_private"));
        if (files == null) {
            throw new Config.ConfigException(where + "ClientOnionAuthDir: not a directory: " + dir);
        }
        java.util.Arrays.sort(files);
        for (File f : files) {
            final List<String> lines;
            try {
                lines = Files.readAllLines(f.toPath(), StandardCharsets.US_ASCII);
            } catch (IOException e) {
                throw new Config.ConfigException(where + "cannot read " + f.getName());
            }
            for (String line : lines) {
                final String t = line.trim();
                if (t.isEmpty() || t.startsWith("#")) {
                    continue;
                }
                final java.util.regex.Matcher m = AUTH_LINE.matcher(t);
                if (!m.matches()) {
                    throw new Config.ConfigException(where + f.getName()
                            + " is not \"<address>:descriptor:x25519:<key>\"");
                }
                onionAuth.add(new String[] { m.group(1), m.group(2).toUpperCase(Locale.ROOT) });
            }
            warnIfReadableByOthers(f.toPath());
        }
    }

    /** Applies the settings to {@code config}; returns the problems, empty if none. */
    List<String> applyTo(TorConfig config) {
        final List<String> problems = new ArrayList<>();
        for (Line l : options) {
            final int bridgesBefore = config.getBridges().size();
            try {
                for (String p : TorConfigProperties.applyTorrc(config, new StringReader(l.text()))) {
                    problems.add("line " + l.number() + ": " + p.replaceFirst("^line 1: ", ""));
                }
            } catch (IOException e) {
                problems.add("line " + l.number() + ": unreadable");
            }
            final String weakened = weakens(config, l.text());
            if (weakened != null) {
                problems.add("line " + l.number() + ": " + weakened);
            }
            /*
             * Orchid takes a bridge line that it cannot use (a transport
             * that is not built in, such as snowflake; an obfs4 line without
             * cert=) and leaves it out only when Tor starts, with a warning.
             * Here it stops the server, as other bad values do.  Orchid's
             * reason does not repeat the line's arguments.
             */
            final List<TorConfigBridgeLine> bridges = config.getBridges();
            for (int i = bridgesBefore; i < bridges.size(); i++) {
                final String reason = Bridges.unusableReason(config, bridges.get(i));
                if (reason != null) {
                    problems.add("line " + l.number() + ": this bridge cannot be used: " + reason);
                }
            }
        }
        for (String[] a : onionAuth) {
            try {
                config.addOnionClientAuth(a[0], a[1]);
            } catch (RuntimeException e) {
                problems.add("a ClientOnionAuthDir key for " + a[0].substring(0, 8) + "... is not valid");
            }
        }
        return problems;
    }

    /*
     * An option that turns off what protects the user's anonymity, which
     * Orchid accepts (C10): entry guards, the padding of connections and
     * circuits.  (UseNTorHandshake is ignored by Orchid: ntor is always used.)  Such lines turn up in a torrc copied
     * from elsewhere; Orchid-MCP stops rather than run with them.  Judged
     * by the setting after the line, so that "0", "false" and the like are
     * all caught.  Returns why, or null.
     */
    static String weakens(TorConfig config, String line) {
        final String name = line.split("\\s+", 2)[0].toLowerCase(Locale.ROOT);
        final boolean off;
        switch (name) {
            case "useentryguards" -> off = !config.getUseEntryGuards();
            case "connectionpadding" -> off = !config.getConnectionPadding();
            case "circuitpadding" -> off = !config.getCircuitPadding();
            default -> off = false;
        }
        return off ? line.split("\\s+", 2)[0] + " is turned off here, which weakens anonymity; Orchid-MCP "
                + "does not run with it (remove the line)" : null;
    }

    /** The number of option lines and of onion service keys, for the start-up message. */
    public String summary() {
        return options.size() + (options.size() == 1 ? " option" : " options") + ", " + onionAuth.size()
                + (onionAuth.size() == 1 ? " onion service key" : " onion service keys");
    }

    /*
     * Bridge lines and client authorization keys are secrets: say so if
     * others can read the file (POSIX file systems only).
     */
    static void warnIfReadableByOthers(Path p) {
        try {
            final Set<PosixFilePermission> perms = Files.getPosixFilePermissions(p);
            if (perms.contains(PosixFilePermission.OTHERS_READ) || perms.contains(PosixFilePermission.GROUP_READ)) {
                System.err.println("orchid-mcp: warning: " + p.getFileName()
                        + " can be read by other users; it may hold bridges or keys (chmod 600)");
            }
        } catch (IOException | UnsupportedOperationException e) {
            // not a POSIX file system: nothing to say
        }
    }
}
