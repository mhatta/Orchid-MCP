package org.mhatta.orchid.mcp;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;

/**
 * Orchid-MCP against a Tor test network made by chutney (CI: the "chutney"
 * job; by hand: tools/chutney/run.sh).  Not a unit test: it needs the
 * network running, and JDK 21 (it installs a name resolver of its own).
 *
 * <pre>
 *   ./gradlew chutneyCheck -Pchutney.nodes=/path/to/chutney/net/nodes
 * </pre>
 *
 * It runs the server as an MCP client does, as a separate process spoken
 * to over standard input and output ({@link TestNetworkServer}: the real
 * server, with the test network's authorities), and serves a page on
 * 127.0.0.1:4747, where chutney's onion service forwards its port 5858.
 * Then:
 * <ul>
 * <li>tor_fetch reads the page through an exit of the test network, and
 *     through the onion service;</li>
 * <li>tor_onion_info reads the onion service's descriptor;</li>
 * <li>tor_circuits lists the circuits;</li>
 * <li>every line on the server's standard output is JSON-RPC;</li>
 * <li>the server's JVM never asked its resolver for the onion address or
 *     another name of the requests (the control: a lookup the server makes
 *     on purpose at start-up is seen, so the count works).</li>
 * </ul>
 * Exit status 0 if all passed.
 */
public final class ChutneyCheck {

    /* HiddenServicePort of chutney's hs-common.i: 5858 -> 127.0.0.1:4747 */
    private static final int ONION_PORT = 5858;
    private static final int PAGE_PORT = 4747;
    private static final long WAIT_MS = 5 * 60 * 1000;

    private final ObjectMapper json = new ObjectMapper();
    private final BlockingQueue<JsonNode> answers = new LinkedBlockingQueue<>();
    private final List<String> stderrLines = java.util.Collections.synchronizedList(new ArrayList<>());
    private volatile String badLine;
    private OutputStream toServer;
    private int nextId = 1;
    private boolean ok = true;

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: ChutneyCheck <chutney net/nodes directory>");
            System.exit(2);
        }
        System.exit(new ChutneyCheck().run(new File(args[0])) ? 0 : 1);
    }

    private boolean run(File nodes) throws Exception {
        // The control in this JVM: the resolver of the test sources is installed
        final String control = "orchid-mcp-control-" + UUID.randomUUID().toString().substring(0, 8) + ".invalid";
        try {
            InetAddress.getByName(control);
        } catch (UnknownHostException e) {
            // expected
        }
        check("the counting resolver is installed", CountingResolver.NAMES.contains(control));

        final File torrc = torrcWithAuthorities(nodes);
        final String onion = readOnionAddress(nodes);
        final String nonce = UUID.randomUUID().toString();
        final HttpServer page = HttpServer.create(new InetSocketAddress("127.0.0.1", PAGE_PORT), 0);
        page.createContext("/", ex -> {
            final byte[] body = ("<html><head><title>chutney</title></head><body><p>orchid-mcp check " + nonce
                    + "</p></body></html>").getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
            ex.sendResponseHeaders(200, body.length);
            try (OutputStream o = ex.getResponseBody()) {
                o.write(body);
            }
        });
        page.start();

        final Path data = Files.createTempDirectory("orchid-mcp-chutney");
        final String serverControl = "orchid-mcp-server-control-" + UUID.randomUUID().toString().substring(0, 8)
                + ".invalid";
        final ProcessBuilder pb = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-Dorchid.mcp.logLookups=true", "-Dorchid.mcp.controlLookup=" + serverControl,
                "-cp", System.getProperty("java.class.path"), TestNetworkServer.class.getName(),
                torrc.getPath(), "--data-dir", data.toString(), "--start", "eager", "--timeout", "120",
                "--allow-ports", PAGE_PORT + "," + ONION_PORT);
        final Process server = pb.start();
        toServer = server.getOutputStream();
        startReaders(server);
        try {
            call("initialize", "{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},"
                    + "\"clientInfo\":{\"name\":\"chutney-check\",\"version\":\"1\"}}", 30);
            notify("notifications/initialized");

            final String viaExit = fetchUntil("http://127.0.0.1:" + PAGE_PORT + "/", nonce);
            check("tor_fetch through an exit", viaExit != null && inside(viaExit, nonce));
            if (onion != null) {
                final String viaOnion = fetchUntil("http://" + onion + ":" + ONION_PORT + "/", nonce);
                check("tor_fetch of the onion service", viaOnion != null && inside(viaOnion, nonce));
                final String info = text(call("tools/call", "{\"name\":\"tor_onion_info\",\"arguments\":"
                        + "{\"address\":" + json.writeValueAsString(onion) + "}}", 150));
                log("tor_onion_info:\n" + info);
                check("tor_onion_info reads the descriptor", info.contains("Descriptor: found")
                        && info.contains("Introduction points: "));
            } else {
                log("no onion service in the network");
            }
            final String circuits = text(call("tools/call", "{\"name\":\"tor_circuits\",\"arguments\":{}}", 30));
            log("tor_circuits:\n" + circuits);
            check("tor_circuits lists circuits", circuits.contains("Circuit 1"));
            final String status = text(call("tools/call", "{\"name\":\"tor_status\",\"arguments\":{}}", 30));
            check("tor_status ready", status.contains("Tor: ready"));
        } finally {
            toServer.close();
            if (!server.waitFor(30, TimeUnit.SECONDS)) {
                log("the server did not end when its standard input closed");
                ok = false;
                server.destroyForcibly();
            }
            page.stop(0);
        }
        Thread.sleep(500);   // the last lines of the readers
        check("standard output is JSON-RPC only", badLine == null);
        if (badLine != null) {
            log("not JSON-RPC: " + badLine);
        }
        final List<String> lookups = new ArrayList<>();
        synchronized (stderrLines) {
            for (String l : stderrLines) {
                if (l.startsWith("[dns-lookup] ")) {
                    lookups.add(l.substring("[dns-lookup] ".length()).trim().toLowerCase(java.util.Locale.ROOT));
                }
            }
        }
        log("names the server looked up locally: " + lookups);
        check("the server's resolver count works (control)", lookups.contains(serverControl));
        check("no onion address looked up locally", lookups.stream().noneMatch(n -> n.endsWith(".onion")));
        check("no other name of a request looked up locally",
                lookups.stream().allMatch(n -> n.equals(serverControl)));
        check("the server ended normally", server.exitValue() == 0);
        log(ok ? "all passed" : "failed");
        return ok;
    }

    /* The page is between the markers, as the agent gets it */
    private static boolean inside(String text, String nonce) {
        final int b = text.indexOf(Tools.BEGIN_PREFIX);
        final int e = text.indexOf(Tools.END_PREFIX);
        final int n = text.indexOf(nonce);
        return b >= 0 && b < n && n < e;
    }

    /* tor_fetch until it returns the page: the network and the onion service may still be starting */
    private String fetchUntil(String url, String nonce) throws Exception {
        final long deadline = System.currentTimeMillis() + WAIT_MS;
        while (true) {
            final JsonNode r = call("tools/call", "{\"name\":\"tor_fetch\",\"arguments\":{\"url\":"
                    + json.writeValueAsString(url) + "}}", 150);
            final String t = text(r);
            if (!r.path("isError").asBoolean() && t.contains(nonce)) {
                log("fetched " + url);
                return t;
            }
            if (System.currentTimeMillis() > deadline) {
                log("gave up on " + url + ": " + t);
                return null;
            }
            log("not yet (" + url + "): " + t.lines().findFirst().orElse(""));
            Thread.sleep(10_000);
        }
    }

    private JsonNode call(String method, String params, int timeoutSeconds) throws Exception {
        final int id = nextId++;
        send("{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"method\":\"" + method + "\",\"params\":" + params + "}");
        final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(timeoutSeconds);
        while (true) {
            final JsonNode m = answers.poll(Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
            if (m == null) {
                throw new IOException("no answer to " + method + " in " + timeoutSeconds + " s");
            }
            if (m.path("id").asInt(-1) == id) {
                if (m.has("error")) {
                    throw new IOException(method + ": " + m.get("error"));
                }
                return m.path("result");
            }
        }
    }

    private void notify(String method) throws IOException {
        send("{\"jsonrpc\":\"2.0\",\"method\":\"" + method + "\"}");
    }

    private void send(String line) throws IOException {
        toServer.write((line + "\n").getBytes(StandardCharsets.UTF_8));
        toServer.flush();
    }

    private static String text(JsonNode result) {
        final JsonNode c = result.path("content");
        return c.size() > 0 ? c.get(0).path("text").asText() : "";
    }

    private void startReaders(Process p) {
        final Thread out = new Thread(() -> {
            try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) {
                    try {
                        final JsonNode m = json.readTree(line);
                        if (!"2.0".equals(m.path("jsonrpc").asText())) {
                            badLine = line;
                        }
                        answers.add(m);
                    } catch (IOException e) {
                        badLine = line;
                    }
                }
            } catch (IOException e) {
                // ended
            }
        }, "server stdout");
        final Thread err = new Thread(() -> {
            try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getErrorStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) {
                    stderrLines.add(line);
                    if (!line.startsWith("[dns-lookup] ")) {
                        System.err.println("server: " + line);
                    }
                }
            } catch (IOException e) {
                // ended
            }
        }, "server stderr");
        out.setDaemon(true);
        err.setDaemon(true);
        out.start();
        err.start();
    }

    /* A node's torrc with DirAuthority lines, which TestNetworkServer reads */
    static File torrcWithAuthorities(File nodes) throws IOException {
        final File[] dirs = nodes.listFiles();
        if (dirs == null) {
            throw new IOException("not a directory: " + nodes);
        }
        Arrays.sort(dirs);
        for (File d : dirs) {
            final File torrc = new File(d, "torrc");
            if (torrc.isFile() && Files.readAllLines(torrc.toPath()).stream().anyMatch(l -> l.startsWith("DirAuthority "))) {
                return torrc;
            }
        }
        throw new IOException("no DirAuthority lines under " + nodes);
    }

    /* The address of the first onion service of the network, or null */
    static String readOnionAddress(File nodes) throws IOException {
        final File[] dirs = nodes.listFiles();
        if (dirs == null) {
            return null;
        }
        Arrays.sort(dirs);
        for (File d : dirs) {
            final File hostname = new File(d, "hidden_service/hostname");
            if (hostname.isFile()) {
                final String line = Files.readAllLines(hostname.toPath()).get(0).trim();
                if (line.endsWith(".onion")) {
                    return line;
                }
            }
        }
        return null;
    }

    private void check(String what, boolean passed) {
        log((passed ? "ok: " : "FAILED: ") + what);
        ok &= passed;
    }

    private static void log(String s) {
        System.err.println("chutney-check: " + s);
    }
}
