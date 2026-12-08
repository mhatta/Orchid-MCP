package org.mhatta.orchid.mcp;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * The server as an MCP client starts it: a separate process, spoken to on
 * its standard input and output.  Every byte on standard output must be a
 * JSON-RPC message: a stray line from a library would break the client.
 * Tor is not started (lazy start, and no tool here needs the network), so
 * the test uses no network.
 */
public class StdioProcessTest {

    @Rule
    public final TemporaryFolder tmp = new TemporaryFolder();

    private static final String[] REQUESTS = {
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\","
                + "\"capabilities\":{},\"clientInfo\":{\"name\":\"test\",\"version\":\"1\"}}}",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"tor_status\",\"arguments\":{}}}",
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"tor_circuits\",\"arguments\":{}}}",
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"tor_fetch\","
                + "\"arguments\":{\"url\":\"http://169.254.169.254/latest/meta-data/\"}}}",
    };

    @Test
    public void standardOutputCarriesOnlyJsonRpc() throws Exception {
        final Path data = tmp.newFolder("data").toPath();
        final ProcessBuilder pb = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp", System.getProperty("orchid.mcp.testClasspath", System.getProperty("java.class.path")),
                Main.class.getName(), "--data-dir", data.toString());
        final Process p = pb.start();
        final ByteArrayOutputStream stderr = new ByteArrayOutputStream();
        final Thread errReader = new Thread(() -> {
            try {
                p.getErrorStream().transferTo(stderr);
            } catch (java.io.IOException e) {
                // the process ended
            }
        });
        errReader.start();

        final ObjectMapper json = new ObjectMapper();
        final List<JsonNode> messages = new ArrayList<>();
        // Not a resource of the try: it is closed in the middle, to end the server
        final OutputStream in = p.getOutputStream();
        try (BufferedReader out = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            for (String r : REQUESTS) {
                in.write((r + "\n").getBytes(StandardCharsets.UTF_8));
            }
            in.flush();
            String line;
            while (messages.size() < 5 && (line = out.readLine()) != null) {
                final JsonNode m;
                try {
                    m = json.readTree(line);
                } catch (java.io.IOException e) {
                    fail("not JSON on standard output: " + line);
                    return;
                }
                assertEquals(line, "2.0", m.path("jsonrpc").asText());
                messages.add(m);
            }
            in.close();     // the client is done: the server ends
            assertTrue("the server did not end", p.waitFor(30, TimeUnit.SECONDS));
            assertEquals("output after the last answer", null, out.readLine());
        } finally {
            p.destroyForcibly();
            errReader.join(5000);
        }
        assertEquals(0, p.exitValue());
        assertEquals(5, messages.size());

        // Answers may come in any order
        final java.util.Map<Integer, JsonNode> byId = new java.util.HashMap<>();
        for (JsonNode m : messages) {
            byId.put(m.path("id").asInt(), m.path("result"));
        }
        assertEquals(6, byId.get(2).path("tools").size());
        final String status = byId.get(3).path("content").get(0).path("text").asText();
        assertTrue(status, status.contains("Tor: not started"));
        assertTrue(byId.get(4).path("content").get(0).path("text").asText().contains("not started"));
        // Refused before Tor starts
        assertTrue(byId.get(5).path("isError").asBoolean());

        final String err = stderr.toString(StandardCharsets.UTF_8);
        assertTrue(err, err.contains("ready on stdio"));
    }
}
