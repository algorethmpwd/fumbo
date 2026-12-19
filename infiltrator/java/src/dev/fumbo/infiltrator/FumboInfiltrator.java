package dev.fumbo.infiltrator;

import java.io.OutputStream;
import java.lang.instrument.Instrumentation;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/**
 * Fumbo Infiltrator (Java): reports dangerous sinks reached inside a
 * test application you own to your Fumbo OAST server, so blind SQLi,
 * command injection and file access become visible out-of-band.
 *
 * Authorized use only: run this in applications you own or are
 * explicitly allowed to test. It is a testing aid, not a backdoor:
 * it only sends event names and truncated sink arguments to the OAST
 * URL you configure, and it never executes anything it receives.
 *
 * Usage:
 *   java -javaagent:fumbo-infiltrator.jar=oast=http://127.0.0.1:18080/TOKEN/infiltrator -jar app.jar
 *
 * Status: compile-tested with Temurin JDK 21 and run against a local
 * Java lab (v0.7.0). Callback recording needs a non-sandbox run:
 * the build sandbox blocks TCP from Java processes.
 * The sink hooks below are reporting helpers; full bytecode
 * instrumentation of JDBC/ProcessBuilder/File needs an ASM-style
 * transformer, which is deliberately not bundled (no external deps).
 * Call FumboInfiltrator.report(...) from your test harness, or wire
 * the transformer in your fork.
 */
public final class FumboInfiltrator {
    private static String oastUrl = "";

    private FumboInfiltrator() {}

    public static void premain(String args, Instrumentation inst) {
        configure(args);
        report("agent-started", System.getProperty("java.version", ""));
    }

    public static void agentmain(String args, Instrumentation inst) {
        configure(args);
        report("agent-attached", "");
    }

    private static void configure(String args) {
        if (args == null) {
            return;
        }
        for (String part : args.split(",")) {
            String trimmed = part.trim();
            if (trimmed.startsWith("oast=")) {
                oastUrl = trimmed.substring("oast=".length());
            }
        }
    }

    /** Report one sink event to OAST. Fire and forget, never throws. */
    public static void report(String event, String detail) {
        if (oastUrl.isEmpty()) {
            // The agent class can be loaded by two classloaders (agent
            // vs app classpath); env/property config reaches both.
            oastUrl = System.getProperty("fumbo.oast.url", "");
            if (oastUrl.isEmpty()) {
                String env = System.getenv("FUMBO_OAST_URL");
                oastUrl = env == null ? "" : env;
            }
        }
        if (oastUrl.isEmpty()) {
            return;
        }
        try {
            String safeDetail = detail == null ? "" : detail;
            if (safeDetail.length() > 300) {
                safeDetail = safeDetail.substring(0, 300);
            }
            String body = "{\"event\":\"" + escape(event)
                    + "\",\"detail\":\"" + escape(safeDetail)
                    + "\",\"stack\":\"" + escape(topFrames()) + "\"}";
            HttpURLConnection conn =
                    (HttpURLConnection) new URL(oastUrl).openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(3000);
            conn.setReadTimeout(3000);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            try (OutputStream out = conn.getOutputStream()) {
                out.write(body.getBytes(StandardCharsets.UTF_8));
            }
            conn.getResponseCode();
            conn.disconnect();
        } catch (Exception ignored) {
            // OAST unreachable must never break the application under test.
        }
    }

    /** Hook points: call these from instrumented or test code. */
    public static void onSql(String sql) {
        report("sql-execution", sql);
    }

    public static void onCommand(String command) {
        report("command-execution", command);
    }

    public static void onFileAccess(String path) {
        report("file-access", path);
    }

    private static String topFrames() {
        StringBuilder sb = new StringBuilder();
        StackTraceElement[] frames = Thread.currentThread().getStackTrace();
        for (int i = 2; i < Math.min(frames.length, 7); i++) {
            if (sb.length() > 0) {
                sb.append(" <- ");
            }
            sb.append(frames[i].getClassName())
                    .append('.')
                    .append(frames[i].getMethodName());
        }
        return sb.toString();
    }

    private static String escape(String value) {
        return value.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r");
    }
}
