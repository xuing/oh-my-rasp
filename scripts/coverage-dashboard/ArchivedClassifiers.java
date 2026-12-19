package io.ohmyrasp.agent.backport;

import io.ohmyrasp.agent.file.HostReadPath;
import io.ohmyrasp.agent.java8.Java8RaspLine;
import io.ohmyrasp.agent.java11.Java11RaspLine;
import io.ohmyrasp.agent.java17.Java17RaspLine;
import io.ohmyrasp.agent.serialization.StreamTypeNames;
import io.ohmyrasp.agent.rules.request.HttpRequestView;
import io.ohmyrasp.agent.rules.request.RequestConfigPayloadRules;
import io.ohmyrasp.agent.rules.request.RequestExpressionRules;
import io.ohmyrasp.agent.sql.JdbcCodeLoadingRules;
import io.ohmyrasp.agent.sql.SqlStatement;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/**
 * Calls the packaged classifiers in their own package. The input language contains only
 * literal strings. Never resolve a class, open an archived path, parse XML or perform a lookup.
 */
public final class ArchivedClassifiers {
    // An isolated field is not a reconstruction of a request. Leave the URL,
    // method and headers empty so a route cannot supply a missing signal.
    private record Field(Map<String, List<String>> parameters) implements HttpRequestView {
        public boolean active() { return true; }
        public String uri() { return ""; }
        public String method() { return ""; }
        public String body() { return ""; }
        public String query() { return ""; }
        public String headerValue(String name) { return ""; }
        public Map<String, String> headers() { return Map.of(); }
    }

    private static String evaluate(String kind, String text) throws Exception {
        switch (kind) {
            case "config-field", "expression-field":
                int split = text.indexOf('\t');
                if (split < 1 || split >= 64 || text.lastIndexOf('\t') != split
                        || text.length() - split - 1 >= 256 || text.substring(split + 1).isBlank()) {
                    throw new IllegalArgumentException("Incomplete recorded field");
                }
                var input = new Field(Map.of(text.substring(0, split), List.of(text.substring(split + 1))));
                var hit = kind.equals("config-field") ? RequestConfigPayloadRules.dynamicScriptConfig(input)
                                                       : RequestExpressionRules.expressionParameter(input);
                return hit == null ? "-" : hit.family;
            case "derby-statement":
                if (text.length() >= 1200 || text.isBlank()) throw new IllegalArgumentException("Incomplete statement");
                return JdbcCodeLoadingRules.isDerbyJarSqlOperation(new SqlStatement(text)) ? "sql_derby_code_execution" : "-";
            case "process-stack":
                // ProcessStart in JFR has class/method metadata, not live Java frames.
                // Only class names are consumed by this predicate. No command is passed in.
                String[] owners = text.split("\\n");
                StackTraceElement[] frames = new StackTraceElement[owners.length];
                for (int i = 0; i < owners.length; i++) {
                    frames[i] = new StackTraceElement(owners[i], "", null, -1);
                }
                return BackportProcessNetworkHooks.isGroovyScriptStack(frames) ? "script_evaluation" : "-";
            case "type":
                return StreamTypeNames.listed(text) ? "listed" : "-";
            case "read":
                return HostReadPath.isProtectedHostFile(HostReadPath.location(text)) ? "protected" : "-";
            case "path":
                String path = BackportRequestClassifier.confusingRequestPath(text);
                if (path.isEmpty()) return "-";
                return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(path.getBytes(StandardCharsets.UTF_8)));
        }
        // The measured JAR may return either a nested or a top-level Finding.
        var finding = switch (kind) {
            // Classification only. Never load an engine, JDBC driver or naming provider.
            case "script-text" -> BackportDeserExpressionHooks.classifyScriptEval(text);
            case "jdbc-text" -> BackportSqlHooks.classifyJdbcUrl(text);
            case "lookup-field" -> BackportProcessNetworkHooks.classifyJndiLookup(text, "declared_lookup");
            case "java-source" -> BackportDeserExpressionHooks.classifyJavaCompilation("javac", text);
            case "write" -> BackportFileHooks.classifyFileWrite(text);
            case "upload" -> BackportFileHooks.classifyFileUpload(text);
            case "entity" -> {
                int space = text.indexOf(' ');
                yield BackportDeserExpressionHooks.classifyXxeEntity(
                    text.substring(0, space), text.substring(space + 1), null);
            }
            case "naming" -> BackportProcessNetworkHooks.classifyJndiLookup(text, "declared_lookup");
            default -> throw new IllegalArgumentException("Unknown classifier");
        };
        return finding == null ? "-" : finding.algorithm;
    }

    public static void main(String[] args) throws Exception {
        Path jar = Path.of(args[0]).toRealPath();
        for (Class<?> type : new Class<?>[]{StreamTypeNames.class, HostReadPath.class, BackportFileHooks.class,
                BackportRequestClassifier.class, BackportSqlHooks.class,
                BackportDeserExpressionHooks.class, BackportProcessNetworkHooks.class,
                HttpRequestView.class, RequestConfigPayloadRules.class, RequestExpressionRules.class,
                SqlStatement.class, JdbcCodeLoadingRules.class}) {
            if (!jar.equals(Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI()).toRealPath())) {
                throw new IllegalStateException("Unexpected classifier implementation");
            }
        }
        boolean started = switch (args[1]) {
            case "8" -> Java8RaspLine.start();
            case "11" -> Java11RaspLine.start();
            case "17" -> Java17RaspLine.start();
            default -> throw new IllegalArgumentException("Unknown backport");
        };
        if (!started) throw new IllegalStateException("Runtime already started");
        try (BufferedReader input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
            for (String row; (row = input.readLine()) != null;) {
                String[] fields = row.split("\\t", -1);
                String text = new String(Base64.getDecoder().decode(fields[2]), StandardCharsets.UTF_8);
                System.out.println(fields[0] + "\t" + evaluate(fields[1], text));
            }
        }
    }
}
