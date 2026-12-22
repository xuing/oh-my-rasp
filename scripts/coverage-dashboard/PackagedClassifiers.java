package io.ohmyrasp.agent.backport;

import io.ohmyrasp.agent.file.HostReadPath;
import io.ohmyrasp.agent.rules.request.HttpRequestView;
import io.ohmyrasp.agent.rules.request.RequestConfigPayloadRules;
import io.ohmyrasp.agent.rules.request.RequestExpressionRules;
import io.ohmyrasp.agent.rules.request.RequestRuleMatch;
import io.ohmyrasp.agent.sql.JdbcCodeLoadingRules;
import io.ohmyrasp.agent.sql.SqlStatement;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Java 8 reader for line JARs that contain only one implementation. Treat all
 * observations as text. Never request a resource, execute a statement or
 * expression, load a recorded class, or make a network connection.
 */
public final class PackagedClassifiers {
    private static final class Field implements HttpRequestView {
        private final Map<String, List<String>> fields;

        Field(String text) {
            int i = text.indexOf('\t');
            if (i < 1 || i >= 64 || i != text.lastIndexOf('\t') || text.length() - i - 1 >= 256
                    || text.substring(i + 1).trim().isEmpty()) {
                throw new IllegalArgumentException("Incomplete field");
            }
            fields = Collections.singletonMap(text.substring(0, i), Collections.singletonList(text.substring(i + 1)));
        }

        public boolean active() { return true; }
        public String method() { return ""; }
        public String uri() { return ""; }
        public String query() { return ""; }
        public String body() { return ""; }
        public String headerValue(String name) { return ""; }
        public Map<String, String> headers() { return Collections.emptyMap(); }
        public Map<String, List<String>> parameters() { return fields; }
    }

    private static String evaluate(String kind, String value) throws Exception {
        Finding finding;
        switch (kind) {
            case "config-field":
            case "expression-field":
                Field input = new Field(value);
                RequestRuleMatch match = kind.equals("config-field")
                    ? RequestConfigPayloadRules.dynamicScriptConfig(input)
                    : RequestExpressionRules.expressionParameter(input);
                return match == null ? "-" : match.family;
            case "derby-statement":
                if (value.length() >= 1200) throw new IllegalArgumentException("Truncated statement");
                return JdbcCodeLoadingRules.isDerbyJarSqlOperation(new SqlStatement(value))
                    ? "sql_derby_code_execution" : "-";
            case "read":
                return HostReadPath.isProtectedHostFile(HostReadPath.location(value)) ? "protected" : "-";
            case "path":
                String normalized = BackportRequestClassifier.confusingRequestPath(value);
                if (normalized.isEmpty()) return "-";
                byte[] digest = MessageDigest.getInstance("SHA-256").digest(normalized.getBytes(StandardCharsets.UTF_8));
                StringBuilder hex = new StringBuilder();
                for (byte b : digest) {
                    hex.append(Character.forDigit((b >> 4) & 15, 16)).append(Character.forDigit(b & 15, 16));
                }
                return hex.toString();
            case "script-text": finding = BackportDeserExpressionHooks.classifyScriptEval(value); break;
            case "jdbc-text": finding = BackportSqlHooks.classifyJdbcUrl(value); break;
            case "lookup-field":
            case "naming": finding = BackportProcessNetworkHooks.classifyJndiLookup(value, "declared_lookup"); break;
            case "write": finding = BackportFileHooks.classifyFileWrite(value); break;
            case "upload": finding = BackportFileHooks.classifyFileUpload(value); break;
            default: throw new IllegalArgumentException("Unknown input kind");
        }
        return finding == null ? "-" : finding.algorithm;
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 3 || !args[1].matches("8|11|17")
                || !System.getProperty("java.specification.version").equals(args[2])) {
            throw new IllegalArgumentException("Unexpected Java runtime");
        }
        Path jar = Paths.get(args[0]).toRealPath();
        Class<?> line = Class.forName("io.ohmyrasp.agent.java" + args[1] + ".Java" + args[1] + "RaspLine");
        for (Class<?> impl : new Class<?>[]{line, BackportFileHooks.class, BackportRequestClassifier.class,
                BackportProcessNetworkHooks.class, BackportDeserExpressionHooks.class, BackportSqlHooks.class,
                HostReadPath.class, RequestConfigPayloadRules.class, RequestExpressionRules.class, JdbcCodeLoadingRules.class}) {
            if (!jar.equals(Paths.get(impl.getProtectionDomain().getCodeSource().getLocation().toURI()).toRealPath()))
                throw new IllegalStateException("Wrong classifier JAR");
        }
        if (!Boolean.TRUE.equals(line.getMethod("start").invoke(null))) throw new IllegalStateException("Agent already running");
        System.out.println("runtime\t" + System.getProperty("java.runtime.version"));
        try (BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
            for (String row; (row = in.readLine()) != null;) {
                String[] parts = row.split("\t", -1);
                if (parts.length != 3 || !parts[0].matches("[0-9a-f]{64}")) throw new IllegalArgumentException("Bad input");
                String value = new String(Base64.getDecoder().decode(parts[2]), StandardCharsets.UTF_8);
                System.out.println(parts[0] + "\t" + evaluate(parts[1], value));
            }
        }
    }
}
