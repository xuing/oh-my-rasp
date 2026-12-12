package io.ohmyrasp.agent.backport;

import io.ohmyrasp.agent.file.HostReadPath;
import io.ohmyrasp.agent.java8.Java8RaspLine;
import io.ohmyrasp.agent.java11.Java11RaspLine;
import io.ohmyrasp.agent.java17.Java17RaspLine;
import io.ohmyrasp.agent.serialization.StreamTypeNames;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;

/**
 * Calls the packaged classifiers in their own package. The input language contains only
 * literal strings. Never resolve a class, open an archived path, parse XML or perform a lookup.
 */
public final class ArchivedClassifiers {
    private static String finding(BackportHooks.Finding finding) {
        return finding == null ? "-" : finding.algorithm;
    }

    private static String evaluate(String kind, String text) throws Exception {
        switch (kind) {
            case "java-source":
                // Feed text directly to the detector. Never compile, load or evaluate a recorded source.
                return finding(BackportDeserExpressionHooks.classifyJavaCompilation("javac", text));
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
            case "write":
                return finding(BackportFileHooks.classifyFileWrite(text));
            case "upload":
                return finding(BackportFileHooks.classifyFileUpload(text));
            case "path":
                String path = BackportRequestClassifier.confusingRequestPath(text);
                if (path.isEmpty()) return "-";
                return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(path.getBytes(StandardCharsets.UTF_8)));
            case "entity":
                int space = text.indexOf(' ');
                return finding(BackportDeserExpressionHooks.classifyXxeEntity(
                    text.substring(0, space), text.substring(space + 1), null));
            case "naming":
                // Only the scheme classifier. The original caller's stack is not available.
                return finding(BackportProcessNetworkHooks.classifyJndiLookup(text, "declared_lookup"));
            default:
                throw new IllegalArgumentException("Unknown classifier");
        }
    }

    public static void main(String[] args) throws Exception {
        Path jar = Path.of(args[0]).toRealPath();
        for (Class<?> type : new Class<?>[]{StreamTypeNames.class, HostReadPath.class, BackportFileHooks.class,
                BackportRequestClassifier.class, BackportDeserExpressionHooks.class, BackportProcessNetworkHooks.class}) {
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
