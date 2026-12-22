import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Base64;

/**
 * Pass literal archive paths to the packaged hook without opening them. Reflection keeps this
 * Java 8 reader usable with line-specific JARs, which do not contain the other implementations.
 */
public final class ArchiveReadHooks {
    private final Method read;
    private final Class<?> denial;

    private ArchiveReadHooks(String line, Path jar, boolean attached) throws Exception {
        if (!("primary".equals(line) || "8".equals(line) || "11".equals(line) || "17".equals(line))) {
            throw new IllegalArgumentException("Unknown engine");
        }
        boolean primary = "primary".equals(line);
        String prefix = "io.ohmyrasp.agent." + (primary ? "hook.OhMy" : "java" + line + ".Java" + line);
        Class<?> hooks = Class.forName(prefix + "RaspHooks");
        if (attached) {
            String expected = primary ? "primary" : "java" + line;
            if (!expected.equals(System.getProperty("ohmyrasp.agent.line")) || hooks.getClassLoader() != null) {
                throw new IllegalStateException("Unexpected packaged agent");
            }
        } else {
            if (primary || !Paths.get(hooks.getProtectionDomain().getCodeSource().getLocation().toURI())
                    .toRealPath().equals(jar.toRealPath())) throw new IllegalStateException("Wrong hook origin");
            Object started = Class.forName(prefix + "RaspLine").getMethod("start").invoke(null);
            if (!Boolean.TRUE.equals(started)) throw new IllegalStateException("Backport already running");
            Class.forName("io.ohmyrasp.agent.hook.HookActivation").getMethod("activate").invoke(null);
        }
        read = hooks.getMethod("beforeFileRead", primary ? String.class : Object.class);
        denial = Class.forName(prefix + "RaspBlockException");
    }

    private String check(String path) throws Exception {
        try {
            read.invoke(null, path);
            return "allow";
        } catch (InvocationTargetException failure) {
            if (denial.isInstance(failure.getCause())) return "block";
            throw failure;
        }
    }

    public static void main(String[] args) throws Exception {
        ArchiveReadHooks reader = new ArchiveReadHooks(args[0], Paths.get(args[1]), "attached".equals(args[3]));
        Path events = Paths.get(args[2]);
        BufferedReader input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        // Bound each batch with independent blocking controls. The marker is a string, never a file read.
        String result = reader.check("/etc/issue");
        System.out.println("before\t" + result + "\t" + Files.size(events));
        for (String row; (row = input.readLine()) != null;) {
            String[] fields = row.split("\\t", -1);
            String path = new String(Base64.getDecoder().decode(fields[1]), StandardCharsets.UTF_8);
            result = reader.check(path);
            System.out.println(fields[0] + "\t" + result + "\t" + Files.size(events));
        }
        result = reader.check("/etc/issue");
        System.out.println("after\t" + result + "\t" + Files.size(events));
    }
}
