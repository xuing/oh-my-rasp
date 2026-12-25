import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Set;

/** Check types without constructing them or reading protocol messages. The Python caller pins every dependency. */
public final class ProtocolTypes {
    private static final Set<Class<?>> CONTROLS = Set.of(IllegalArgumentException.class, String.class);

    private static Class<?> resolve(String name, ClassLoader loader) throws Exception {
        for (Class<?> type : CONTROLS) {
            if (type.getName().equals(name)) return type;
        }
        if (!name.matches("org[.]springframework[.]context[.][a-zA-Z0-9_.]+")) {
            throw new IllegalArgumentException("Unrecognized type source");
        }
        Class<?> type = Class.forName(name, false, loader);
        if (type.getClassLoader() != loader || !Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI())
                .equals(Path.of("context.jar").toRealPath())) throw new IllegalStateException("Different class origin");
        return type;
    }

    public static void main(String[] args) throws Exception {
        // The agent puts its own classes on the boot class path, where the hooked classes find them.
        Method hook = Class.forName("io.ohmyrasp.agent.hook.OhMyRaspHooks", true, null)
            .getMethod("beforeOpenWireThrowable", Class.class);
        String[] names = {"context", "core", "beans", "aop", "expression"};
        URL[] jars = new URL[names.length];
        for (int i = 0; i < names.length; i++) jars[i] = Path.of(names[i] + ".jar").toUri().toURL();
        try (var loader = new URLClassLoader(jars, ClassLoader.getPlatformClassLoader());
             var input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
            for (String line; (line = input.readLine()) != null;) {
                String[] item = line.split("\t", -1);
                Class<?> type = resolve(item[1], loader);
                String outcome = "-";
                try {
                    hook.invoke(null, type);
                } catch (InvocationTargetException failure) {
                    String thrown = failure.getCause().getClass().getName();
                    if (!thrown.equals("io.ohmyrasp.agent.hook.OhMyRaspBlockException")) throw failure;
                    outcome = "block";
                }
                System.out.println(item[0] + "\t" + outcome);
            }
        }
    }
}
