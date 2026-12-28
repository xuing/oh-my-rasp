package io.ohmyrasp.lowering;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/**
 * Build step: {@code Lowering IN-DIRECTORY OUT-DIRECTORY STAND-INS} writes every file of IN into OUT, class files changed as the classes
 * beside this one say, and the classes in the directory STAND-INS with them. With {@code plain} in place of that directory they are Java 8
 * source already, and only {@link Parameters} changes them.
 */
public final class Lowering {
  private static final String FACADE = "io/ohmyrasp/agent/hook/OhMyRaspHooks";
  private static final String FINDINGS = "io/ohmyrasp/agent/hook/Findings";

  private Lowering() {}

  public static void main(String[] args) throws IOException {
    if (args.length != 3) throw new IllegalArgumentException("usage: Lowering IN-DIRECTORY OUT-DIRECTORY plain|STAND-INS-DIRECTORY");
    boolean isPlain = args[2].equals("plain");
    Path in = Path.of(args[0]);
    Path out = Path.of(args[1]);
    List<Path> others = new ArrayList<>();
    Map<String, byte[]> classes = read(in, others);
    Map<String, byte[]> lowered = isPlain ? classes : LambdaLowering.lower(StandIns.use(classes, read(Path.of(args[2]), new ArrayList<>())));
    if (!isPlain) {
      lowered.replaceAll((name, type) -> Nest.closed(type));
      lowered.put(FACADE, FacadeGuard.guard(lowered.get(FACADE), FINDINGS));
    }
    for (Map.Entry<String, byte[]> each : lowered.entrySet()) {
      Path target = out.resolve(each.getKey() + ".class");
      Files.createDirectories(target.getParent());
      Files.write(target, Parameters.without(each.getValue()));
    }
    for (Path file : others) {
      Path target = out.resolve(in.relativize(file).toString());
      Files.createDirectories(target.getParent());
      Files.copy(file, target);
    }
  }

  /** @param others gets the files that are no classes */
  private static Map<String, byte[]> read(Path in, List<Path> others) throws IOException {
    Map<String, byte[]> classes = new LinkedHashMap<>();
    try (Stream<Path> files = Files.walk(in)) {
      for (Path file : (Iterable<Path>) files.filter(Files::isRegularFile).sorted()::iterator) {
        String name = in.relativize(file).toString().replace('\\', '/');
        if (name.endsWith(".class")) {
          classes.put(name.substring(0, name.length() - ".class".length()), Files.readAllBytes(file));
        } else {
          others.add(file);
        }
      }
    }
    return classes;
  }
}
