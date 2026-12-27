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
 * Build step: {@code Lowering IN-DIRECTORY OUT-DIRECTORY [plain]} writes every file of IN into OUT, class files changed as the classes
 * beside this one say. With {@code plain} they are Java 8 source already, and only {@link Parameters} changes them.
 */
public final class Lowering {
  private static final String FACADE = "io/ohmyrasp/agent/hook/OhMyRaspHooks";
  private static final String FINDINGS = "io/ohmyrasp/agent/hook/Findings";

  private Lowering() {}

  public static void main(String[] args) throws IOException {
    boolean isPlain = args.length == 3 && args[2].equals("plain");
    if (args.length != 2 && !isPlain) {
      throw new IllegalArgumentException("usage: Lowering IN-DIRECTORY OUT-DIRECTORY [plain]");
    }
    Path in = Path.of(args[0]);
    Path out = Path.of(args[1]);
    Map<String, byte[]> classes = new LinkedHashMap<>();
    List<Path> others = new ArrayList<>();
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
    Map<String, byte[]> lowered = isPlain ? classes : LambdaLowering.lower(classes);
    if (!isPlain) lowered.put(FACADE, FacadeGuard.guard(lowered.get(FACADE), FINDINGS));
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
}
