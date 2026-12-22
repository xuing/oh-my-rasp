package io.ohmyrasp.agent.rules.general;

import java.util.List;

/** Positive evidence for a specific build operation. Never applied to request or policy findings. */
public final class BuildActivity {
  private BuildActivity() {}

  /** Match actual arguments. A joined command string cannot tell one argument from two. */
  public static boolean gitMetadata(List<String> args, List<String> frames) {
    if (args == null || args.size() < 2 || frames == null) return false;
    String program = args.get(0);
    if (!"git".equals(program) && !"/usr/bin/git".equals(program)) return false;
    if ((args.size() == 2 && "--version".equals(args.get(1)))
        || (args.size() == 6 && "config".equals(args.get(1)) && "--system".equals(args.get(2))
            && "--show-origin".equals(args.get(3)) && "--list".equals(args.get(4)) && "-z".equals(args.get(5)))) {
      // JGit discovers its system configuration on first use, also when called through Groovy.
      return inOrder(frames, "org.eclipse.jgit.util.FS", "org.eclipse.jgit.util.SystemReader");
    }
    if ((args.size() == 3 && "branch".equals(args.get(1)) && "--show-current".equals(args.get(2)))
        || (args.size() == 5 && "-C".equals(args.get(1)) && localDirectory(args.get(2))
            && "rev-parse".equals(args.get(3)) && "--git-common-dir".equals(args.get(4)))) {
      return inOrder(frames, "org.codehaus.groovy.runtime.ProcessGroovyMethods",
          "org.gradle.internal.classpath.Instrumented");
    }
    return false;
  }

  private static boolean localDirectory(String value) {
    if (value == null || !value.startsWith("/") || value.length() < 2 || value.contains("//")
        || value.contains("/../") || value.endsWith("/..")) return false;
    for (int i = 1; i < value.length(); i++) {
      char c = value.charAt(i);
      if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
          || c == '-' || c == '_' || c == '.' || c == '/')) return false;
    }
    return true;
  }

  private static boolean inOrder(List<String> frames, String inner, String outer) {
    int index = frames.indexOf(inner);
    return index >= 0 && frames.lastIndexOf(outer) > index;
  }
}
