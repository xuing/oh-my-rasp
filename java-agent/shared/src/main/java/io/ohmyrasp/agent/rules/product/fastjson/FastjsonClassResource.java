package io.ohmyrasp.agent.rules.product.fastjson;

/** Classify the resource operand passed by Fastjson to ClassLoader.getResourceAsStream. */
public final class FastjsonClassResource {
  private FastjsonClassResource() {}

  public static String mechanism(String resource) {
    if (resource == null) return null;
    String name = resource.trim();
    if (startsWithIgnoreCase(name, "http://")) return "http";
    if (startsWithIgnoreCase(name, "https://")) return "https";
    if (startsWithIgnoreCase(name, "ftp://")) return "ftp";
    if (startsWithIgnoreCase(name, "jar:http://")) return "jar:http";
    if (startsWithIgnoreCase(name, "jar:https://")) return "jar:https";
    if (startsWithIgnoreCase(name, "jar:ftp://")) return "jar:ftp";
    if (startsWithIgnoreCase(name, "jar:file:")
        && isProcOrDevFdPath(name.substring("jar:file:".length()))) {
      return "jar:file:proc-fd";
    }
    return null;
  }

  private static boolean startsWithIgnoreCase(String value, String prefix) {
    return value.regionMatches(true, 0, prefix, 0, prefix.length());
  }

  /**
   * Match local Linux file-descriptor pseudo-paths (preserving path case, rejecting non-empty
   * {@code file://host/} authority forms, and requiring a numeric descriptor before {@code !/}):
   * {@code /proc/self/fd/<N>!/}, {@code /proc/thread-self/fd/<N>!/},
   * {@code /proc/<pid>/fd/<N>!/}, and {@code /dev/fd/<N>!/}.
   */
  private static boolean isProcOrDevFdPath(String rawPath) {
    String path;
    if (rawPath.startsWith("///")) {
      path = rawPath.substring(2);
    } else if (rawPath.startsWith("//")) {
      return false;
    } else if (rawPath.startsWith("/")) {
      path = rawPath;
    } else {
      return false;
    }
    int fdStart;
    if (path.startsWith("/dev/fd/")) {
      fdStart = "/dev/fd/".length();
    } else if (path.startsWith("/proc/self/fd/")) {
      fdStart = "/proc/self/fd/".length();
    } else if (path.startsWith("/proc/thread-self/fd/")) {
      fdStart = "/proc/thread-self/fd/".length();
    } else if (path.startsWith("/proc/")) {
      int pidStart = "/proc/".length();
      int slash = path.indexOf('/', pidStart);
      if (slash <= pidStart || !allAsciiDigits(path, pidStart, slash)) return false;
      if (!path.startsWith("fd/", slash + 1)) return false;
      fdStart = slash + 1 + "fd/".length();
    } else {
      return false;
    }
    int bang = path.indexOf('!', fdStart);
    int fdEnd = bang >= 0 ? bang : path.length();
    if (fdEnd <= fdStart || !allAsciiDigits(path, fdStart, fdEnd)) return false;
    return bang < 0 || (bang + 1 < path.length() && path.charAt(bang + 1) == '/');
  }

  private static boolean allAsciiDigits(String value, int start, int end) {
    for (int i = start; i < end; i++) {
      char c = value.charAt(i);
      if (c < '0' || c > '9') return false;
    }
    return true;
  }
}
