package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.runtime.OwnRights;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivilegedAction;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/** The directories from which the servers in this process run what somebody asks for, as far as we have seen. */
final class WebRoots {
  static final List<Path> SEEN = new CopyOnWriteArrayList<>();

  private WebRoots() {}

  /**
   * Whether a server may run {@code file}. Without any known directory the answer is yes.
   *
   * @param request the servlet request that is being served, or null
   */
  static boolean serve(String file, Object request) {
    return OwnRights.run(new PrivilegedAction<Boolean>() {
      @Override
      public Boolean run() {
        return isServed(file, request);
      }
    });
  }

  /** Whether a server starts an application that it finds at {@code directory}. It keeps them side by side, and none inside another one. */
  static boolean starts(String directory) {
    return Keeping.path(directory) instanceof Path application && SEEN.contains(application.getParent()) && !Files.isDirectory(application.resolveSibling("WEB-INF"));
  }

  private static boolean isServed(String file, Object request) {
    if (Ask.with(Ask.of(request, "getServletContext"), "getRealPath", "/") instanceof String root) {
      Path directory = Keeping.path(root);
      add(directory);
      // A server keeps its applications side by side and starts what appears next to them. A directory for temporary
      // files holds one that was unpacked there, among things that have nothing to do with it.
      Path parent = directory == null ? null : directory.getParent();
      if (parent != null && !parent.startsWith(Keeping.path(System.getProperty("java.io.tmpdir")))) add(parent);
    }
    for (String home : new String[] {"catalina.base", "jetty.base"}) {
      String base = System.getProperty(home);
      if (base != null && !SEEN.isEmpty()) add(Keeping.path(base + File.separator + "webapps"));
    }
    Path target = Keeping.path(file);
    if (SEEN.isEmpty() || target == null) return true;
    // Whatever a server calls its application, what lies in it is recognised by the directory that every application has.
    for (Path at = target.getParent(); at != null && at.getNameCount() > 0; at = at.getParent()) if (Files.isDirectory(at.resolve("WEB-INF"))) return true;
    for (Path root : SEEN) if (target.startsWith(root)) return true;
    return false;
  }

  private static void add(Path root) {
    if (root != null && root.getNameCount() > 0 && !SEEN.contains(root)) SEEN.add(root);
  }}
