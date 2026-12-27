package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.UseFile;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import io.ohmyrasp.agent.runtime.OwnRights;
import io.ohmyrasp.agent.util.ThreadMark;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.PrivilegedAction;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;

/** The directories from which the servers in this process run what somebody asks for, as far as we have seen. */
final class WebRoots {
  /** Those of applications, and those where a server keeps them side by side. */
  static final List<Path> SEEN = new CopyOnWriteArrayList<>();
  /** The first of them alone. */
  static final List<Path> APPLICATIONS = new CopyOnWriteArrayList<>();

  private static final int MOST = 1 << 8;

  private WebRoots() {}

  /**
   * Whether a server may run {@code file}, or set an application up as it says.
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
    return Keeping.path(directory) instanceof Path application && SEEN.contains(application.getParent()) && !isInApplication(application.getParent());
  }

  /** Whether an application may begin at {@code directory}: it is not inside another one, and there was none before. */
  static boolean isFree(Path directory) {
    if (isInApplication(directory.getParent())) return false;
    ThreadMark entered = AgentOwnIo.enter();
    try (Stream<Path> all = Files.walk(directory.resolve("WEB-INF"))) {
      return all.noneMatch(Files::isRegularFile);
    } catch (NoSuchFileException none) {
      return true;
    } catch (IOException | RuntimeException unreadable) {
      return false;
    } finally {
      AgentOwnIo.exit(entered);
    }
  }

  private static boolean isServed(String file, Object request) {
    if (Ask.with(Ask.of(request, "getServletContext"), "getRealPath", "/") instanceof String root) {
      Path directory = Keeping.path(root);
      add(APPLICATIONS, directory);
      add(SEEN, directory);
      // A server keeps its applications side by side and starts what appears next to them. A directory for temporary
      // files holds one that was unpacked there, among things that have nothing to do with it.
      Path parent = directory == null ? null : directory.getParent();
      if (parent != null && !parent.startsWith(Keeping.path(System.getProperty("java.io.tmpdir")))) add(SEEN, parent);
    }
    for (String home : new String[] {"catalina.base", "jetty.base"}) {
      String base = System.getProperty(home);
      if (base != null && !SEEN.isEmpty()) add(SEEN, Keeping.path(base + File.separator + "webapps"));
    }
    Path target = Keeping.path(file);
    if (target == null || isInApplication(target.getParent())) return true;
    // Many archives have a directory like those of an application, and are unpacked beside others that have nothing to do with it.
    if (UseFile.isHidden(file)) return false;
    // Without any known directory, a page may be one wherever it is.
    for (Path root : SEEN) if (target.startsWith(root)) return true;
    return SEEN.isEmpty();
  }

  /**
   * Whether an application has {@code directory}, or it is one itself. Whatever a server calls its application, what lies in it
   * is recognised by the directory that every application has.
   */
  private static boolean isInApplication(Path directory) {
    for (Path application : APPLICATIONS) if (directory != null && directory.startsWith(application)) return true;
    for (Path at = directory; at != null && at.getNameCount() > 0; at = at.getParent()) if (Files.isDirectory(at.resolve("WEB-INF"))) return true;
    return false;
  }

  private static void add(List<Path> known, Path root) {
    if (root == null || root.getNameCount() == 0 || known.contains(root)) return;
    // Some servers unpack an application into a new directory each time.
    if (known.size() >= MOST) known.remove(0);
    known.add(root);
  }
}
