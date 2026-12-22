package io.ohmyrasp.agent.xml;

import io.ohmyrasp.agent.decision.ControlSnapshot;
import io.ohmyrasp.agent.hook.HookActivation;
import java.lang.ref.ReferenceQueue;
import java.lang.ref.WeakReference;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.concurrent.ConcurrentHashMap;

/** Parser-observed origins for packaged and local catalog DTDs; no XML content is retained. */
public final class XmlCatalogResolution {
  private static final ThreadLocal<Remap> REMAPPED = new ThreadLocal<Remap>();
  // Confirm the same URL and activation period after openConnection returns.
  private static final ThreadLocal<PendingCatalog> PENDING_CATALOG = new ThreadLocal<PendingCatalog>();
  private static final ReferenceQueue<Object> COLLECTED = new ReferenceQueue<Object>();
  private static final ConcurrentHashMap<ManagerKey, DocumentOrigin> DOCUMENTS =
      new ConcurrentHashMap<ManagerKey, DocumentOrigin>();
  private static final ConcurrentHashMap<ManagerKey, DocumentOrigin> ACTIVE_CATALOG_DTDS =
      new ConcurrentHashMap<ManagerKey, DocumentOrigin>();

  private XmlCatalogResolution() {}

  private interface DocumentOrigin {}

  static final class PendingCatalog extends WeakReference<URL> {
    final Object lifetime;

    PendingCatalog(URL target, Object lifetime) {
      super(target);
      this.lifetime = lifetime;
    }

    boolean matches(URL target) {
      return target != null && get() == target && lifetime == HookActivation.lifetime();
    }
  }

  private static final class Remap {
    final WeakReference<Object> input;
    final Object lifetime = HookActivation.lifetime();
    final boolean remote;
    final String requestedId;
    final String schemaBase;
    Remap(Object input, boolean remote, String requestedId, String baseId) {
      this.input = new WeakReference<Object>(input);
      this.remote = remote;
      this.requestedId = requestedId;
      this.schemaBase = !remote && baseId != null && baseId.startsWith("file:/")
          && !baseId.startsWith("file://") && baseId.endsWith(".xsd")
          && baseId.indexOf('?') < 0 && baseId.indexOf('#') < 0 ? baseId : null;
    }
  }

  private static final class ManagerKey extends WeakReference<Object> {
    final int hash;
    ManagerKey(Object manager, ReferenceQueue<Object> queue) {
      super(manager, queue);
      hash = System.identityHashCode(manager);
    }
    @Override public int hashCode() { return hash; }
    @Override public boolean equals(Object other) {
      if (this == other) return true;
      Object manager = get();
      return manager != null && other instanceof ManagerKey && ((ManagerKey) other).get() == manager;
    }
  }

  // Only the next external subset (or a parameter entity inside a proven catalog DTD)
  // can use a parser-observed origin. A new document, reset, or collection invalidates it.
  public static Object enter(Object manager, String name) {
    if (HookActivation.inactive()) return null;
    PENDING_CATALOG.remove();
    // A resolver can supply a stream, or parsing can fail before the URL hook is reached.
    if (name == null || "[xml]".equals(name)) REMAPPED.remove();
    if (DOCUMENTS.isEmpty() && ACTIVE_CATALOG_DTDS.isEmpty()) return null;
    ManagerKey key;
    while ((key = (ManagerKey) COLLECTED.poll()) != null) {
      DOCUMENTS.remove(key);
      ACTIVE_CATALOG_DTDS.remove(key);
    }
    ManagerKey lookup = new ManagerKey(manager, null);
    DocumentOrigin root = DOCUMENTS.remove(lookup);
    if ("[xml]".equals(name)) {
      ACTIVE_CATALOG_DTDS.remove(lookup);
      return null;
    }
    if (name == null) {
      if (parserCaller("reset")) {
        ACTIVE_CATALOG_DTDS.remove(lookup);
      }
      return null;
    }
    if ("[dtd]".equals(name)) {
      // Invalidate the previous subset even when this one never opens a URL.
      ACTIVE_CATALOG_DTDS.remove(lookup);
      return root;
    }
    if (name.startsWith("%")) {
      return ACTIVE_CATALOG_DTDS.get(lookup);
    }
    return null;
  }

  public static void opened(Object manager, String name, URL target) {
    if (HookActivation.inactive()) return;
    if ("[xml]".equals(name)) {
      DocumentOrigin root = origin(target);
      if (root != null && parserCaller("setupCurrentEntity")) {
        if (root instanceof LocalFileEntry && ((LocalFileEntry) root).path.endsWith(".xsd")) {
          LocalFileEntry schema = (LocalFileEntry) root;
          schema.lifetime = HookActivation.lifetime();
          schema.parserThread = new WeakReference<Thread>(Thread.currentThread());
        }
        DOCUMENTS.put(new ManagerKey(manager, COLLECTED), root);
      }
      return;
    }
    // A proven catalog .dtd (packaged classpath JAR or unpacked local schema dir such as
    // W3C XMLSchema.dtd) may expand internal parameter entities before loading sibling
    // parameter-entity .dtd modules (e.g. datatypes.dtd) inside the exact same archive/dir.
    if ("[dtd]".equals(name)) {
      PendingCatalog accepted = PENDING_CATALOG.get();
      PENDING_CATALOG.remove();
      Entry dtd = entry(target);
      if (dtd != null && dtd.isDtd() && archiveOnClasspath(dtd) && parserCaller("setupCurrentEntity")) {
        if (accepted != null && accepted.matches(target)) {
          dtd.catalogLifetime = accepted.lifetime;
          dtd.catalogThread = new WeakReference<Thread>(Thread.currentThread());
        }
        ACTIVE_CATALOG_DTDS.put(new ManagerKey(manager, COLLECTED), dtd);
        return;
      }
      LocalFileEntry localDtd = localFile(target);
      if (localDtd != null && localDtd.path.endsWith(".dtd") && parserCaller("setupCurrentEntity")) {
        ACTIVE_CATALOG_DTDS.put(new ManagerKey(manager, COLLECTED), localDtd);
      }
    }
  }

  public static void resolved(Object parserInput, String requestedId, String baseId) {
    if (HookActivation.inactive()) return;
    if (parserInput != null && parserCaller("resolveEntity")) {
      boolean remote = remoteIdentifier(requestedId, baseId);
      if (remote || relativeOrPackagedIdentifier(requestedId, baseId)) {
        REMAPPED.set(new Remap(parserInput, remote, requestedId, baseId));
        return;
      }
    }
    REMAPPED.remove();
  }

  private static boolean relativeOrPackagedIdentifier(String requestedId, String baseId) {
    if (requestedId == null || requestedId.isEmpty()) return false;
    if (requestedId.startsWith("jar:file:")) return true;
    try {
      URI id = new URI(requestedId);
      if (relativePath(id)) return true;
    } catch (URISyntaxException invalid) {
      return false;
    }
    return baseId != null && baseId.startsWith("jar:file:");
  }

  private static boolean remoteIdentifier(String requestedId, String baseId) {
    if (requestedId == null || requestedId.isEmpty()) {
      return false;
    }
    try {
      URI id = new URI(requestedId);
      if (!id.isAbsolute() && baseId != null) {
        id = new URI(baseId).resolve(id);
      }
      return id.getHost() != null && ("http".equalsIgnoreCase(id.getScheme()) || "https".equalsIgnoreCase(id.getScheme()));
    } catch (URISyntaxException invalid) {
      return false;
    }
  }

  private static boolean parserCaller(String method) {
    for (StackTraceElement frame : Thread.currentThread().getStackTrace()) {
      String owner = frame.getClassName();
      if (Thread.class.getName().equals(owner) || XmlCatalogResolution.class.getName().equals(owner)) continue;
      String name = owner.replace('.', '/');
      return method.equals(frame.getMethodName())
          && ("resolveEntity".equals(method) ? XmlEntityOpenVisitor.isResolver(name) : XmlEntityOpenVisitor.isManager(name));
    }
    return false;
  }

  public static boolean consumesPackagedDtd(String name, URL target, Object input, Object root, String literal) {
    return consumesPackagedDtd(name, target, input, root, literal, null);
  }

  /** Callers pass null during requests or explicit policy evaluation. */
  public static boolean consumesPackagedDtd(String name, URL target, Object input, Object root, String literal,
      ControlSnapshot control) {
    Remap selected = REMAPPED.get();
    REMAPPED.remove();
    boolean hasRemap = selected != null && input != null && selected.input.get() == input
        && selected.lifetime == HookActivation.lifetime();
    boolean remappedRemote = hasRemap && selected.remote;
    boolean nestedParamEntity = name != null && name.startsWith("%");
    if (!"[dtd]".equals(name) && !nestedParamEntity) return false;

    Entry dest = entry(target);
    if (dest != null) {
      if (!dest.isDtd()) {
        if (!nestedParamEntity || !hasRemap || !(root instanceof Entry) || !defaultCatalogPolicy(control)) {
          return false;
        }
        Entry parent = (Entry) root;
        return parent.catalogLifetime == HookActivation.lifetime() && parent.catalogThread != null
            && parent.catalogThread.get() == Thread.currentThread()
            && matchesModule(parent, target, literal, selected.requestedId, selected.remote);
      }
      if (nestedParamEntity) {
        if (!(root instanceof Entry) || !((Entry) root).isDtd()) return false;
        Entry parent = (Entry) root;
        boolean matches = parent.containsReference(literal, dest)
            || (hasRemap && (parent.containsReference(selected.requestedId, dest) || parent.sameDirectory(dest)));
        return matches && archiveOnClasspath(dest);
      }
      if (!remappedRemote) {
        if (!(root instanceof Entry)) return false;
        Entry parent = (Entry) root;
        boolean matches = parent.containsReference(literal, dest)
            || (hasRemap && (parent.containsReference(selected.requestedId, dest) || parent.sameDirectory(dest)));
        if (!matches) return false;
      }
      boolean packaged = archiveOnClasspath(dest);
      if (packaged && remappedRemote
          && defaultCatalogPolicy(control) && dest.nested == null && dest.archive.getPath().endsWith(".jar")
          && transportId(target).equals(literal) && sameResourceName(selected.requestedId, dest)
          && systemArchive(dest.archive)) {
        PENDING_CATALOG.set(new PendingCatalog(target, selected.lifetime));
      }
      return packaged;
    }

    LocalFileEntry localDest = localFile(target);
    if (localDest == null || !localDest.path.endsWith(".dtd")) return false;
    if (nestedParamEntity) {
      if (!(root instanceof LocalFileEntry)) return false;
      LocalFileEntry parent = (LocalFileEntry) root;
      if (!parent.path.endsWith(".dtd")) return false;
      return parent.containsReference(literal, localDest)
          || (hasRemap
              && (parent.containsReference(selected.requestedId, localDest)
                  || localDest.isUnderDir(parent.parentDir)));
    }
    if (remappedRemote) {
      if (root instanceof LocalFileEntry && localDest.isUnderDir(((LocalFileEntry) root).parentDir)) {
        return true;
      }
      return localFileOnClasspath(localDest.path);
    }
    if (root == null && !hasRemap && defaultCatalogPolicy(control)) {
      return ProjectDtd.matches(literal, localDest.uri, input);
    }
    if (!(root instanceof LocalFileEntry)) return false;
    LocalFileEntry parent = (LocalFileEntry) root;
    if (parent.containsReference(literal, localDest)) return true;
    // A public-ID resolver can turn a schema's sibling reference into an absolute file URL.
    // Require the parser's own document origin, the resolver base and the actual transport to agree.
    if (!hasRemap || selected.schemaBase == null || !defaultCatalogPolicy(control)
        || parent.lifetime != selected.lifetime || parent.parserThread == null
        || parent.parserThread.get() != Thread.currentThread()
        || !parent.sameSchemaReference(selected.schemaBase, selected.requestedId, literal, localDest)) return false;
    try {
      return SystemArchiveOrigins.containsDirectoryPrefix(ClassLoader.getSystemClassLoader(), parent.path);
    } catch (SecurityException unavailable) {
      return false;
    }
  }

  static boolean defaultCatalogPolicy(ControlSnapshot control) {
    return control != null && control.usesDefaultRules();
  }

  private static boolean systemArchive(URI archive) {
    try {
      return SystemArchiveOrigins.contains(ClassLoader.getSystemClassLoader(), archive);
    } catch (SecurityException unavailable) {
      return false;
    }
  }

  private static boolean sameResourceName(String requestedId, Entry dest) {
    String path = dest.path.getPath();
    int slash = path.lastIndexOf('/');
    return slash >= 0 && requestedId != null && requestedId.indexOf('?') < 0 && requestedId.indexOf('#') < 0
        && requestedId.endsWith(path.substring(slash));
  }

  // A catalog's parameter-entity modules are data belonging to the application JAR. A suffix alone
  // does not identify them. Never resolve another URL, read the resource, or trust an unpacked directory.
  static boolean matchesModule(Object root, URL target, String literal, String requestedId, boolean remote) {
    if (!(root instanceof Entry)) return false;
    Entry parent = (Entry) root;
    Entry dest = entry(target);
    if (dest == null || !parent.isDtd() || parent.nested != null || !parent.sameDirectory(dest)
        || !parent.path.getRawPath().equals(parent.path.getPath()) || parent.path.getPath().indexOf('/') < 0
        || !dest.path.getRawPath().equals(dest.path.getPath())) return false;
    String path = dest.path.getPath();
    if (!path.endsWith(".mod") && !path.endsWith(".ent")) return false;
    String id = transportId(target);
    return id.equals(literal) && (remote ? sameResourceName(requestedId, dest) : id.equals(requestedId));
  }

  private static boolean archiveOnClasspath(Entry dest) {
    URI archive = dest.archive;
    String entryPath = dest.path.getPath();
    try {
      ClassLoader tccl = Thread.currentThread().getContextClassLoader();
      ClassLoader start = tccl != null ? tccl : ClassLoader.getSystemClassLoader();
      for (ClassLoader loader = start; loader != null; loader = loader.getParent()) {
        if (loader instanceof URLClassLoader) {
          for (URL location : ((URLClassLoader) loader).getURLs()) {
            if (dest.nested == null) {
              if ("file".equals(location.getProtocol()) && archive.equals(location.toURI())) return true;
            } else if (nestedJarLocationMatches(location, dest)) {
              return true;
            }
          }
        }
        if ((dest.nested == null || isStandardNestedArchive(dest.nested))
            && SystemArchiveOrigins.contains(loader, archive)) {
          return true;
        }
        if (localResourceMatches(loader, dest, entryPath)) {
          return true;
        }
      }
      ClassLoader sys = ClassLoader.getSystemClassLoader();
      if (tccl != null && sys != null) {
        if (((dest.nested == null || isStandardNestedArchive(dest.nested))
                && SystemArchiveOrigins.contains(sys, archive))
            || localResourceMatches(sys, dest, entryPath)) {
          return true;
        }
      }
    } catch (URISyntaxException | RuntimeException unavailable) {
      // An unrecognised location or inaccessible loader cannot establish provenance.
    }
    return false;
  }

  private static boolean isStandardNestedArchive(URI nested) {
    if (nested == null) return false;
    String p = nested.getPath();
    return p != null && (p.startsWith("BOOT-INF/lib/") || p.equals("BOOT-INF/classes")
        || p.startsWith("WEB-INF/lib/") || p.equals("WEB-INF/classes")
        || p.startsWith("LIB-INF/"));
  }

  private static boolean nestedJarLocationMatches(URL location, Entry dest) {
    if (location == null || dest.nested == null || !"jar".equals(location.getProtocol())
        || location.getQuery() != null || location.getRef() != null) {
      return false;
    }
    String raw = location.getPath();
    if (raw == null || !raw.endsWith("!/")) return false;
    String trimmed = raw.substring(0, raw.length() - 2);
    int split = trimmed.indexOf("!/");
    if (split < 0 || trimmed.indexOf("!/", split + 2) >= 0) return false;
    try {
      URI outer = parseLocalArchiveUri(trimmed.substring(0, split));
      URI nested = new URI(trimmed.substring(split + 2));
      return outer != null && relativePath(nested) && dest.archive.equals(outer) && dest.nested.equals(nested);
    } catch (URISyntaxException invalid) {
      return false;
    }
  }

  private static boolean isLocalClassLoaderUrl(URL location) {
    if (location == null) return false;
    String protocol = location.getProtocol();
    if ("file".equals(protocol)) return true;
    if (!"jar".equals(protocol) || location.getQuery() != null || location.getRef() != null) return false;
    String raw = location.getPath();
    int split = raw == null ? -1 : raw.indexOf("!/");
    if (split < 0) return false;
    try {
      return parseLocalArchiveUri(raw.substring(0, split)) != null;
    } catch (URISyntaxException invalid) {
      return false;
    }
  }

  /**
   * Verifies resource-only or shadowed JARs on a local classloader (such as {@code java -jar}
   * {@code MANIFEST.MF Class-Path} entries whose classes are shadowed by an earlier JAR) without
   * ever consulting remote classloader URLs or mutable system properties.
   */
  private static boolean localResourceMatches(ClassLoader loader, Entry dest, String entryPath) {
    if (loader == null || entryPath == null || entryPath.isEmpty()) return false;
    if (loader instanceof URLClassLoader) {
      for (URL location : ((URLClassLoader) loader).getURLs()) {
        if (!isLocalClassLoaderUrl(location)) return false;
      }
    } else if (loader != ClassLoader.getSystemClassLoader() || loader.getClass().getClassLoader() != null) {
      return false;
    }
    try {
      java.util.Enumeration<URL> resources = loader.getResources(entryPath);
      while (resources != null && resources.hasMoreElements()) {
        Entry resolved = entry(resources.nextElement());
        if (resolved != null && dest.sameArchive(resolved) && entryPath.equals(resolved.path.getPath())) {
          return true;
        }
      }
    } catch (java.io.IOException | RuntimeException unavailable) {
      // Ignore unreadable loaders.
    }
    return false;
  }

  private static boolean localFileOnClasspath(String destPath) {
    try {
      ClassLoader tccl = Thread.currentThread().getContextClassLoader();
      ClassLoader start = tccl != null ? tccl : ClassLoader.getSystemClassLoader();
      for (ClassLoader loader = start; loader != null; loader = loader.getParent()) {
        if (loader instanceof URLClassLoader) {
          for (URL location : ((URLClassLoader) loader).getURLs()) {
            if (!"file".equals(location.getProtocol())) continue;
            URI dirUri = location.toURI().normalize();
            String dirPath = dirUri.getPath();
            if (dirPath != null && dirPath.length() > 1 && dirPath.endsWith("/")
                && destPath.startsWith(dirPath) && destPath.length() > dirPath.length()) {
              return true;
            }
          }
        }
        if (SystemArchiveOrigins.containsDirectoryPrefix(loader, destPath)) {
          return true;
        }
      }
      if (tccl != null && SystemArchiveOrigins.containsDirectoryPrefix(ClassLoader.getSystemClassLoader(), destPath)) {
        return true;
      }
    } catch (URISyntaxException | RuntimeException unavailable) {
      // An unrecognised location or inaccessible loader cannot establish provenance.
    }
    return false;
  }

  /** Describe the opened transport without invoking the URL handler or recording credentials and queries. */
  public static String transportId(URL target) {
    String scheme = target.getProtocol();
    if ("jar".equals(scheme)) {
      Entry local = entry(target);
      if (local == null) return "jar:";
      return local.nested == null
          ? "jar:" + local.archive + "!/" + local.path
          : "jar:" + local.archive + "!/" + local.nested + "!/" + local.path;
    }
    String host = target.getHost();
    StringBuilder id = new StringBuilder(scheme).append(':');
    if (host != null && !host.isEmpty()) {
      id.append("//").append(host);
      if (target.getPort() >= 0) id.append(':').append(target.getPort());
    }
    if (target.getPath() != null) id.append(target.getPath());
    return id.toString();
  }

  static DocumentOrigin origin(URL target) {
    if (target == null) return null;
    if ("jar".equals(target.getProtocol())) return entry(target);
    if ("file".equals(target.getProtocol())) return localFile(target);
    return null;
  }

  private static URI parseLocalArchiveUri(String text) throws URISyntaxException {
    URI archive = new URI(text);
    if (!"file".equalsIgnoreCase(archive.getScheme()) || archive.isOpaque()
        || archive.getRawAuthority() != null || archive.getQuery() != null || archive.getFragment() != null
        || !archive.getPath().startsWith("/") || archive.getPath().startsWith("//")
        || !archive.equals(archive.normalize())) {
      return null;
    }
    return archive;
  }

  private static Entry entry(URL target) {
    if (target == null || !"jar".equals(target.getProtocol()) || target.getQuery() != null || target.getRef() != null) return null;
    String path = target.getPath();
    int split = path == null ? -1 : path.indexOf("!/");
    if (split < 0) return null;
    int split2 = path.indexOf("!/", split + 2);
    if (split2 >= 0 && path.indexOf("!/", split2 + 2) >= 0) return null;
    try {
      URI archive = parseLocalArchiveUri(path.substring(0, split));
      if (archive == null) return null;
      if (split2 < 0) {
        URI entryPath = new URI(path.substring(split + 2));
        if (!relativePath(entryPath)) return null;
        return new Entry(archive, null, entryPath);
      }
      URI nested = new URI(path.substring(split + 2, split2));
      URI entryPath = new URI(path.substring(split2 + 2));
      if (!relativePath(nested) || !relativePath(entryPath)) return null;
      return new Entry(archive, nested, entryPath);
    } catch (URISyntaxException invalid) {
      return null;
    }
  }

  static LocalFileEntry localFile(URL target) {
    if (target == null || !"file".equals(target.getProtocol()) || target.getQuery() != null || target.getRef() != null) {
      return null;
    }
    try {
      URI uri = target.toURI();
      if (!"file".equalsIgnoreCase(uri.getScheme()) || uri.isOpaque()
          || (uri.getRawAuthority() != null && !uri.getRawAuthority().isEmpty())
          || uri.getQuery() != null || uri.getFragment() != null) {
        return null;
      }
      String path = uri.getPath();
      if (path == null || !path.startsWith("/") || path.startsWith("//")
          || path.indexOf('\\') >= 0 || path.indexOf('\0') >= 0
          || !uri.equals(uri.normalize())) {
        return null;
      }
      int slash = path.lastIndexOf('/');
      if (slash <= 0 || slash == path.length() - 1) return null;
      return new LocalFileEntry(uri, path, path.substring(0, slash + 1));
    } catch (URISyntaxException invalid) {
      return null;
    }
  }

  private static boolean relativePath(URI uri) {
    if (uri.isAbsolute() || uri.getRawAuthority() != null || uri.getPath().startsWith("/")
        || uri.getQuery() != null || uri.getFragment() != null) return false;
    for (String segment : uri.getPath().split("/", -1)) {
      if (segment.isEmpty() || "..".equals(segment)
          || segment.indexOf('\\') >= 0 || segment.indexOf('\0') >= 0) return false;
    }
    return true;
  }

  private static final class Entry implements DocumentOrigin {
    final URI archive;
    final URI nested;
    final URI path;
    Object catalogLifetime;
    WeakReference<Thread> catalogThread;
    Entry(URI archive, URI nested, URI path) {
      this.archive = archive;
      this.nested = nested;
      this.path = path;
    }
    boolean sameArchive(Entry other) {
      return other != null && archive.equals(other.archive)
          && (nested == null ? other.nested == null : nested.equals(other.nested));
    }
    boolean isDtd() {
      return path.getPath().endsWith(".dtd");
    }
    boolean sameDirectory(Entry dest) {
      if (!sameArchive(dest)) return false;
      String p = path.getPath();
      String d = dest.path.getPath();
      int slash = p.lastIndexOf('/');
      String dir = slash < 0 ? "" : p.substring(0, slash + 1);
      return d.startsWith(dir) && d.indexOf('/', dir.length()) < 0;
    }
    boolean containsReference(String literal, Entry dest) {
      if (literal == null || !sameArchive(dest)) return false;
      try {
        URI relative = new URI(literal);
        return relativePath(relative) && path.resolve(relative).normalize().equals(dest.path);
      } catch (URISyntaxException invalid) {
        return false;
      }
    }
  }

  static final class LocalFileEntry implements DocumentOrigin {
    final URI uri;
    final String path;
    final String parentDir;
    private Object lifetime;
    private WeakReference<Thread> parserThread;
    LocalFileEntry(URI uri, String path, String parentDir) {
      this.uri = uri;
      this.path = path;
      this.parentDir = parentDir;
    }
    boolean isUnderDir(String dir) {
      return dir != null && dir.length() > 1 && dir.endsWith("/")
          && path.startsWith(dir) && path.length() > dir.length();
    }
    boolean sameSchemaReference(String base, String requested, String literal, LocalFileEntry dest) {
      return path.endsWith(".xsd") && dest.path.endsWith(".dtd") && parentDir.equals(dest.parentDir)
          && uri.toString().equals(base) && dest.uri.toString().equals(literal)
          && path.equals(uri.getRawPath()) && dest.path.equals(dest.uri.getRawPath())
          && dest.path.substring(parentDir.length()).equals(requested) && containsReference(requested, dest);
    }
    boolean containsReference(String literal, LocalFileEntry dest) {
      if (literal == null || !dest.isUnderDir(parentDir)) return false;
      try {
        URI relative = new URI(literal);
        return relativePath(relative) && uri.resolve(relative).normalize().getPath().equals(dest.path);
      } catch (URISyntaxException invalid) {
        return false;
      }
    }
  }
}
