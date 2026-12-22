package io.ohmyrasp.agent.backport;

import io.ohmyrasp.agent.file.EscapingPath;
import io.ohmyrasp.agent.file.GeneratedScriptRules;
import io.ohmyrasp.agent.file.HostReadPath;
import io.ohmyrasp.agent.file.HostFileSystem;
import io.ohmyrasp.agent.file.JavacClassOutput;
import io.ohmyrasp.agent.file.ModuleCache;
import io.ohmyrasp.agent.file.ScriptFileWrite;
import io.ohmyrasp.agent.file.HostDirectory;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.rules.general.PlotWrite;
import io.ohmyrasp.agent.file.HostDelete;
import io.ohmyrasp.agent.http.ArchiveUploadPolicy;
import io.ohmyrasp.agent.http.MultipartFilename;
import java.io.File;
import java.lang.reflect.Array;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import static io.ohmyrasp.agent.backport.BackportEventWriter.*;
import static io.ohmyrasp.agent.backport.BackportRequestHooks.*;
import static io.ohmyrasp.agent.backport.BackportRequestClassifier.*;
import static io.ohmyrasp.agent.backport.BackportSqlHooks.*;
import static io.ohmyrasp.agent.backport.BackportProcessNetworkHooks.*;
import static io.ohmyrasp.agent.backport.BackportDeserExpressionHooks.*;
import io.ohmyrasp.agent.backport.BackportRequestHooks.RequestOrigin;
import io.ohmyrasp.agent.backport.BackportRequestHooks.RequestSnapshot;

/** File read/write/list/delete, NIO, archive, and multipart upload hooks for the backport lines. */
final class BackportFileHooks {
  private static final int ORD_FILEUPLOAD_SCRIPT = RuleIds.ordinalOf("fileUpload_multipart_script");
  private static final int ORD_FILEUPLOAD_ARCHIVE = RuleIds.ordinalOf("fileUpload_java_archive");
  private static final int ORD_FILE_SENSITIVE_READ = RuleIds.ordinalOf("file_sensitive_read");
  private static final int ORD_DIRECTORY_USERINPUT = RuleIds.ordinalOf("directory_userinput");
  private static final int ORD_DELETEFILE_USERINPUT = RuleIds.ordinalOf("deleteFile_userinput");
  private static final int ORD_WRITEFILE_SCRIPT = RuleIds.ordinalOf("writeFile_script");
  private static final int ORD_WRITEFILE_GENERATED_SCRIPT =
      RuleIds.ordinalOf("writeFile_generated_script");
  private static final int ORD_ARCHIVE_TRAVERSAL = RuleIds.ordinalOf("archive_traversal");

  private BackportFileHooks() {}

  static final Pattern MULTIPART_SCRIPT_UPLOAD_FILE =
      Pattern.compile(
          "(?i)(?:.+\\.(?:jsp|jspx|jspf|php|asp|aspx|ashx|cer|asa)|(?:^|.*/)(?:\\.htaccess|\\.user\\.ini))$");

  static final Pattern MULTIPART_HTML_UPLOAD_FILE =
      Pattern.compile("(?i).+\\.(?:html?|shtml|xhtml|svg)$");

  static final Pattern MULTIPART_EXECUTABLE_UPLOAD_FILE =
      Pattern.compile("(?i).+\\.(?:exe|dll|so|dylib|msi|scr|com|bat|cmd|ps1|sh|bash)$");

  static final Pattern MULTIPART_EXPRESSION_UPLOAD_FILE =
      Pattern.compile(
          "(?is)(?:%\\{|\\$\\{|#(?:context|application|session|request|response)|\\b(?:ognl|freemarker|execute)\\b|\\x00)");

  static final Pattern MULTIPART_TRAVERSAL_UPLOAD_FILE =
      Pattern.compile("(?i)(?:^|/|%2f|%5c)\\.\\.(?:/|$|%2f|%5c)");

  static void afterMultipartAccess(Object source, Object result, boolean iterator) {
    if (inactive()) return;
    DISPATCH.multipartAccess(source, result, iterator);
  }

  static void afterMultipartLookup(Object result, Object request, int kind, boolean bulk) {
    if (inactive()) return;
    DISPATCH.multipartResult(request, result, kind, bulk);
    if (kind == io.ohmyrasp.agent.http.MultipartFilename.SERVLET_REQUEST) {
      BackportRequestHooks.adoptAfterMultipartLookup(request);
    }
  }

  static void inspectMultipartFilename(String filename, boolean archiveOnly) {
    if (inactive()) return;
    if (MultipartFilename.eligible() && (!archiveOnly || DISPATCH.deliveredPart(MultipartFilename.receiver()))) {
      inspectFileUpload(filename, archiveOnly);
    }
  }

  static void beforeFileUpload(String filename) {
    if (inactive()) return;
    if (filename == null) return;
    inspectFileUpload(filename, false);
  }

  static void inspectFileUpload(String filename, boolean archiveOnly) {
    if (RaspRuntime.detectionOff() || DISPATCH.inspectingRequest()) return;
    long started = System.nanoTime();
    Finding finding = archiveOnly ? classifyArchiveUpload(filename) : classifyFileUpload(filename);
    if (finding == null) {
      recordRuleTiming(archiveOnly ? ORD_FILEUPLOAD_ARCHIVE : ORD_FILEUPLOAD_SCRIPT, false, started);
      BackportSemanticHooks.probeFileUpload("MultipartUpload.filename", filename);
      return;
    }
    if ("fileUpload_path_traversal".equals(finding.algorithm)
        && !MULTIPART_EXPRESSION_UPLOAD_FILE.matcher(filename).find()) {
      String leaf = MultipartFilename.projectedLeaf(filename, RaspRuntime.controlSnapshot(), false);
      if (leaf != null && classifyFileUpload(leaf) == null) {
        MultipartFilename.deferProjection(filename);
        recordRuleTiming(finding.algorithm, false, started);
        return;
      }
    }
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    String action = block ? "block" : "log";
    if (MultipartFilename.eligible()) {
      if (!block && MultipartFilename.repeated(DISPATCH.servletRequest(), filename,
          finding.algorithm, finding.decisionBasis == null ? "" : finding.decisionBasis, finding.policyDigest)) return;
    } else {
      RequestSnapshot request = CURRENT_REQUEST.get();
      String previous = request == null ? LAST_LOGGED_FILE_UPLOAD.get() : request.lastUpload;
      if (!block && repeats(finding.detailValue, previous)) return;
      if (request == null) LAST_LOGGED_FILE_UPLOAD.set(finding.detailValue);
      else request.lastUpload = finding.detailValue;
    }
    if (!block && "fileUpload_multipart_html".equals(finding.algorithm)
        && MultipartFilename.plainHtmlName(filename) && RaspRuntime.controlSnapshot().usesDefaultRules()) {
      finding = new Finding(finding.algorithm, finding.confidence, "HTML document name submitted",
          finding.detailKey, finding.detailValue, MultipartFilename.HTML_NAME);
    }
    appendEvent(finding, "MultipartUpload.filename", action);
    if (block) throw line().block("OhMyRASP " + line().displayName + " blocked suspicious file upload");
  }

  static void beforeFileRead(Object path) {
    if (inactive()) return;
    if (RaspRuntime.inOwnIo()) return; // the agent's own I/O (the hook-miss worker reads a manifest): before any classification
    if (RaspRuntime.detectionOff()) return;
    if (!HostReadPath.isHostPath(path)) return;
    long started = System.nanoTime();
    String pathStr = pathValue(path);
    Finding finding = classifyFileRead(pathStr, HostReadPath.OpenPolicy.PATH_ONLY);
    emitFileFinding(finding, LAST_LOGGED_FILE_READ, "FileInputStream.open", ORD_FILE_SENSITIVE_READ, started);
    if (finding == null) {
      BackportSemanticHooks.probeReadFile("FileInputStream.open", pathStr);
    }
  }

  static void captureDirectoryWalk(Object walker, java.nio.file.Path path) {
    if (inactive()) return;
    RequestSnapshot request = currentRequest();
    if (RaspRuntime.detectionOff() || request == null || path == null || !HostReadPath.isHostPath(path)) return;
    RequestOrigin inputs = RequestOrigin.of(request.inputValues());
    HostDirectory.submitted(walker, inputs, HostDirectory.selected(path.toString(), inputs, false));
  }

  /** Returns the visit it opened, the token the walker's exit passes to HostDirectory.visited, or null. */
  static Object beginDirectoryVisit(Object walker, java.nio.file.Path path) {
    if (inactive()) return null;
    return HostDirectory.visiting(walker, path, CURRENT_REQUEST.get() != null);
  }

  static void afterFileList(String[] entries, String path) {
    if (inactive()) return;
    if (entries != null) inspectListedDirectory(path, null, false, null);
  }

  static void afterDirectoryOpen(java.nio.file.DirectoryStream<?> opened, java.nio.file.Path path, boolean relativeApi) {
    if (inactive()) return;
    if (opened == null) return;
    try { inspectListedDirectory(path.toString(), opened, relativeApi && !path.isAbsolute(), HostDirectory.origin(path)); }
    catch (RuntimeException denied) { if (line().isBlock(denied)) HostDirectory.closeDenied(opened, denied); throw denied; }
  }

  static void inspectListedDirectory(String path, java.nio.file.DirectoryStream<?> opened, boolean relative, HostDirectory.Walk walk) {
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    RequestSnapshot request = currentRequest();
    RequestOrigin origin = walk == null ? null : (RequestOrigin) walk.origin;
    List<String> inputs = walk != null ? origin : request != null ? request.inputValues() : null;
    boolean direct = HostDirectory.selected(path, inputs, relative);
    if (!direct && (walk == null || !walk.selected)) {
      recordRuleTiming(ORD_DIRECTORY_USERINPUT, false, started);
      return;
    }
    String root = HostDirectory.protectedRoot(path, opened, relative);
    if (root.isEmpty()) {
      recordRuleTiming(ORD_DIRECTORY_USERINPUT, false, started);
      return;
    }
    Finding finding = new Finding(rule("directory_userinput"), 90, "Request selected a protected directory listing",
        "path", root, direct ? "selected_directory" : "selected_directory_walk");
    // A walk created inside a request carries that request (its origin) onto the thread that consumes it.
    if (origin != null) CARRIED.set(origin);
    boolean block;
    try {
      block = shouldBlock(finding, origin != null);
      recordRuleTiming(finding.algorithm, block, started);
      String operation = opened == null ? "FileSystem.list" : relative ? "SecureDirectoryStream.open" : "DirectoryStream.open";
      appendEvent(finding, operation, block ? "block" : "log");
    } finally {
      CARRIED.remove();
    }
    if (block) throw line().block("OhMyRASP blocked a directory listing");
  }

  static void beforeHostDelete(java.nio.file.Path path) {
    if (inactive()) return;
    inspectDelete(path, null, -1, false);
  }

  static void beforeSecureDelete(int directoryFd, java.nio.file.SecureDirectoryStream<java.nio.file.Path> directory,
      java.nio.file.Path path, int flags) {
    if (inactive()) return;
    inspectDelete(path, directory, directoryFd, flags != 0);
  }

  static void inspectDelete(java.nio.file.Path path, java.nio.file.SecureDirectoryStream<java.nio.file.Path> directory,
      int directoryFd, boolean removeDirectory) {
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    RequestSnapshot request = currentRequest();
    if (request == null || request.inputValues() == null) return;
    HostDelete entry = new HostDelete(path, directoryFd, directory != null, true);
    for (String input : request.inputValues()) {
      if (entry.match(input) != HostDelete.Basis.ESCAPING_ENTRY) continue;
      if (directory != null && !HostDelete.hasEntry(directory, path, removeDirectory)) {
        recordRuleTiming(ORD_DELETEFILE_USERINPUT, false, started);
        return;
      }
      Finding finding = new Finding("deleteFile_userinput", 85, "Request selected an entry outside the base directory",
          "path", entry.path(), "escaping_entry");
      boolean block = shouldBlock(finding);
      recordRuleTiming(finding.algorithm, block, started);
      appendEvent(finding, directory == null ? "host_entry_removal" : "descriptor_relative_unlink", block ? "block" : "log");
      if (block) throw line().block("OhMyRASP blocked a file removal");
      return;
    }
    recordRuleTiming(ORD_DELETEFILE_USERINPUT, false, started);
  }

  static void beforeStreamFileRead(String path, String hook) {
    if (inactive()) return;
    if (!RaspRuntime.detectionOff()) {
      long started = System.nanoTime();
      Finding finding = classifyFileRead(path, HostReadPath.OpenPolicy.FOLLOW);
      emitFileFinding(finding, null, hook, ORD_FILE_SENSITIVE_READ, started);
      if (finding == null) {
        BackportSemanticHooks.probeReadFile(hook, path);
      }
    }
  }

  static void beforeRandomFileWrite(String path, int writable) {
    if (inactive()) return;
    if (writable != 0) beforeFileWrite(path);
  }

  static void beforeFileWrite(Object path) {
    if (inactive()) return;
    inspectFileWrite(path, false);
  }

  static void beforePathCopy(Object from, Object to) {
    if (inactive() || RaspRuntime.inOwnIo() || RaspRuntime.detectionOff()) return;
    if (from == null || to == null || HostFileSystem.selfCopy(from, to)) {
      ARCHIVE_ENTRY.remove();
      return;
    }
    inspectFileWrite(to, true);
  }

  private static void inspectFileWrite(Object path, boolean pathCopy) {
    ModuleCache cache = ModuleCache.take();
    if (RaspRuntime.inOwnIo()) return; // the agent's own I/O: before any application state
    if (RaspRuntime.detectionOff()) return;
    if (!ARCHIVE_ENTRY.hostDestination(path)) return;
    String rawPath = pathValue(path);
    String normalizedPath = normalizePath(rawPath);
    String entry = ARCHIVE_ENTRY.take();
    if (entry != null) {
      long archiveStarted = System.nanoTime();
      emitFileFinding(classifyArchiveWrite(entry, rawPath, null), LAST_LOGGED_ARCHIVE, "ArchiveEntry.write",
          ORD_ARCHIVE_TRAVERSAL, archiveStarted);
    }
    long started = System.nanoTime();
    Finding finding = classifyFileWrite(normalizedPath);
    if (entry == null && finding != null && "deployment_artifact".equals(finding.decisionBasis)
        && defaultBackground() && JavacClassOutput.matches(path)) {
      finding = null;
    }
    if (cache != null && entry == null && finding != null && "deployment_artifact".equals(finding.decisionBasis)
        && defaultBackground()) {
      ModuleCache.Origin origin = cache.origin(rawPath);
      if (origin != null && !origin.readOnlyStartup) {
        finding = new Finding(finding.algorithm, finding.confidence, ModuleCache.LOCAL_MESSAGE, finding.detailKey,
            finding.detailValue, finding.decisionBasis, null,
            new String[] {"member", origin.member, "file_operation", ModuleCache.LOCAL_OPERATION}, finding.parameter);
      } else if (origin != null) {
        // A later independent write of the same name needs its own enforcement and report.
        LAST_LOGGED_FILE_WRITE.remove();
        finding = new Finding(finding.algorithm, finding.confidence, ModuleCache.MESSAGE, "path", rawPath,
            finding.decisionBasis, null, new String[] {"member", origin.member}, finding.parameter);
        emitFileFinding(finding, null, "FileOutputStream.open", ORD_WRITEFILE_SCRIPT, started);
        return;
      }
    }
    if (pathCopy && finding != null) {
      finding = new Finding(finding.algorithm, finding.confidence, finding.message, finding.detailKey,
          finding.detailValue, finding.decisionBasis, null, new String[]{"file_operation", "Files.copy"},
          finding.parameter);
    }
    emitFileFinding(finding, LAST_LOGGED_FILE_WRITE, "FileOutputStream.open", ORD_WRITEFILE_SCRIPT, started);
    if (finding == null) {
      BackportSemanticHooks.probeWriteFile("FileOutputStream.open", normalizedPath);
    }
  }

  static void inspectPlotWrite(PlotWrite attempt) {
    if (inactive()) return;
    if (RaspRuntime.inOwnIo()) return; // the agent's own I/O: before any application state
    if (attempt == null) return;
    try {
      if (!attempt.hasDirective() || RaspRuntime.detectionOff()) return;
      long started = System.nanoTime();
      Finding finding = new Finding(rule("file_generated_plot_script_command"), 91,
          "A plot directive reached its open output stream", "path", attempt.path(), "plot_stream_write");
      boolean block = shouldBlock(finding);
      recordRuleTiming(finding.algorithm, block, started);
      appendEvent(finding, "FileOutputStream.write", block ? "block" : "log");
      if (block) throw line().block("OhMyRASP blocked a plot directive");
    } catch (RuntimeException | Error failure) {
      PlotWrite.cancelled(attempt);
      throw failure;
    }
  }

  static void beforeRandomAccessFileOpen(Object path, String mode) {
    if (inactive()) return;
    if (mode != null && mode.toLowerCase(Locale.ROOT).indexOf('w') >= 0) {
      beforeFileWrite(path);
    } else {
      beforeFileRead(path);
    }
  }

  static void beforeUnixFileOpen(java.nio.file.Path path, boolean read, int directoryFd) {
    if (inactive()) return;
    beforeUnixFileOpen(path, read, directoryFd, false, false);
  }

  static void beforeUnixFileOpen(java.nio.file.Path path, boolean read, int directoryFd,
      boolean noFollowFinal, boolean creatingNew) {
    if (inactive()) return;
    if (RaspRuntime.inOwnIo()) return; // the agent's own I/O: before any application state
    if (HostReadPath.nativeRead(path, read && !creatingNew, directoryFd) && !RaspRuntime.detectionOff()) {
      long started = System.nanoTime();
      HostReadPath.OpenPolicy links = noFollowFinal ? HostReadPath.OpenPolicy.NOFOLLOW_FINAL : HostReadPath.OpenPolicy.FOLLOW;
      emitFileFinding(classifyFileRead(path.toString(), links), null, "UnixChannelFactory.open",
          ORD_FILE_SENSITIVE_READ, started);
    }
  }

  /** Returns the facade it opened, the token the facade's exit passes to HostReadPath.endFacade, or null. */
  static Object beginNioRead(Object path) {
    if (inactive()) return null;
    Object facade = HostReadPath.beginFacade(path);
    try { beforeNioFileRead(path); }
    catch (RuntimeException | Error failure) { HostReadPath.endFacade(facade); throw failure; }
    return facade;
  }

  /** Returns the facade it opened, the token the facade's exit passes to HostReadPath.endFacade, or null. */
  static Object beginNioChannel(Object path, Object options) {
    if (inactive()) return null;
    Object facade = HostReadPath.beginFacade(path);
    try { beforeNioByteChannelOpen(path, options); }
    catch (RuntimeException | Error failure) { HostReadPath.endFacade(facade); throw failure; }
    return facade;
  }

  static void beforeNioFileRead(Object path) {
    if (inactive()) return;
    if (RaspRuntime.inOwnIo()) return; // the agent's own I/O: before any application state
    if (RaspRuntime.detectionOff()) return;
    if (HostReadPath.needsFacadeRead(path)) {
      long started = System.nanoTime();
      emitFileFinding(classifyFileRead(pathValue(path), HostReadPath.OpenPolicy.PATH_ONLY),
          LAST_LOGGED_FILE_READ, "FileInputStream.open", ORD_FILE_SENSITIVE_READ, started);
    }
  }

  static void beforeNioFileWrite(Object path) {
    if (inactive()) return;
    beforeFileWrite(path);
  }

  static void beforeGeneratedScriptFileWrite(Object path, Object content) {
    if (inactive()) return;
    if (RaspRuntime.inOwnIo() || RaspRuntime.detectionOff()) return;
    if (!HostReadPath.isHostPath(path)) return;
    RequestSnapshot request = currentRequest();
    if (request == null) return;
    String text = generatedScriptText(content);
    if (text.length() == 0) return;
    String normalizedPath = normalizePath(pathValue(path));
    long started = System.nanoTime();
    if (!GeneratedScriptRules.matchesRequestGeneratedScript(normalizedPath, text, request.inputValues())) {
      recordRuleTiming(ORD_WRITEFILE_GENERATED_SCRIPT, false, started);
      return;
    }
    Finding finding = new Finding(
        rule("writeFile_generated_script"),
        90,
        "Request-controlled generated script contains an interpreter execution primitive",
        "path",
        abbreviate(normalizedPath, 1200));
    emitFileFinding(finding, LAST_LOGGED_FILE_WRITE, "Files.write", ORD_WRITEFILE_GENERATED_SCRIPT, started);
  }

  private static String generatedScriptText(Object content) {
    if (content instanceof byte[]) {
      byte[] bytes = (byte[]) content;
      int len = Math.min(bytes.length, 8192);
      return len <= 0 ? "" : new String(bytes, 0, len, java.nio.charset.StandardCharsets.UTF_8);
    }
    if (content instanceof CharSequence) {
      CharSequence chars = (CharSequence) content;
      int len = Math.min(chars.length(), 8192);
      return len <= 0 ? "" : chars.subSequence(0, len).toString();
    }
    return "";
  }

  static void beforeNioByteChannelOpen(Object path, Object options) {
    if (inactive()) return;
    if (RaspRuntime.inOwnIo()) return; // the agent's own I/O: before any application state
    if (nioOptionsContainWrite(options)) {
      beforeFileWrite(path);
    } else {
      beforeNioFileRead(path);
    }
  }

  static void afterArchiveEntryName(String name) {
    if (inactive()) return;
    if (ModuleCache.inspecting()) return;
    if (RaspRuntime.inOwnIo()) return; // the agent's own I/O: before any bookkeeping of application state
    ARCHIVE_ENTRY.observe(name);
  }

  static boolean isScriptFilePath(String value) {
    if (value == null) {
      return false;
    }
    return ScriptFileWrite.isScriptFile(value.trim().replace('\\', '/'));
  }

  static Finding classifyFileRead(String path, HostReadPath.OpenPolicy links) {
    if (io.ohmyrasp.agent.xml.AttachmentFileRead.selected(path)) {
      return new Finding(rule("file_sensitive_read"), 95, "External attachment reference opened a host file",
          "path", path, "attachment_file_open");
    }
    String normalized = HostReadPath.location(path);
    if (normalized.isEmpty()) return null;
    boolean hosts = HostReadPath.isHostsFile(normalized);
    if (!hosts && HostReadPath.isProtectedHostFile(normalized) && HostReadPath.confirmsLocation(path)) {
      return new Finding(rule("file_sensitive_read"), fileReadConfidence(normalized),
          "Sensitive file read reached a " + line().displayName + " file sink", "path", normalized,
          path.equals(normalized) ? null : "normalized_read_location");
    }
    RequestSnapshot request = currentRequest();
    if (request == null || !HostReadPath.selected(path, request.inputValues())) return null;
    if (hosts && HostReadPath.confirmsLocation(path)) {
      return new Finding(rule("file_sensitive_read"), fileReadConfidence(normalized),
          "Request selected the system hosts file", "path", normalized, "request_selected_hosts");
    }
    String resolved = links.resolvedLocation(path);
    if (resolved.equals(normalized) || !(HostReadPath.isProtectedHostFile(resolved) || HostReadPath.isHostsFile(resolved))) {
      return null;
    }
    return new Finding(rule("file_sensitive_read"), fileReadConfidence(resolved),
        "Request-selected path resolves to a protected host file", "path", resolved, "resolved_request_file");
  }

  static Finding classifyFileWrite(String path) {
    String normalized = normalizePath(path);
    String basis = ScriptFileWrite.protectedWriteBasis(normalized);
    if (basis == null) {
      return null;
    }
    return new Finding(
        rule("file_script_write"),
        90,
        "Script or executable file write reached a " + line().displayName + " file sink",
        "path",
        normalized,
        basis);
  }

  static Finding classifyFileUpload(String filename) {
    String normalized = normalizePath(filename);
    if (normalized.length() == 0) {
      return null;
    }
    if (MULTIPART_TRAVERSAL_UPLOAD_FILE.matcher(normalized).find()) {
      return new Finding(
          "fileUpload_path_traversal",
          93,
          "Multipart upload filename contains path traversal",
          "filename",
          normalized);
    }
    if (MULTIPART_EXPRESSION_UPLOAD_FILE.matcher(normalized).find()) {
      return new Finding(
          "fileUpload_multipart_expression",
          91,
          "Multipart upload filename contains an expression payload",
          "filename",
          normalized);
    }
    if (MULTIPART_SCRIPT_UPLOAD_FILE.matcher(normalized).matches()) {
      return new Finding(
          "fileUpload_multipart_script",
          92,
          "Multipart upload contains a server-side script filename",
          "filename",
          normalized);
    }
    if (MULTIPART_HTML_UPLOAD_FILE.matcher(normalized).matches()) {
      return new Finding(
          "fileUpload_multipart_html",
          82,
          "Multipart upload contains an active HTML document filename",
          "filename",
          normalized);
    }
    if (MULTIPART_EXECUTABLE_UPLOAD_FILE.matcher(normalized).matches()) {
      return new Finding(
          "fileUpload_multipart_exe",
          88,
          "Multipart upload contains an executable filename",
          "filename",
          normalized);
    }
    return classifyArchiveUpload(filename);
  }

  static Finding classifyArchiveUpload(String filename) {
    if (!ArchiveUploadPolicy.isArchive(filename)) return null;
    ArchiveUploadPolicy.Evaluation evaluation = ArchiveUploadPolicy.inspect(DISPATCH.servletRequest());
    String basis = evaluation.decision.denialBasis();
    if (basis == null) return null;
    return new Finding(
        "fileUpload_java_archive",
        90,
        "Java archive upload conflicts with the application's deployment policy",
        "filename",
        normalizePath(filename), basis, evaluation.policyDigest, null, null);
  }

  static Finding classifyArchiveWrite(String entry, String path, String basis) {
    if (!EscapingPath.matches(entry, path)) {
      return null;
    }
    return new Finding(
        rule("archive_entry_traversal_write"),
        92,
        "Archive entry traversal reached a " + line().displayName + " file write sink",
        "entry",
        entry + " -> " + path, basis);
  }

  static int fileReadConfidence(String path) {
    String lower = path.toLowerCase(Locale.ROOT);
    if (lower.endsWith("/etc/shadow") || lower.endsWith("/proc/self/environ")) {
      return 95;
    }
    if (lower.endsWith("/id_rsa") || lower.endsWith("/authorized_keys")) {
      return 94;
    }
    return 90;
  }

  static boolean nioOptionsContainWrite(Object options) {
    if (options == null) {
      return false;
    }
    if (options instanceof Iterable<?>) {
      for (Object option : (Iterable<?>) options) {
        if (isNioWriteOption(option)) {
          return true;
        }
      }
      return false;
    }
    Class<?> type = options.getClass();
    if (type.isArray()) {
      int length = Array.getLength(options);
      for (int i = 0; i < length; i++) {
        if (isNioWriteOption(Array.get(options, i))) {
          return true;
        }
      }
      return false;
    }
    return isNioWriteOption(options);
  }

  static boolean isNioWriteOption(Object option) {
    return option == java.nio.file.StandardOpenOption.WRITE || option == java.nio.file.StandardOpenOption.APPEND
        || (option instanceof String && ("WRITE".equalsIgnoreCase((String) option)
            || "APPEND".equalsIgnoreCase((String) option)));
  }

  static void emitFileFinding(
      Finding finding, ThreadLocal<String> lastLoggedPath, String hook) {
    emitFileFinding(finding, lastLoggedPath, hook, -1, -1L);
  }

  static void emitFileFinding(
      Finding finding,
      ThreadLocal<String> lastLoggedPath,
      String hook,
      int fallbackOrdinal,
      long startedNanos) {
    if (finding == null) {
      if (startedNanos >= 0L) {
        recordRuleTiming(fallbackOrdinal, false, startedNanos);
      }
      return;
    }
    boolean block = shouldBlock(finding);
    if (startedNanos >= 0L) {
      recordRuleTiming(finding.algorithm, block, startedNanos);
    }
    String action = block ? "block" : "log";
    if ("attachment_file_open".equals(finding.decisionBasis)) {
      if (!block && io.ohmyrasp.agent.xml.AttachmentFileRead.repeated()) return;
    } else if ((lastLoggedPath == LAST_LOGGED_FILE_READ || lastLoggedPath == null)
        && !block && HostReadPath.repeated(finding.detailValue, finding.algorithm)) {
      return;
    } else if (lastLoggedPath != null) {
      if (!block && repeats(finding.detailValue, lastLoggedPath.get())) return;
      lastLoggedPath.set(finding.detailValue);
    }
    appendEvent(finding, hook, action);
    if (block) {
      throw line().block("OhMyRASP " + line().displayName + " blocked suspicious file access");
    }
  }

  static String pathValue(Object path) {
    if (path == null) {
      return "";
    }
    if (path instanceof File) {
      return ((File) path).getPath();
    }
    return String.valueOf(path);
  }

  static String normalizePath(String path) {
    if (path == null) {
      return "";
    }
    String normalized = path.trim().replace('\\', '/');
    while (normalized.indexOf("//") >= 0) {
      normalized = normalized.replace("//", "/");
    }
    return normalized;
  }
}
