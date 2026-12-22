package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.detect.FileAccessDetector;
import io.ohmyrasp.agent.detect.FileUploadDetector;
import io.ohmyrasp.agent.detect.HostFileMutationDetector;
import io.ohmyrasp.agent.detect.NetworkDestinationDetector;
import io.ohmyrasp.agent.file.HostDelete;
import io.ohmyrasp.agent.file.HostDirectory;
import io.ohmyrasp.agent.file.HostFileSystem;
import io.ohmyrasp.agent.file.HostReadPath;
import io.ohmyrasp.agent.file.JavacClassOutput;
import io.ohmyrasp.agent.file.ModuleCache;
import io.ohmyrasp.agent.file.UnixDeleteVisitor;
import io.ohmyrasp.agent.file.WindowsDataStream;
import io.ohmyrasp.agent.http.ArchiveUploadPolicy;
import io.ohmyrasp.agent.http.MultipartFilename;
import io.ohmyrasp.agent.jmx.JmxWriteScope;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.rules.general.PlotWrite;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import io.ohmyrasp.agent.xml.AttachmentFileRead;
import io.ohmyrasp.agent.xml.XmlCatalogResolution;
import java.io.File;
import java.net.URL;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.SecureDirectoryStream;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.function.Predicate;
import java.util.zip.ZipEntry;
import org.xml.sax.InputSource;

/**
 * File-access, file-mutation, directory-listing, multipart/upload, archive-extraction, and
 * XML/XXE entity hook internals delegated from {@link OhMyRaspHooks}.
 */
final class FileHooks {
  private static final int ORD_JMX_FILE_WRITE = RuleIds.ordinalOf("jmx_file_write");
  private static final int ORD_ARCHIVE_TRAVERSAL = RuleIds.ordinalOf("archive_traversal");
  private static final int ORD_READFILE_ARG_EXPANSION =
      RuleIds.ordinalOf("readFile_argument_expansion");
  private static final int ORD_READFILE_UNWANTED = RuleIds.ordinalOf("readFile_unwanted");
  private static final int ORD_WRITEFILE_SCRIPT = RuleIds.ordinalOf("writeFile_script");
  private static final int ORD_WRITEFILE_NTFS = RuleIds.ordinalOf("writeFile_NTFS");
  private static final int ORD_WRITEFILE_GENERATED_SCRIPT =
      RuleIds.ordinalOf("writeFile_generated_script");
  private static final int ORD_DIRECTORY_USERINPUT = RuleIds.ordinalOf("directory_userinput");
  private static final int ORD_DELETEFILE_USERINPUT = RuleIds.ordinalOf("deleteFile_userinput");
  private static final int ORD_FILEUPLOAD_SCRIPT = RuleIds.ordinalOf("fileUpload_multipart_script");
  private static final int ORD_FILEUPLOAD_ARCHIVE = RuleIds.ordinalOf("fileUpload_java_archive");
  private static final int ORD_XXE_PROTOCOL = RuleIds.ordinalOf("xxe_protocol");
  private static final int ORD_XXE_FILE = RuleIds.ordinalOf("xxe_file");
  private static final int ORD_SSRF_PROTOCOL = RuleIds.ordinalOf("ssrf_protocol");

  private static final java.util.function.BooleanSupplier XML_PARSER_STACK = HookSupport::isXmlParserStack;
  private static final Supplier<List<String>> CURRENT_STACK = HookSupport::stackTraceClassNames;

  private static final Predicate<String> ATTACHMENT_REPEAT = ignored -> AttachmentFileRead.repeated();

  private record ReadObservation(String path, String basis) implements Predicate<String> {
    public boolean test(String algorithm) { return HostReadPath.repeated(path, algorithm + ":" + basis); }
  }

  private record UploadObservation(String filename, String basis, String digest) implements Predicate<String> {
    public boolean test(String algorithm) {
      return MultipartFilename.repeated(RequestHooks.dispatch().servletRequest(), filename, algorithm, basis, digest);
    }
  }

  private record GeneratedObservation(GeneratedLineWrite output) implements Predicate<String> {
    public boolean test(String ignored) { return output.repeated(); }
  }

  private FileHooks() {}

  static void beforeJmxStreamWrite(String path, int write) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    JmxWriteScope scope = write != 0 ? JmxWriteScope.current() : null;
    if (scope != null && !HookEmission.detectionDisabled()) {
      long started = System.nanoTime();
      HookEmission.emitTimed(HostFileMutationDetector.detectJmxFileWrite(
          path, scope, "stream_open", OhMyRaspHooks.currentRequest()), ORD_JMX_FILE_WRITE, started);
    }
  }

  static void beforeUnixChannelWrite(Path path, int directoryFd, boolean write) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (!write) return;
    var open = HookSupport.ARCHIVE_ENTRY.atChannelOpen(path, directoryFd);
    if (open != null && !HookEmission.detectionDisabled()) {
      long started = System.nanoTime();
      HookEmission.emitTimed(HostFileMutationDetector.detectArchiveExtraction(open, OhMyRaspHooks.currentRequest()),
          ORD_ARCHIVE_TRAVERSAL, started);
    }
    beforeJmxChannelWrite(path, directoryFd, true);
  }

  static void beforeJmxChannelWrite(Path path, int directoryFd, boolean write) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    JmxWriteScope scope = write ? JmxWriteScope.current() : null;
    if (scope != null && !HookEmission.detectionDisabled() && (directoryFd < 0 || path.isAbsolute())) {
      long started = System.nanoTime();
      HookEmission.emitTimed(HostFileMutationDetector.detectJmxFileWrite(
          path.toString(), scope, "channel_open", OhMyRaspHooks.currentRequest()), ORD_JMX_FILE_WRITE, started);
    }
  }

  static void beforeArgumentFileExpansion(Object arguments) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(FileAccessDetector.detectArgumentFileExpansion(
          "args4j", HookSupport.toStringList(arguments), OhMyRaspHooks.currentRequest()),
          ORD_READFILE_ARG_EXPANSION, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeArgumentFileExpansion", throwable);
    }
  }

  static void beforeStreamFileRead(String path, String hook) {
    inspectFileRead(path, HostReadPath.OpenPolicy.FOLLOW, hook);
  }

  static void beforeFileRead(String path) {
    inspectFileRead(path, HostReadPath.OpenPolicy.PATH_ONLY, null);
  }

  private static void inspectFileRead(String path, HostReadPath.OpenPolicy links, String operation) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      if (AttachmentFileRead.selected(path)) {
        Object origin = AttachmentFileRead.origin();
        RequestContext request = origin instanceof RequestContext source ? source : RequestContext.empty();
        HookEmission.emitTimed(Optional.of(Detection.log("ssrf", "ssrf_protocol", 95,
            "External attachment reference opened a host file", request,
            Map.of("scheme", "file", "mechanism", "cxf-aegis-xop", "path", path,
                "decision_basis", "attachment_file_open"))),
            ATTACHMENT_REPEAT,
            request.active() && request == OhMyRaspHooks.currentRequest(),
            ORD_SSRF_PROTOCOL, started);
      } else {
        var finding = FileAccessDetector.detectFileRead(
            path, OhMyRaspHooks.currentRequest(), XML_PARSER_STACK, HookEmission.policy().loaded(), links);
        if (finding.isPresent()) {
          Detection observed = finding.get();
          String basis = observed.details().getOrDefault("decision_basis", "");
          if (operation != null) {
            var details = new LinkedHashMap<>(observed.details());
            details.put("file_operation", operation);
            observed = new Detection(observed.timestamp(), observed.hook(), observed.algorithm(), observed.action(),
                observed.confidence(), observed.message(), observed.request(), details);
          }
          HookEmission.emitTimed(Optional.of(observed), new ReadObservation(path, basis),
              ORD_READFILE_UNWANTED, started);
        } else {
          HookEmission.recordRuleTiming(ORD_READFILE_UNWANTED, false, started);
          if (SemanticHooks.isActive()) {
            SemanticHooks.probeReadFile(
                operation != null ? operation : "File.read", path, OhMyRaspHooks.currentRequest());
          }
        }
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeFileRead", throwable);
    }
  }

  static void beforeFileReadObject(Object file) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    beforeFileRead(HookSupport.pathFrom(file));
  }

  static void beforeFileWrite(String path) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (HookEmission.detectionDisabled()) {
      return;
    }
    beforeFileWrite(path, HookSupport.stackTraceClassNames());
  }

  static void beforeFileWrite(String path, List<String> stackClassNames) {
    beforeFileWrite(path, stackClassNames, null);
  }

  private static void beforeFileWrite(String path, List<String> stackClassNames, Object operand) {
    beforeFileWrite(path, stackClassNames, operand, false);
  }

  static Detection moduleWrite(Detection event, String path, String member, boolean readOnlyStartup) {
    // The detector normalizes paths for matching. The receiver verifies the exact, case-sensitive JAR entry.
    if (!path.endsWith("/" + member)) return event;
    var details = new LinkedHashMap<>(event.details());
    details.put("path", path);
    details.put("member", member);
    if (!readOnlyStartup) details.put("file_operation", ModuleCache.LOCAL_OPERATION);
    return new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(), event.confidence(),
        readOnlyStartup ? ModuleCache.MESSAGE : ModuleCache.LOCAL_MESSAGE, event.request(), Map.copyOf(details));
  }

  private static void beforeFileWrite(String path, List<String> stackClassNames, Object operand, boolean pathCopy) {
    ModuleCache cache = ModuleCache.take();
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (HookEmission.detectionDisabled()) {
      return;
    }
    String archiveEntry = HookSupport.ARCHIVE_ENTRY.take();
    try {
      if (archiveEntry != null) {
        long archiveStarted = System.nanoTime();
        HookEmission.emitTimed(HostFileMutationDetector.detectArchiveExtraction(
            archiveEntry, path, OhMyRaspHooks.currentRequest()), ORD_ARCHIVE_TRAVERSAL, archiveStarted);
      }
      if (File.separatorChar != '\\' || WindowsDataStream.parse(path) == null) {
        long started = System.nanoTime();
        var request = OhMyRaspHooks.currentRequest();
        var writeFinding = HostFileMutationDetector.detectFileWrite(path, request, stackClassNames);
        if (archiveEntry == null && writeFinding.isPresent()
            && "writeFile_script".equals(writeFinding.get().algorithm())
            && "deployment_artifact".equals(writeFinding.get().details().get("decision_basis"))
            && HookEmission.defaultBackground(request)) {
          if (JavacClassOutput.matches(operand)) {
            writeFinding = Optional.empty();
          } else if (cache != null) {
            var origin = cache.origin(path);
            if (origin != null) {
              writeFinding = Optional.of(moduleWrite(writeFinding.get(), path, origin.member, origin.readOnlyStartup));
            }
          }
        }
        if (pathCopy && writeFinding.isPresent()) {
          var event = writeFinding.get();
          var details = new LinkedHashMap<>(event.details());
          details.put("file_operation", "Files.copy");
          writeFinding = Optional.of(new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(),
              event.confidence(), event.message(), event.request(), details));
        }
        HookEmission.emitTimed(writeFinding, ORD_WRITEFILE_SCRIPT, started);
        if (writeFinding.isEmpty() && SemanticHooks.isActive()) {
          SemanticHooks.probeWriteFile("File.write", path, OhMyRaspHooks.currentRequest());
        }
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeFileWrite", throwable);
    }
  }

  static void inspectPlotWrite(PlotWrite attempt) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (attempt == null) return;
    try {
      if (!attempt.hasDirective() || HookEmission.detectionDisabled()) return;
      long started = System.nanoTime();
      HookEmission.emitTimed(
          Optional.of(Detection.log(
              "writeFile",
              "writeFile_generated_script",
              91,
              "A plot directive reached its open output stream",
              OhMyRaspHooks.currentRequest(),
              Map.of("path", attempt.path(), "decision_basis", "plot_stream_write"))),
          ORD_WRITEFILE_GENERATED_SCRIPT, started);
    } catch (RuntimeException | Error failure) {
      PlotWrite.cancelled(attempt);
      throw failure;
    }
  }

  static void beforeWindowsStreamWrite(String path, int writeAccess) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (writeAccess == 0 || File.separatorChar != '\\') return;
    WindowsDataStream stream = WindowsDataStream.parse(path);
    if (stream == null || HookEmission.detectionDisabled()) return;
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(HostFileMutationDetector.detectWindowsStreamWrite(stream, OhMyRaspHooks.currentRequest(),
          stream.name().isEmpty() ? HookSupport.stackTraceClassNames() : List.of(),
          HookEmission.policy().selectsAlgorithm("writeFile_NTFS")), ORD_WRITEFILE_NTFS, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      HookEmission.quiet("beforeWindowsStreamWrite", failure);
    }
  }

  static void beforeFileWriteObject(Object file) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (HookEmission.detectionDisabled()) {
      return;
    }
    if (HookSupport.ARCHIVE_ENTRY.hostDestination(file)) beforeFileWrite(HookSupport.pathFrom(file));
  }

  static void beforeFileDelete(Object file) {
    if (HookEmission.detectionDisabled()) return;
    try {
      if (HostReadPath.isHostPath(file)) beforeFileDeletePath(HookSupport.pathFrom(file), "file_api_delete");
    } catch (OhMyRaspBlockException denied) {
      throw denied;
    } catch (Throwable failure) {
      HookEmission.quiet("beforeFileDelete", failure);
    }
  }

  static void beforeFileDeletePath(String value, String operation) {
    if (HookEmission.detectionDisabled() || value == null || value.isEmpty()) return;
    try {
      inspectDelete(Paths.get(value), null, -1, false, operation);
    } catch (InvalidPathException ignored) {
      // The JDK retains its normal failure behavior for invalid names.
    }
  }

  static void captureDirectoryWalk(Object walker, Path path) {
    RequestContext request = OhMyRaspHooks.currentRequest();
    if (!HookEmission.detectionDisabled() && request.active() && path != null && HostReadPath.isHostPath(path)) {
      HostDirectory.submitted(walker, request,
          FileAccessDetector.requestSelectsDirectory(path.toString(), request, false));
    }
  }

  static Object beginDirectoryVisit(Object walker, Path path) {
    return HostDirectory.visiting(walker, path, OhMyRaspHooks.currentRequest().active());
  }

  static void beforeDirectoryList(Object file) {
    if (!HookEmission.detectionDisabled() && HostReadPath.isHostPath(file)) {
      inspectDirectory(HookSupport.pathFrom(file), null, false, false, null, CURRENT_STACK);
    }
  }

  static void beforeDirectoryList(Object file, List<String> stackClassNames) {
    if (!HookEmission.detectionDisabled() && HostReadPath.isHostPath(file)) {
      inspectDirectory(HookSupport.pathFrom(file), null, false, false, null, new FileAccessDetector.SuppliedStack(stackClassNames));
    }
  }

  static void afterFileList(String[] entries, String path) {
    if (entries != null && !HookEmission.detectionDisabled()) {
      inspectDirectory(path, null, false, true, null, CURRENT_STACK);
    }
  }

  static void afterDirectoryOpen(DirectoryStream<?> opened, Path path, boolean relativeApi) {
    if (opened == null || HookEmission.detectionDisabled()) return;
    try {
      inspectDirectory(path.toString(), opened, relativeApi && !path.isAbsolute(), true,
          HostDirectory.origin(path), CURRENT_STACK);
    } catch (OhMyRaspBlockException denied) {
      HostDirectory.closeDenied(opened, denied);
      throw denied;
    }
  }

  private static void inspectDirectory(
      String path,
      DirectoryStream<?> opened,
      boolean relative,
      boolean observed,
      HostDirectory.Walk walk,
      Supplier<List<String>> stack) {
    long started = System.nanoTime();
    try {
      RequestContext current = OhMyRaspHooks.currentRequest();
      RequestContext origin = walk == null ? current
          : walk.origin instanceof RequestContext source ? source : RequestContext.empty();
      List<Detection> findings = FileAccessDetector.directoryListings(path, origin, opened, relative, observed,
          walk != null && walk.selected, new RequestHooks.SelectedBy(HookEmission.policy()), stack);
      if (findings.isEmpty()) {
        HookEmission.recordRuleTiming(ORD_DIRECTORY_USERINPUT, false, started);
        return;
      }
      for (Detection finding : findings) {
        if (observed) {
          var details = new LinkedHashMap<>(finding.details());
          details.put("directory_operation", opened == null ? "file_list"
              : relative ? "descriptor_relative_open" : "stream_open");
          finding = new Detection(finding.timestamp(), finding.hook(), finding.algorithm(), finding.action(),
              finding.confidence(), finding.message(), finding.request(), details);
        }
        HookEmission.emitTimed(Optional.of(finding), null, origin == current, ORD_DIRECTORY_USERINPUT, started);
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      HookEmission.quiet("inspectDirectory", failure);
    }
  }

  private static final java.util.concurrent.ConcurrentHashMap<Class<?>, java.lang.reflect.Field> DISPATCHER_PATH_FIELDS =
      new java.util.concurrent.ConcurrentHashMap<>();

  static void beforeDispatcherInclude(Object dispatcher, String function) {
    if (HookEmission.detectionDisabled() || dispatcher == null || !RequestHooks.dispatch().inRequest()) {
      return;
    }
    long started = System.nanoTime();
    try {
      String target = dispatcherTarget(dispatcher);
      if (target == null || target.isBlank()) {
        return;
      }
      var request = OhMyRaspHooks.currentRequest();
      boolean explicitInclude = HookEmission.policy().selectsAlgorithm("include_userinput");
      HookEmission.emitTimed(
          FileAccessDetector.detectInclude(target, target, function, request, explicitInclude),
          ORD_READFILE_UNWANTED,
          started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeDispatcherInclude", throwable);
    }
  }

  private static String dispatcherTarget(Object dispatcher) {
    Class<?> type = dispatcher.getClass();
    java.lang.reflect.Field field = DISPATCHER_PATH_FIELDS.get(type);
    if (field == null && !DISPATCHER_PATH_FIELDS.containsKey(type)) {
      field = findDispatcherField(type);
      if (field != null) {
        DISPATCHER_PATH_FIELDS.putIfAbsent(type, field);
      }
    }
    if (field == null) {
      return null;
    }
    try {
      Object value = field.get(dispatcher);
      return value == null ? null : String.valueOf(value);
    } catch (IllegalAccessException | RuntimeException ignored) {
      return null;
    }
  }

  private static java.lang.reflect.Field findDispatcherField(Class<?> type) {
    String[] candidates = {"requestURI", "_pathInContext", "path", "_uri", "servletPath"};
    for (String name : candidates) {
      for (Class<?> current = type; current != null && current != Object.class; current = current.getSuperclass()) {
        try {
          java.lang.reflect.Field field = current.getDeclaredField(name);
          field.setAccessible(true);
          return field;
        } catch (NoSuchFieldException ignored) {
          // Try next superclass or candidate name.
        } catch (RuntimeException ignored) {
          return null;
        }
      }
    }
    return null;
  }

  static void beforeInclude(String url, String realPath, String function) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(
          FileAccessDetector.detectInclude(url, realPath, function, OhMyRaspHooks.currentRequest()),
          ORD_READFILE_UNWANTED,
          started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeInclude", throwable);
    }
  }

  static void afterMultipartAccess(Object source, Object result, boolean iterator) {
    RequestHooks.dispatch().multipartAccess(source, result, iterator);
  }

  static void afterMultipartLookup(Object result, Object request, int kind, boolean bulk) {
    RequestHooks.dispatch().multipartResult(request, result, kind, bulk);
    if (kind == MultipartFilename.SERVLET_REQUEST) {
      RequestHooks.adoptAfterMultipartLookup(request);
    }
  }

  static void inspectMultipartFilename(String filename, boolean archiveOnly) {
    if (MultipartFilename.eligible() && (!archiveOnly || RequestHooks.dispatch().deliveredPart(MultipartFilename.receiver()))) {
      inspectFileUpload(filename, archiveOnly);
    }
  }

  static void beforeFileUpload(String filename) {
    if (filename == null) return;
    inspectFileUpload(filename, false);
  }

  private static void inspectFileUpload(String filename, boolean archiveOnly) {
    if (HookEmission.detectionDisabled() || RequestHooks.dispatch().inspectingRequest()) {
      return;
    }
    long started = System.nanoTime();
    int fallbackOrdinal = archiveOnly ? ORD_FILEUPLOAD_ARCHIVE : ORD_FILEUPLOAD_SCRIPT;
    try {
      ArchiveUploadPolicy.Evaluation evaluation = ArchiveUploadPolicy.isArchive(filename)
          ? ArchiveUploadPolicy.inspect(RequestHooks.dispatch().servletRequest()) : ArchiveUploadPolicy.UNSPECIFIED;
      ArchiveUploadPolicy.Decision decision = evaluation.decision;
      var finding = archiveOnly
          ? FileUploadDetector.deniedArchiveUpload(filename, OhMyRaspHooks.currentRequest(), decision)
          : FileUploadDetector.detectFileUpload(
              filename, OhMyRaspHooks.currentRequest(), decision, HookEmission.policy().loaded());
      if (finding.isPresent()) {
        Detection event = finding.get();
        if ("fileUpload_path_traversal".equals(event.algorithm())) {
          var state = AgentRuntime.get().state();
          String leaf = MultipartFilename.projectedLeaf(filename, state.snapshot(), state.policy().loaded());
          if (leaf != null && FileUploadDetector.detectFileUpload(leaf, event.request()).isEmpty()) {
            MultipartFilename.deferProjection(filename);
            HookEmission.recordRuleTiming(fallbackOrdinal, false, started);
            return;
          }
        }
        if ("fileUpload_multipart_html".equals(event.algorithm()) && MultipartFilename.plainHtmlName(filename)) {
          var details = new LinkedHashMap<>(event.details());
          details.put("decision_basis", MultipartFilename.HTML_NAME);
          event = new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(), event.confidence(),
              event.message(), event.request(), details);
        }
        String basis = event.details().getOrDefault("decision_basis", "");
        if (evaluation.policyDigest != null && "fileUpload_java_archive".equals(event.algorithm())
            && basis.equals(decision.denialBasis())) {
          var details = new LinkedHashMap<>(event.details());
          details.put("archive_policy_sha256", evaluation.policyDigest);
          if (RequestHooks.dispatch().deliveredPart(MultipartFilename.receiver())) {
            details.put("multipart_source", "active_request_lookup");
          }
          event = new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(), event.confidence(),
              event.message(), event.request(), details);
        }
        HookEmission.emitTimed(Optional.of(event), new UploadObservation(filename, basis, evaluation.policyDigest),
            fallbackOrdinal, started);
      } else {
        HookEmission.recordRuleTiming(fallbackOrdinal, false, started);
        if (SemanticHooks.isActive()) {
          SemanticHooks.probeFileUpload(
              "MultipartUpload.filename", filename, OhMyRaspHooks.currentRequest());
        }
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeFileUpload", throwable);
    }
  }

  static void beforeWebdavUpload(String source, String destination, String method) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(FileUploadDetector.detectWebdavUpload(
          source, destination, method, OhMyRaspHooks.currentRequest()), ORD_FILEUPLOAD_SCRIPT, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeWebdavUpload", throwable);
    }
  }

  static void beforeRenameObject(Object source, Object destination) {
    if (AgentOwnIo.active() || HookEmission.detectionDisabled()) {
      return;
    }
    String src = HookSupport.pathFrom(source);
    String dst = HookSupport.pathFrom(destination);
    if (src.isEmpty() || dst.isEmpty()) {
      return;
    }
    var request = OhMyRaspHooks.currentRequest();
    if (request.active()) {
      String method = request.method();
      if ("MOVE".equalsIgnoreCase(method) || "COPY".equalsIgnoreCase(method) || "PUT".equalsIgnoreCase(method)) {
        beforeWebdavUpload(src, dst, method);
      }
    }
    beforeRename(src, dst);
  }

  static void beforeRename(String source, String destination) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(HostFileMutationDetector.detectRename(source, destination, OhMyRaspHooks.currentRequest()),
          ORD_WRITEFILE_SCRIPT, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeRename", throwable);
    }
  }

  static void beforeLinkObject(Object source, Object destination, String type) {
    if (AgentOwnIo.active() || HookEmission.detectionDisabled()) {
      return;
    }
    String src = HookSupport.pathFrom(source);
    String dst = HookSupport.pathFrom(destination);
    if (src.isEmpty() || dst.isEmpty()) {
      return;
    }
    beforeLink(src, dst, type);
  }

  static void beforeLink(String source, String destination, String type) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(HostFileMutationDetector.detectLink(source, destination, type, OhMyRaspHooks.currentRequest()),
          ORD_WRITEFILE_SCRIPT, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeLink", throwable);
    }
  }

  static void beforeUnixFileOpen(
      Path path, boolean read, int directoryFd, boolean noFollowFinal, boolean creatingNew) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (HostReadPath.nativeRead(path, read && !creatingNew, directoryFd)) {
      inspectFileRead(path.toString(),
          noFollowFinal ? HostReadPath.OpenPolicy.NOFOLLOW_FINAL : HostReadPath.OpenPolicy.FOLLOW,
          "UnixChannelFactory.open");
    }
  }

  static Object beginNioRead(Object path) {
    Object facade = HostReadPath.beginFacade(path);
    try {
      if (!HookEmission.detectionDisabled() && HostReadPath.needsFacadeRead(path)) {
        inspectFileRead(HookSupport.pathFrom(path), HostReadPath.OpenPolicy.PATH_ONLY, null);
      }
    } catch (RuntimeException | Error failure) {
      HostReadPath.endFacade(facade);
      throw failure;
    }
    return facade;
  }

  static void beforePathRead(Object path) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    if (HostReadPath.isHostPath(path)) {
      inspectFileRead(HookSupport.pathFrom(path), HostReadPath.OpenPolicy.PATH_ONLY, null);
    }
  }

  static void beforePathCopy(Object from, Object to) {
    if (AgentOwnIo.active() || HookEmission.detectionDisabled()) return;
    if (from == null || to == null || HostFileSystem.selfCopy(from, to)) {
      HookSupport.ARCHIVE_ENTRY.remove();
      return;
    }
    if (HookSupport.ARCHIVE_ENTRY.hostDestination(to)) {
      beforeFileWrite(HookSupport.pathFrom(to), HookSupport.stackTraceClassNames(), to, true);
    }
  }

  static void beforePathWrite(Object path) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (HookEmission.detectionDisabled()) {
      return;
    }
    if (HookSupport.ARCHIVE_ENTRY.hostDestination(path)) {
      beforeFileWrite(HookSupport.pathFrom(path), HookSupport.stackTraceClassNames(), path);
    }
  }

  static void beforePathWrite(Object path, List<String> stackClassNames) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (HookEmission.detectionDisabled()) {
      return;
    }
    if (HookSupport.ARCHIVE_ENTRY.hostDestination(path)) {
      beforeFileWrite(HookSupport.pathFrom(path), stackClassNames, path);
    }
  }

  static GeneratedLineWrite beginGeneratedLines(Object target) {
    if (HookEmission.detectionDisabled() || !OhMyRaspHooks.currentRequest().active()
        || !(target instanceof Path) || !HostFileSystem.contains(target)) {
      return null;
    }
    try {
      String path = HookSupport.pathFrom(target);
      return HostFileMutationDetector.generatedScriptCandidate(path) ? new GeneratedLineWrite(path) : null;
    } catch (Throwable failure) {
      HookEmission.quiet("beginGeneratedLines", failure);
      return null;
    }
  }

  static void beforeGeneratedLine(String line, GeneratedLineWrite output) {
    if (output == null || HookEmission.detectionDisabled()) return;
    long started = System.nanoTime();
    try {
      String content = output.append(line);
      if (content != null) {
        HookEmission.emitTimed(
            HostFileMutationDetector.detectGeneratedScriptFileWrite(
                output.path, content, OhMyRaspHooks.currentRequest()),
            new GeneratedObservation(output), ORD_WRITEFILE_GENERATED_SCRIPT, started);
      }
    } catch (OhMyRaspBlockException denied) {
      throw denied;
    } catch (Throwable failure) {
      HookEmission.quiet("beforeGeneratedLine", failure);
    }
  }

  static void beforeEncodedScriptWrite(byte[] bytes, Object target, String text, Charset charset) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    // The immediately following Files.write(byte[]) observes a complete small UTF-8 input itself.
    if (text == null || HookEmission.detectionDisabled()
        || (charset == StandardCharsets.UTF_8 && bytes.length <= 8192)
        || !HostFileSystem.contains(target)) return;
    long started = System.nanoTime();
    try {
      String path = HookSupport.pathFrom(target);
      RequestContext request = OhMyRaspHooks.currentRequest();
      var typed = HostFileMutationDetector.detectGeneratedScriptFileWrite(path, text, request);
      if (typed.isEmpty()) {
        typed = HostFileMutationDetector.detectWebshellFileWriteFromHook(path, text, request);
      }
      if (typed.isEmpty()) {
        HookEmission.recordRuleTiming(ORD_WRITEFILE_GENERATED_SCRIPT, false, started);
        return;
      }
      String rawContent = HookSupport.contentFrom(bytes);
      var raw = HostFileMutationDetector.detectGeneratedScriptFileWrite(path, rawContent, request);
      if (raw.isEmpty()) {
        raw = HostFileMutationDetector.detectWebshellFileWriteFromHook(path, rawContent, request);
      }
      if (raw.isEmpty() || !raw.get().details().equals(typed.get().details())) {
        HookEmission.emitTimed(typed, ORD_WRITEFILE_GENERATED_SCRIPT, started);
      }
    } catch (OhMyRaspBlockException denied) {
      throw denied;
    } catch (Throwable failure) {
      HookEmission.quiet("beforeEncodedScriptWrite", failure);
    }
  }

  static void beforeGeneratedScriptFileWrite(Object path, Object content) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (HookEmission.detectionDisabled() || !HostFileSystem.contains(path)) {
      return;
    }
    long started = System.nanoTime();
    try {
      String pathText = HookSupport.pathFrom(path);
      String contentText = HookSupport.contentFrom(content);
      RequestContext request = OhMyRaspHooks.currentRequest();
      var finding = HostFileMutationDetector.detectGeneratedScriptFileWrite(pathText, contentText, request);
      if (finding.isEmpty()) {
        finding = HostFileMutationDetector.detectWebshellFileWriteFromHook(pathText, contentText, request);
      }
      HookEmission.emitTimed(finding, ORD_WRITEFILE_GENERATED_SCRIPT, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeGeneratedScriptFileWrite", throwable);
    }
  }

  static void beforePortablePathDelete(Object value) {
    if (HookEmission.detectionDisabled() || !(value instanceof Path path) || !HostReadPath.isHostPath(path)) return;
    if (!UnixDeleteVisitor.usesNativeBoundary(path)) inspectDelete(path, null, -1, false, "file_api_delete");
  }

  static void beforeHostDelete(Path path) {
    inspectDelete(path, null, -1, false, "host_entry_removal");
  }

  static void beforeSecureDelete(int directoryFd, SecureDirectoryStream<Path> directory, Path path, int flags) {
    inspectDelete(path, directory, directoryFd, flags != 0, "descriptor_relative_unlink");
  }

  private static void inspectDelete(
      Path path, SecureDirectoryStream<Path> directory, int directoryFd, boolean removeDirectory, String operation) {
    if (HookEmission.detectionDisabled()) return;
    long started = System.nanoTime();
    try {
      RequestContext request = OhMyRaspHooks.currentRequest();
      if (!request.active()) return;
      boolean relative = directory != null && !path.isAbsolute();
      var entry = new HostDelete(path, directoryFd, relative, true);
      var finding = HostFileMutationDetector.detectFileDelete(
          entry, request, HookEmission.policy().selectsAlgorithm("deleteFile_userinput"));
      if (finding.isEmpty()) {
        HookEmission.recordRuleTiming(ORD_DELETEFILE_USERINPUT, false, started);
        return;
      }
      if (directory != null && !HostDelete.hasEntry(directory, path, removeDirectory)) {
        HookEmission.recordRuleTiming(ORD_DELETEFILE_USERINPUT, false, started);
        return;
      }
      if ("file_api_delete".equals(operation) && !Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
        HookEmission.recordRuleTiming(ORD_DELETEFILE_USERINPUT, false, started);
        return;
      }
      Detection d = finding.get();
      var details = new LinkedHashMap<>(d.details());
      details.put("file_operation", operation);
      HookEmission.emitTimed(Optional.of(new Detection(
          d.timestamp(), d.hook(), d.algorithm(), d.action(), d.confidence(), d.message(), d.request(), details)),
          ORD_DELETEFILE_USERINPUT, started);
    } catch (OhMyRaspBlockException denied) {
      throw denied;
    } catch (Throwable failure) {
      HookEmission.quiet("beforeHostDelete", failure);
    }
  }

  static void beforePathDelete(Object path) {
    beforeFileDelete(path);
  }

  static void afterArchiveEntry(Object entry) {
    afterZipEntryRead(entry, null);
  }

  static void afterZipEntryRead(Object entry, Object reader) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (!(entry instanceof ZipEntry zip)) {
      HookSupport.ARCHIVE_ENTRY.remove();
      return;
    }
    // ZipEntry's copy constructor preserves the stored member metadata. An application's
    // getName override can have side effects or return a different display name.
    ZipEntry metadata = zip.getClass() == ZipEntry.class ? zip : new ZipEntry(zip);
    HookSupport.ARCHIVE_ENTRY.observe(reader, metadata.getName());
  }

  static void afterZipLookup(Object stream, String selectedName, Object reader) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    HookSupport.ARCHIVE_ENTRY.observe(reader, stream == null ? null : selectedName);
  }

  static void closeArchiveReader(Object reader) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    HookSupport.ARCHIVE_ENTRY.closed(reader);
  }

  static void clearArchiveEntry() {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    HookSupport.ARCHIVE_ENTRY.remove();
  }

  static void beforeXmlEntityOpen(URL target, String name, Object parserInput, Object document, String literal) {
    if (target == null || "[xml]".equals(name) || HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      var runtime = AgentRuntime.get().state();
      if (!XmlCatalogResolution.consumesPackagedDtd(name, target, parserInput, document, literal,
          RequestHooks.dispatch().inRequest() || OhMyRaspHooks.currentRequest().active()
              || runtime.policy().loaded() ? null : runtime.snapshot())) {
        String systemId = XmlCatalogResolution.transportId(target);
        var xxeFinding = NetworkDestinationDetector.detectXxeEntity(
            name, systemId, OhMyRaspHooks.currentRequest(), true);
        HookEmission.emitTimed(xxeFinding, ORD_XXE_PROTOCOL, started);
        if (xxeFinding.isEmpty() && SemanticHooks.isActive()) {
          SemanticHooks.probeXxe("XmlEntity.open", systemId, OhMyRaspHooks.currentRequest());
        }
      } else {
        HookEmission.recordRuleTiming(ORD_XXE_PROTOCOL, false, started);
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeXmlEntityOpen", throwable);
    }
  }

  static void beforeXmlEntity(String name, Object source) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      if (source instanceof InputSource input
          && (input.getByteStream() != null || input.getCharacterStream() != null)) {
        HookEmission.recordRuleTiming(ORD_XXE_PROTOCOL, false, started);
        return;
      }
      String systemId = source instanceof String text ? text
          : source instanceof URL target ? target.toExternalForm() : HookSupport.invokeString(source, "getSystemId").orElse("");
      var xxeFinding = NetworkDestinationDetector.detectXxeEntity(name, systemId, OhMyRaspHooks.currentRequest());
      HookEmission.emitTimed(xxeFinding, ORD_XXE_PROTOCOL, started);
      if (xxeFinding.isEmpty() && SemanticHooks.isActive()) {
        SemanticHooks.probeXxe("XmlEntity.resolve", systemId, OhMyRaspHooks.currentRequest());
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeXmlEntity", throwable);
    }
  }

  static Object beginAttachmentReference(String id) {
    return AttachmentFileRead.beginReference(HookEmission.detectionDisabled() ? null : id, OhMyRaspHooks.currentRequest());
  }

  static void beforeUrlDataSource(Object url) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      if (url instanceof URL file && "file".equalsIgnoreCase(file.getProtocol())) return;
      List<String> stackClassNames = HookSupport.stackTraceClassNames();
      String mechanism = HookSupport.stackLooksCxfAegisAttachment(stackClassNames) ? "cxf-aegis-xop" : "";
      String raw = url instanceof URL typed ? typed.toExternalForm() : String.valueOf(url);
      HookEmission.emitTimed(NetworkDestinationDetector.detectXmlAttachmentReference(
          mechanism, raw, OhMyRaspHooks.currentRequest()), ORD_SSRF_PROTOCOL, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeUrlDataSource", throwable);
    }
  }

  static void beforeXmlAttachmentReference(String mechanism, String href) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(NetworkDestinationDetector.detectXmlAttachmentReference(
          mechanism, href, OhMyRaspHooks.currentRequest()), ORD_SSRF_PROTOCOL, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeXmlAttachmentReference", throwable);
    }
  }

  static void beforeXxeFileRead(String path) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(FileAccessDetector.detectFileRead(
          path, OhMyRaspHooks.currentRequest(), true, HookEmission.policy().loaded()), ORD_XXE_FILE, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeXxeFileRead", throwable);
    }
  }

  static void beforeWebshellFileWrite(String path, String content) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(HostFileMutationDetector.detectWebshellFileWrite(
          path, content, OhMyRaspHooks.currentRequest()), ORD_WRITEFILE_SCRIPT, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeWebshellFileWrite", throwable);
    }
  }
}
