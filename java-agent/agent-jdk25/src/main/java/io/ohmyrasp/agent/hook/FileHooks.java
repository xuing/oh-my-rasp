package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.detect.FileAccessDetector;
import io.ohmyrasp.agent.detect.FileUploadDetector;
import io.ohmyrasp.agent.detect.HostFileMutationDetector;
import io.ohmyrasp.agent.detect.NetworkDestinationDetector;
import io.ohmyrasp.agent.file.HostDelete;
import io.ohmyrasp.agent.file.HostDirectory;
import io.ohmyrasp.agent.file.HostFileSystem;
import io.ohmyrasp.agent.file.HostReadPath;
import io.ohmyrasp.agent.file.UnixDeleteVisitor;
import io.ohmyrasp.agent.file.WindowsDataStream;
import io.ohmyrasp.agent.http.ArchiveUploadPolicy;
import io.ohmyrasp.agent.http.MultipartFilename;
import io.ohmyrasp.agent.jmx.JmxWriteScope;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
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
import java.util.zip.ZipEntry;
import org.xml.sax.InputSource;

/**
 * File-access, file-mutation, directory-listing, multipart/upload, archive-extraction, and
 * XML/XXE entity hook internals delegated from {@link OhMyRaspHooks}.
 */
final class FileHooks {
  private FileHooks() {}

  static void beforeJmxStreamWrite(String path, int write) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    JmxWriteScope scope = write != 0 ? JmxWriteScope.current() : null;
    if (scope != null && !HookEmission.detectionDisabled()) {
      HookEmission.emit(HostFileMutationDetector.detectJmxFileWrite(
          path, scope, "stream_open", OhMyRaspHooks.currentRequest()));
    }
  }

  static void beforeUnixChannelWrite(Path path, int directoryFd, boolean write) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (!write) return;
    var open = HookSupport.ARCHIVE_ENTRY.atChannelOpen(path, directoryFd);
    if (open != null && !HookEmission.detectionDisabled()) {
      HookEmission.emit(HostFileMutationDetector.detectArchiveExtraction(open, OhMyRaspHooks.currentRequest()));
    }
    beforeJmxChannelWrite(path, directoryFd, true);
  }

  static void beforeJmxChannelWrite(Path path, int directoryFd, boolean write) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    JmxWriteScope scope = write ? JmxWriteScope.current() : null;
    if (scope != null && !HookEmission.detectionDisabled() && (directoryFd < 0 || path.isAbsolute())) {
      HookEmission.emit(HostFileMutationDetector.detectJmxFileWrite(
          path.toString(), scope, "channel_open", OhMyRaspHooks.currentRequest()));
    }
  }

  static void beforeArgumentFileExpansion(Object arguments) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    try {
      HookEmission.emit(FileAccessDetector.detectArgumentFileExpansion(
          "args4j", HookSupport.toStringList(arguments), OhMyRaspHooks.currentRequest()));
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
    try {
      if (AttachmentFileRead.selected(path)) {
        Object origin = AttachmentFileRead.origin();
        RequestContext request = origin instanceof RequestContext source ? source : RequestContext.empty();
        HookEmission.emit(Optional.of(Detection.log("ssrf", "ssrf_protocol", 95,
            "External attachment reference opened a host file", request,
            Map.of("scheme", "file", "mechanism", "cxf-aegis-xop", "path", path,
                "decision_basis", "attachment_file_open"))),
            ignored -> AttachmentFileRead.repeated(),
            request.active() && request == OhMyRaspHooks.currentRequest());
      } else {
        var finding = FileAccessDetector.detectFileRead(
            path, OhMyRaspHooks.currentRequest(), HookSupport::isXmlParserStack, HookEmission.policy().loaded(), links);
        if (finding.isPresent()) {
          Detection observed = finding.get();
          String basis = observed.details().getOrDefault("decision_basis", "");
          if (operation != null) {
            var details = new LinkedHashMap<>(observed.details());
            details.put("file_operation", operation);
            observed = new Detection(observed.timestamp(), observed.hook(), observed.algorithm(), observed.action(),
                observed.confidence(), observed.message(), observed.request(), details);
          }
          HookEmission.emit(Optional.of(observed), algorithm -> HostReadPath.repeated(path, algorithm + ":" + basis));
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
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (HookEmission.detectionDisabled()) {
      return;
    }
    String archiveEntry = HookSupport.ARCHIVE_ENTRY.take();
    try {
      HookEmission.emit(HostFileMutationDetector.detectArchiveExtraction(
          archiveEntry, path, OhMyRaspHooks.currentRequest()));
      if (File.separatorChar != '\\' || WindowsDataStream.parse(path) == null) {
        HookEmission.emit(HostFileMutationDetector.detectFileWrite(
            path, OhMyRaspHooks.currentRequest(), stackClassNames));
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeFileWrite", throwable);
    }
  }

  static void beforeWindowsStreamWrite(String path, int writeAccess) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (writeAccess == 0 || File.separatorChar != '\\') return;
    WindowsDataStream stream = WindowsDataStream.parse(path);
    if (stream == null || HookEmission.detectionDisabled()) return;
    try {
      HookEmission.emit(HostFileMutationDetector.detectWindowsStreamWrite(stream, OhMyRaspHooks.currentRequest(),
          stream.name().isEmpty() ? HookSupport.stackTraceClassNames() : List.of(),
          HookEmission.policy().selectsAlgorithm("writeFile_NTFS")));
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
      inspectDirectory(HookSupport.pathFrom(file), null, false, false, null, HookSupport::stackTraceClassNames);
    }
  }

  static void beforeDirectoryList(Object file, List<String> stackClassNames) {
    if (!HookEmission.detectionDisabled() && HostReadPath.isHostPath(file)) {
      inspectDirectory(HookSupport.pathFrom(file), null, false, false, null, () -> stackClassNames);
    }
  }

  static void afterFileList(String[] entries, String path) {
    if (entries != null && !HookEmission.detectionDisabled()) {
      inspectDirectory(path, null, false, true, null, HookSupport::stackTraceClassNames);
    }
  }

  static void afterDirectoryOpen(DirectoryStream<?> opened, Path path, boolean relativeApi) {
    if (opened == null || HookEmission.detectionDisabled()) return;
    try {
      inspectDirectory(path.toString(), opened, relativeApi && !path.isAbsolute(), true,
          HostDirectory.origin(path), HookSupport::stackTraceClassNames);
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
    try {
      RequestContext current = OhMyRaspHooks.currentRequest();
      RequestContext origin = walk == null ? current
          : walk.origin instanceof RequestContext source ? source : RequestContext.empty();
      for (Detection finding : FileAccessDetector.directoryListings(path, origin, opened, relative, observed,
          walk != null && walk.selected, HookEmission.policy()::selectsAlgorithm, stack)) {
        if (observed) {
          var details = new LinkedHashMap<>(finding.details());
          details.put("directory_operation", opened == null ? "file_list"
              : relative ? "descriptor_relative_open" : "stream_open");
          finding = new Detection(finding.timestamp(), finding.hook(), finding.algorithm(), finding.action(),
              finding.confidence(), finding.message(), finding.request(), details);
        }
        HookEmission.emit(Optional.of(finding), null, origin == current);
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      HookEmission.quiet("inspectDirectory", failure);
    }
  }

  static void beforeInclude(String url, String realPath, String function) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    try {
      HookEmission.emit(FileAccessDetector.detectInclude(url, realPath, function, OhMyRaspHooks.currentRequest()));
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
  }

  static void inspectMultipartFilename(String filename, boolean archiveOnly) {
    if (MultipartFilename.eligible() && (!archiveOnly || RequestHooks.dispatch().deliveredPart(MultipartFilename.receiver()))) {
      inspectFileUpload(filename, archiveOnly);
    }
  }

  static void beforeFileUpload(String filename) {
    inspectFileUpload(filename, false);
  }

  private static void inspectFileUpload(String filename, boolean archiveOnly) {
    if (HookEmission.detectionDisabled() || RequestHooks.dispatch().inspectingRequest()) {
      return;
    }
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
        HookEmission.emit(Optional.of(event), algorithm -> MultipartFilename.repeated(
            RequestHooks.dispatch().servletRequest(), filename, algorithm, basis, evaluation.policyDigest));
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
    try {
      HookEmission.emit(FileUploadDetector.detectWebdavUpload(
          source, destination, method, OhMyRaspHooks.currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeWebdavUpload", throwable);
    }
  }

  static void beforeRename(String source, String destination) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    try {
      HookEmission.emit(HostFileMutationDetector.detectRename(source, destination, OhMyRaspHooks.currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeRename", throwable);
    }
  }

  static void beforeLink(String source, String destination, String type) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    try {
      HookEmission.emit(HostFileMutationDetector.detectLink(source, destination, type, OhMyRaspHooks.currentRequest()));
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

  static void beforePathWrite(Object path) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (HookEmission.detectionDisabled()) {
      return;
    }
    if (HookSupport.ARCHIVE_ENTRY.hostDestination(path)) beforeFileWrite(HookSupport.pathFrom(path));
  }

  static void beforePathWrite(Object path, List<String> stackClassNames) {
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (HookEmission.detectionDisabled()) {
      return;
    }
    if (HookSupport.ARCHIVE_ENTRY.hostDestination(path)) {
      beforeFileWrite(HookSupport.pathFrom(path), stackClassNames);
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
    try {
      String content = output.append(line);
      if (content != null) {
        HookEmission.emit(
            HostFileMutationDetector.detectGeneratedScriptFileWrite(
                output.path, content, OhMyRaspHooks.currentRequest()),
            ignored -> output.repeated());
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
    try {
      String path = HookSupport.pathFrom(target);
      RequestContext request = OhMyRaspHooks.currentRequest();
      var typed = HostFileMutationDetector.detectGeneratedScriptFileWrite(path, text, request);
      if (typed.isEmpty()) return;
      var raw = HostFileMutationDetector.detectGeneratedScriptFileWrite(path, HookSupport.contentFrom(bytes), request);
      if (raw.isEmpty() || !raw.get().details().equals(typed.get().details())) HookEmission.emit(typed);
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
    try {
      HookEmission.emit(HostFileMutationDetector.detectGeneratedScriptFileWrite(
          HookSupport.pathFrom(path), HookSupport.contentFrom(content), OhMyRaspHooks.currentRequest()));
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
    try {
      RequestContext request = OhMyRaspHooks.currentRequest();
      if (!request.active()) return;
      boolean relative = directory != null && !path.isAbsolute();
      var entry = new HostDelete(path, directoryFd, relative, true);
      var finding = HostFileMutationDetector.detectFileDelete(
          entry, request, HookEmission.policy().selectsAlgorithm("deleteFile_userinput"));
      if (finding.isEmpty()) return;
      if (directory != null && !HostDelete.hasEntry(directory, path, removeDirectory)) return;
      if ("file_api_delete".equals(operation) && !Files.exists(path, LinkOption.NOFOLLOW_LINKS)) return;
      Detection d = finding.get();
      var details = new LinkedHashMap<>(d.details());
      details.put("file_operation", operation);
      HookEmission.emit(Optional.of(new Detection(
          d.timestamp(), d.hook(), d.algorithm(), d.action(), d.confidence(), d.message(), d.request(), details)));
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
    try {
      if (!XmlCatalogResolution.consumesPackagedDtd(name, target, parserInput, document, literal)) {
        HookEmission.emit(NetworkDestinationDetector.detectXxeEntity(
            name, XmlCatalogResolution.transportId(target), OhMyRaspHooks.currentRequest(), true));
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
    try {
      if (source instanceof InputSource input
          && (input.getByteStream() != null || input.getCharacterStream() != null)) {
        return;
      }
      String systemId = source instanceof String text ? text
          : source instanceof URL target ? target.toExternalForm() : HookSupport.invokeString(source, "getSystemId").orElse("");
      HookEmission.emit(NetworkDestinationDetector.detectXxeEntity(name, systemId, OhMyRaspHooks.currentRequest()));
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
    try {
      if (url instanceof URL file && "file".equalsIgnoreCase(file.getProtocol())) return;
      List<String> stackClassNames = HookSupport.stackTraceClassNames();
      String mechanism = HookSupport.stackLooksCxfAegisAttachment(stackClassNames) ? "cxf-aegis-xop" : "";
      String raw = url instanceof URL typed ? typed.toExternalForm() : String.valueOf(url);
      HookEmission.emit(NetworkDestinationDetector.detectXmlAttachmentReference(
          mechanism, raw, OhMyRaspHooks.currentRequest()));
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
    try {
      HookEmission.emit(NetworkDestinationDetector.detectXmlAttachmentReference(
          mechanism, href, OhMyRaspHooks.currentRequest()));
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
    try {
      HookEmission.emit(FileAccessDetector.detectFileRead(
          path, OhMyRaspHooks.currentRequest(), true, HookEmission.policy().loaded()));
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
    try {
      HookEmission.emit(HostFileMutationDetector.detectWebshellFileWrite(
          path, content, OhMyRaspHooks.currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeWebshellFileWrite", throwable);
    }
  }
}
