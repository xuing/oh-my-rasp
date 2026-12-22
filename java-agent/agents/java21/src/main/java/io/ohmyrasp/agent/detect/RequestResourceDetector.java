package io.ohmyrasp.agent.detect;

import io.ohmyrasp.agent.rules.request.RequestExpressionRules;
import io.ohmyrasp.agent.rules.request.RequestConfigPayloadRules;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import java.util.Optional;

/** Request-selected remote resources, output paths and script writes. */
final class RequestResourceDetector {
  private RequestResourceDetector() {}

  static Optional<Detection> resource(RequestContext request) {
    var remoteContentStream = RequestConfigPayloadRules.remoteContentStream(request);
    if (remoteContentStream != null) return Optional.of(RequestValues.finding(remoteContentStream, request));
    var remoteImportScriptWrite = RequestConfigPayloadRules.remoteImportScriptWrite(request);
    if (remoteImportScriptWrite != null) return Optional.of(RequestValues.finding(remoteImportScriptWrite, request));
    var repositoryWebrootWrite = RequestConfigPayloadRules.repositoryWebrootWrite(request);
    if (repositoryWebrootWrite != null) return Optional.of(RequestValues.finding(repositoryWebrootWrite, request));
    var plotCommandInjection = RequestExpressionRules.plotCommandInjection(request);
    if (plotCommandInjection != null) return Optional.of(RequestValues.finding(plotCommandInjection, request));
    return Optional.empty();
  }
}
