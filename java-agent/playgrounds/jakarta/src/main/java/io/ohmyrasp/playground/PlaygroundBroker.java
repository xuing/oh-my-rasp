package io.ohmyrasp.playground;

public final class PlaygroundBroker implements PlaygroundBrokerMBean {
  @Override
  public String addNetworkConnector(String uri) {
    return uri;
  }

  @Override
  public String copyTo(String path) {
    return path;
  }

  @Override
  public String copyTo(String recordingId, String path) {
    return path;
  }

  @Override
  public String setConfigText(String configText, String encoding) {
    return configText;
  }
}
