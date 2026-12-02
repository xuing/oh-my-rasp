package io.ohmyrasp.playground;

public interface PlaygroundBrokerMBean {
  String addNetworkConnector(String uri);

  String copyTo(String path);

  String copyTo(String recordingId, String path);

  String setConfigText(String configText, String encoding);
}
