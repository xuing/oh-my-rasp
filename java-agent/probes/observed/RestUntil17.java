import java.nio.charset.StandardCharsets;

/** What Java itself had until version 20. */
final class RestUntil17 {
  private RestUntil17() {}

  static final class MLet extends FromAnotherServer {
    @Override
    protected void run() throws Exception {
      String archive = serve(archive("tea.txt", "tea")) + "tea.jar";
      String codebase = archive.substring(0, archive.lastIndexOf('/') + 1);
      String list = "<mlet code=\"javax.management.timer.Timer\" archive=\"tea.jar\" codebase=\"" + codebase + "\" name=\"shop:name=clock\"></mlet>";
      String place = serve(list.getBytes(StandardCharsets.UTF_8)) + "list";
      javax.management.MBeanServer server = javax.management.MBeanServerFactory.newMBeanServer();
      javax.management.loading.MLet loader = new javax.management.loading.MLet();
      server.registerMBean(loader, new javax.management.ObjectName("shop:name=loader"));
      same(1, loader.getMBeansFromURL(place).size());
      seen("Connect", null, place, null, null);
      seen("Load", null, archive, null, null);
    }
  }
}
