package io.ohmyrasp.agent.file;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** The decision basis of each shape ScriptFileWrite protects. */
final class ScriptFileWriteBasisTest {
  @Test
  void classifiesCorpusAndExploitWriteShapes() {
    String[][] rows = {
      {"/work/src/output/test-tmp/test3847538629859620813/webapps/myapp.war", "deployment_artifact"},
      {"/work/src/jetty-ee10/jetty-ee10-webapp/target/classes/org/eclipse/jetty/ee10/webapp/AbsoluteOrdering.class",
          "deployment_artifact"},
      {"/work/src/jetty-ee10/jetty-ee10-webapp/target/tests/test-org.eclipse.jetty.ee10.webapp.ForcedServletTest/webapp/hello.jsp",
          "source_webroot"},
      {"/tmp/../tmp/ohmyrasp-rocketmq37582-success.sh", "path_traversal"},
      {"/usr/local/tomcat/webapps/wwwroot/indices/yz.jsp/snapshot-yz.jsp", "webroot_script"},
      {"/opt/tomcat/webapps/ROOT/shell.jsp", "webroot_script"},
      {"/srv/app/webapp/../webapps/x.jsp", "path_traversal"},
      {"/opt/tomcat/webapps/app.war", "deployment_artifact"},
    };
    for (int i = 0; i < rows.length; i++) {
      assertEquals(rows[i][1], ScriptFileWrite.protectedWriteBasis(rows[i][0]), rows[i][0]);
      assertTrue(ScriptFileWrite.protectedWrite(rows[i][0]), rows[i][0]);
    }
  }
}
