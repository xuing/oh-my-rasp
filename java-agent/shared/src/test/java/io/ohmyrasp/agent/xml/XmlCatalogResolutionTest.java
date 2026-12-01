package io.ohmyrasp.agent.xml;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.hook.HookActivation;
import java.net.URL;
import java.net.URLClassLoader;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

final class XmlCatalogResolutionTest {

  @AfterEach
  void restoreActivation() {
    HookActivation.activate();
  }

  @Test
  void allowsRelativeLocalDtdSiblingOfLocalXmlDocument() throws Exception {
    HookActivation.activate();
    URL rootXml = new URL("file:/opt/app/etc/jetty.xml");
    URL siblingDtd = new URL("file:/opt/app/etc/configure_9_0.dtd");
    URL subDirDtd = new URL("file:/opt/app/etc/dtd/configure_9_0.dtd");

    Object root = XmlCatalogResolution.origin(rootXml);
    assertNotNull(root);
    assertTrue(
        XmlCatalogResolution.consumesPackagedDtd(
            "[dtd]", siblingDtd, new Object(), root, "configure_9_0.dtd"));
    assertTrue(
        XmlCatalogResolution.consumesPackagedDtd(
            "[dtd]", siblingDtd, new Object(), root, "./configure_9_0.dtd"));
    assertTrue(
        XmlCatalogResolution.consumesPackagedDtd(
            "[dtd]", subDirDtd, new Object(), root, "dtd/configure_9_0.dtd"));
  }

  @Test
  void rejectsTraversalAbsoluteAndNonDtdReferencesFromLocalXml() throws Exception {
    HookActivation.activate();
    URL rootXml = new URL("file:/opt/app/etc/jetty.xml");
    Object root = XmlCatalogResolution.origin(rootXml);
    assertNotNull(root);

    // Parent traversal is rejected even if target ends with .dtd.
    assertFalse(
        XmlCatalogResolution.consumesPackagedDtd(
            "[dtd]", new URL("file:/opt/app/other.dtd"), new Object(), root, "../other.dtd"));
    // Absolute path or file URI literal is rejected.
    assertFalse(
        XmlCatalogResolution.consumesPackagedDtd(
            "[dtd]",
            new URL("file:/opt/app/etc/configure_9_0.dtd"),
            new Object(),
            root,
            "/opt/app/etc/configure_9_0.dtd"));
    assertFalse(
        XmlCatalogResolution.consumesPackagedDtd(
            "[dtd]",
            new URL("file:/opt/app/etc/configure_9_0.dtd"),
            new Object(),
            root,
            "file:/opt/app/etc/configure_9_0.dtd"));
    // Non-DTD local file is rejected.
    assertFalse(
        XmlCatalogResolution.consumesPackagedDtd(
            "[dtd]", new URL("file:/opt/app/etc/config.properties"), new Object(), root, "config.properties"));
    // General and parameter entities are rejected even for sibling .dtd files.
    assertFalse(
        XmlCatalogResolution.consumesPackagedDtd(
            "%ext", new URL("file:/opt/app/etc/configure_9_0.dtd"), new Object(), root, "configure_9_0.dtd"));
    assertFalse(
        XmlCatalogResolution.consumesPackagedDtd(
            "ext", new URL("file:/opt/app/etc/configure_9_0.dtd"), new Object(), root, "configure_9_0.dtd"));
    // Stream-parsed XML (no observed local root) is rejected.
    assertFalse(
        XmlCatalogResolution.consumesPackagedDtd(
            "[dtd]",
            new URL("file:/opt/app/etc/configure_9_0.dtd"),
            new Object(),
            null,
            "configure_9_0.dtd"));
    // Remote URLs are rejected.
    assertFalse(
        XmlCatalogResolution.consumesPackagedDtd(
            "[dtd]",
            new URL("http://example.test/configure_9_0.dtd"),
            new Object(),
            root,
            "http://example.test/configure_9_0.dtd"));
  }

  @Test
  void rejectsMalformedOrRootLevelLocalFileUrls() throws Exception {
    assertNull(XmlCatalogResolution.localFile(new URL("file://remotehost/opt/app/a.dtd")));
    assertNull(XmlCatalogResolution.localFile(new URL("file:/a.dtd")));
    assertNull(XmlCatalogResolution.localFile(new URL("file:/opt/app/../etc/a.dtd")));
    assertNull(XmlCatalogResolution.localFile(new URL("file:/opt/app/a.dtd?x=1")));
    assertNull(XmlCatalogResolution.localFile(new URL("file:/opt/app/a.dtd#frag")));
  }

  @Test
  void localFileOnClasspathChecksDirectoryPrefix() throws Exception {
    ClassLoader previous = Thread.currentThread().getContextClassLoader();
    URLClassLoader loader = new URLClassLoader(new URL[] {new URL("file:/opt/app/lib/")}, null);
    try {
      Thread.currentThread().setContextClassLoader(loader);
      // Without remapped flag or local root, classpath alone does not allow arbitrary DTD reads.
      assertFalse(
          XmlCatalogResolution.consumesPackagedDtd(
              "[dtd]",
              new URL("file:/opt/app/lib/configure_9_0.dtd"),
              new Object(),
              null,
              "configure_9_0.dtd"));
    } finally {
      Thread.currentThread().setContextClassLoader(previous);
      loader.close();
    }
  }
}
