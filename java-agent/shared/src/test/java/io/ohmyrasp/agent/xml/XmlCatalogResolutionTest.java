package io.ohmyrasp.agent.xml;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.config.StartupSettings;
import io.ohmyrasp.agent.decision.ControlSnapshot;
import io.ohmyrasp.agent.hook.HookActivation;
import java.lang.ref.ReferenceQueue;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.Collections;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

final class XmlCatalogResolutionTest {

  @AfterEach
  void restoreActivation() {
    HookActivation.activate();
  }

  // Seed state normally set only by the instrumented parser, without exposing a public producer.
  @SuppressWarnings("unchecked")
  private static <T> T parserState(String field) throws ReflectiveOperationException {
    Field state = XmlCatalogResolution.class.getDeclaredField(field);
    state.setAccessible(true);
    return (T) state.get(null);
  }

  @Test
  void newDocumentResetAndUnrelatedInputDiscardUnconsumedMapping() throws Exception {
    HookActivation.activate();
    ThreadLocal<Object> mapping = parserState("REMAPPED");
    Constructor<?> constructor = Class.forName(XmlCatalogResolution.class.getName() + "$Remap")
        .getDeclaredConstructor(Object.class, boolean.class, String.class, String.class);
    constructor.setAccessible(true);
    Object original = new Object();
    Object remap = constructor.newInstance(original, true, "https://example.invalid/schema.dtd", null);
    try {
      for (String boundary : new String[] {"[xml]", null}) {
        mapping.set(remap);
        XmlCatalogResolution.enter(new Object(), boundary);
        assertNull(mapping.get());
      }
      mapping.set(remap);
      assertFalse(XmlCatalogResolution.consumesPackagedDtd(
          "[dtd]", new URL("file:/catalog/schema.dtd"), new Object(), null, "schema.dtd"));
      assertNull(mapping.get());
    } finally {
      mapping.remove();
    }
  }

  @Test
  void replacingAnExternalSubsetOnlyInvalidatesItsOwnManagerEvenIfOpeningFails() throws Exception {
    HookActivation.activate();
    Map<Object, Object> active = parserState("ACTIVE_CATALOG_DTDS");
    Constructor<?> key = Class.forName(XmlCatalogResolution.class.getName() + "$ManagerKey")
        .getDeclaredConstructor(Object.class, ReferenceQueue.class);
    key.setAccessible(true);
    Object first = new Object();
    Object second = new Object();
    Object a = key.newInstance(first, null);
    Object b = key.newInstance(second, null);
    active.put(a, XmlCatalogResolution.origin(new URL("jar:file:/lib/one.jar!/schema/page.dtd")));
    active.put(b, XmlCatalogResolution.origin(new URL("jar:file:/lib/two.jar!/schema/page.dtd")));
    try {
      assertNull(XmlCatalogResolution.enter(new Object(), "%text"));
      XmlCatalogResolution.enter(first, "[dtd]");
      assertNull(XmlCatalogResolution.enter(first, "%text"));
      assertNotNull(XmlCatalogResolution.enter(second, "%text"));
      XmlCatalogResolution.enter(second, "[xml]");
      assertNull(XmlCatalogResolution.enter(second, "%text"));
    } finally {
      active.remove(a);
      active.remove(b);
    }
  }

  @Test
  void pendingCatalogCannotCrossActivationOrUseAnEquivalentUrlObject() throws Exception {
    HookActivation.activate();
    URL target = new URL("jar:file:/lib/catalog.jar!/schema/page.dtd");
    XmlCatalogResolution.PendingCatalog pending =
        new XmlCatalogResolution.PendingCatalog(target, HookActivation.lifetime());
    assertTrue(pending.matches(target));
    assertFalse(pending.matches(new URL(target.toString())));
    HookActivation.deactivate();
    HookActivation.activate();
    assertFalse(pending.matches(target));
  }

  @Test
  void catalogModulesRequireTheSameArchiveDirectoryAndResolverName() throws Exception {
    String folder = "jar:file:/opt/lib/catalog.jar!/schemas/";
    Object parent = XmlCatalogResolution.origin(new URL(folder + "page.dtd"));
    URL module = new URL(folder + "text.mod");
    String id = module.toString();
    String requested = "https://example.invalid/dtd/text.mod";
    assertTrue(XmlCatalogResolution.matchesModule(parent, module, id, requested, true));
    assertTrue(XmlCatalogResolution.matchesModule(parent, module, id, id, false));
    URL entity = new URL(folder + "symbols.ent");
    assertTrue(XmlCatalogResolution.matchesModule(parent, entity, entity.toString(), entity.toString(), false));
    assertFalse(XmlCatalogResolution.matchesModule(parent, module, id, requested, false));
    assertFalse(XmlCatalogResolution.matchesModule(parent, module, id, requested + ".other", true));
    assertFalse(XmlCatalogResolution.matchesModule(parent, module, "text.mod", requested, true));
    assertFalse(XmlCatalogResolution.matchesModule(XmlCatalogResolution.origin(module), module, id, id, false));
    for (String other : new String[] {
        "file:/opt/lib/schemas/text.mod", "https://example.invalid/schemas/text.mod",
        "jar:file:/opt/lib/other.jar!/schemas/text.mod", folder + "sub/text.mod",
        folder + "text.xml", folder + "text.mod?rev=1", folder + "text.mod#section",
        folder + "%74ext.mod"
    }) {
      assertFalse(XmlCatalogResolution.matchesModule(parent, new URL(other), other, other, false));
    }
  }

  @Test
  void matchingNamesWithoutAnObservedResolverAndDtdOpenStillRequireInspection() throws Exception {
    HookActivation.activate();
    String folder = "jar:file:/opt/lib/catalog.jar!/schemas/";
    Object root = XmlCatalogResolution.origin(new URL(folder + "page.dtd"));
    URL target = new URL(folder + "text.mod");
    ControlSnapshot control = ControlSnapshot.startup(StartupSettings.Mode.BLOCK);
    for (String name : new String[] {"[dtd]", "%text", "text"}) {
      assertFalse(XmlCatalogResolution.consumesPackagedDtd(name, target, new Object(), root,
          target.toString(), control));
    }
  }

  @Test
  void explicitPolicyAndAlgorithmOverridesKeepModuleInspection() {
    assertTrue(XmlCatalogResolution.defaultCatalogPolicy(ControlSnapshot.startup(StartupSettings.Mode.BLOCK)));
    assertFalse(XmlCatalogResolution.defaultCatalogPolicy(null));
    assertFalse(XmlCatalogResolution.defaultCatalogPolicy(new ControlSnapshot(
        StartupSettings.Mode.BLOCK, false, true, true, Collections.singletonMap("xxe_protocol", true), 1, null, null)));
    assertFalse(XmlCatalogResolution.defaultCatalogPolicy(new ControlSnapshot(
        StartupSettings.Mode.BLOCK, false, true, true, Collections.<String, Boolean>emptyMap(), 1, "{}", null)));
  }

  @Test
  void resolverExpansionMustPreserveTheExactSchemaAndSibling() throws Exception {
    String base = "file:/opt/classes/spec/page.xsd";
    String id = "file:/opt/classes/spec/page.dtd";
    XmlCatalogResolution.LocalFileEntry schema = XmlCatalogResolution.localFile(new URL(base));
    XmlCatalogResolution.LocalFileEntry target = XmlCatalogResolution.localFile(new URL(id));
    assertTrue(schema.sameSchemaReference(base, "page.dtd", id, target));
    assertFalse(schema.sameSchemaReference(null, "page.dtd", id, target));
    assertFalse(schema.sameSchemaReference(base + "?rev=1", "page.dtd", id, target));
    assertFalse(schema.sameSchemaReference("file:/opt/classes/spec/other.xsd", "page.dtd", id, target));
    assertFalse(schema.sameSchemaReference(base, "page.dtd", id + "#other", target));
    for (String request : new String[] {null, id, "other.dtd", "sub/page.dtd", "./page.dtd", "%70age.dtd"}) {
      assertFalse(schema.sameSchemaReference(base, request, id, target));
    }
    String child = "file:/opt/classes/spec/other/page.dtd";
    assertFalse(schema.sameSchemaReference(base, "page.dtd", child,
        XmlCatalogResolution.localFile(new URL(child))));
    String encoded = "file:/opt/classes/spec/%70age.dtd";
    assertFalse(schema.sameSchemaReference(base, "page.dtd", encoded,
        XmlCatalogResolution.localFile(new URL(encoded))));
  }

  @Test
  void matchingLocalNamesWithoutAParserOpenedSchemaStillRequireInspection() throws Exception {
    HookActivation.activate();
    String base = "file:/opt/classes/spec/page.xsd";
    URL target = new URL("file:/opt/classes/spec/page.dtd");
    Object input = new Object();
    Constructor<?> constructor = Class.forName(XmlCatalogResolution.class.getName() + "$Remap")
        .getDeclaredConstructor(Object.class, boolean.class, String.class, String.class);
    constructor.setAccessible(true);
    ThreadLocal<Object> mapping = parserState("REMAPPED");
    try {
      for (Object parent : new Object[] {null, XmlCatalogResolution.origin(new URL(base))}) {
        mapping.set(constructor.newInstance(input, false, "page.dtd", base));
        assertFalse(XmlCatalogResolution.consumesPackagedDtd(
            "[dtd]", target, input, parent, target.toString(), ControlSnapshot.startup(StartupSettings.Mode.BLOCK)));
        assertNull(mapping.get());
      }
    } finally {
      mapping.remove();
    }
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

  @Test
  void allowsSpringBootNestedFatJarDtdOnClassLoaderAndRejectsUnlistedNestedJar() throws Exception {
    HookActivation.activate();
    URL nestedJarRoot = new URL("jar:file:/opt/nacos/target/nacos-server.jar!/BOOT-INF/lib/tomcat-embed-core.jar!/");
    URL nestedXml = new URL("jar:file:/opt/nacos/target/nacos-server.jar!/BOOT-INF/lib/tomcat-embed-core.jar!/javax/servlet/resources/web.xml");
    URL nestedDtd = new URL("jar:file:/opt/nacos/target/nacos-server.jar!/BOOT-INF/lib/tomcat-embed-core.jar!/javax/servlet/resources/XMLSchema.dtd");
    URL nestedSubDtd = new URL("jar:file:/opt/nacos/target/nacos-server.jar!/BOOT-INF/lib/tomcat-embed-core.jar!/javax/servlet/resources/datatypes.dtd");
    URL unlistedNestedDtd = new URL("jar:file:/tmp/evil.jar!/BOOT-INF/lib/fake.jar!/javax/servlet/resources/XMLSchema.dtd");
    URL tripleNestedDtd = new URL("jar:file:/opt/nacos/target/nacos-server.jar!/a.jar!/b.jar!/evil.dtd");

    // transportId preserves canonical 2-level nested jar and rejects 3-level nested jar.
    assertTrue(
        XmlCatalogResolution.transportId(nestedDtd)
            .equals("jar:file:/opt/nacos/target/nacos-server.jar!/BOOT-INF/lib/tomcat-embed-core.jar!/javax/servlet/resources/XMLSchema.dtd"));
    assertTrue(XmlCatalogResolution.transportId(tripleNestedDtd).equals("jar:"));

    Object rootXml = XmlCatalogResolution.origin(nestedXml);
    Object rootDtd = XmlCatalogResolution.origin(nestedDtd);
    assertNotNull(rootXml);
    assertNotNull(rootDtd);

    ClassLoader previous = Thread.currentThread().getContextClassLoader();
    URLClassLoader loader = new URLClassLoader(new URL[] {nestedJarRoot}, null);
    try {
      Thread.currentThread().setContextClassLoader(loader);
      // Relative DTD inside the same nested JAR on LaunchedURLClassLoader is allowed.
      assertTrue(
          XmlCatalogResolution.consumesPackagedDtd(
              "[dtd]", nestedDtd, new Object(), rootXml, "XMLSchema.dtd"));
      // Nested parameter-entity DTD module (e.g. %xs-datatypes -> datatypes.dtd) inside the same nested JAR is allowed.
      assertTrue(
          XmlCatalogResolution.consumesPackagedDtd(
              "%xs-datatypes", nestedSubDtd, new Object(), rootDtd, "datatypes.dtd"));
      // Unlisted external nested JAR is rejected even with matching relative reference.
      Object evilRoot = XmlCatalogResolution.origin(
          new URL("jar:file:/tmp/evil.jar!/BOOT-INF/lib/fake.jar!/javax/servlet/resources/web.xml"));
      assertFalse(
          XmlCatalogResolution.consumesPackagedDtd(
              "[dtd]", unlistedNestedDtd, new Object(), evilRoot, "XMLSchema.dtd"));
      // Cross-nested-JAR reference is rejected.
      URL otherNested = new URL("jar:file:/opt/nacos/target/nacos-server.jar!/BOOT-INF/lib/other.jar!/javax/servlet/resources/datatypes.dtd");
      assertFalse(
          XmlCatalogResolution.consumesPackagedDtd(
              "%xs-datatypes", otherNested, new Object(), rootDtd, "datatypes.dtd"));
    } finally {
      Thread.currentThread().setContextClassLoader(previous);
      loader.close();
    }
  }
}
