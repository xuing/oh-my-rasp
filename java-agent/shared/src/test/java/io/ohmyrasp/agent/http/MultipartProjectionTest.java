package io.ohmyrasp.agent.http;

import static org.junit.jupiter.api.Assertions.*;
import static org.objectweb.asm.Opcodes.*;

import io.ohmyrasp.agent.config.StartupSettings;
import io.ohmyrasp.agent.decision.ControlSnapshot;
import io.ohmyrasp.agent.hook.HookActivation;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.util.Collections;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;

/** Benign in-memory filename projections. No servlet, filesystem or network is started. */
public class MultipartProjectionTest {
  private static final String PART = "jakarta/servlet/http/Part";
  private static final String GET = "getSubmittedFileName";
  private static final String STRING = "Ljava/lang/String;";
  private static final String REDUCE = "kotlin/text/StringsKt";
  private static final String METHOD = "substringAfterLast$default";
  private static final String DESC = "(Ljava/lang/String;CLjava/lang/String;ILjava/lang/Object;)Ljava/lang/String;";
  private static final ControlSnapshot DEFAULT = ControlSnapshot.startup(StartupSettings.Mode.BLOCK);
  private static final String RAW = "drafts/../photos\\album.png";
  private static String unresolved;
  private Loader loader;
  private Class<?> part;
  private Object receiver;
  private int reads;
  private int projected;
  private boolean fail;
  private boolean failBeforeGetter;

  private static final class Loader extends ClassLoader {
    Loader() { super(MultipartProjectionTest.class.getClassLoader()); }
    Class<?> define(ClassWriter writer) {
      byte[] bytes = writer.toByteArray();
      return defineClass(null, bytes, 0, bytes.length);
    }
  }

  /** Observe fallback without executing any application hook. */
  public static void beforeFileUpload(String name) {
    unresolved = name;
  }

  @BeforeEach void setup() {
    HookActivation.activate();
    unresolved = null;
    loader = new Loader();
    ClassWriter api = new ClassWriter(0);
    api.visit(V1_8, ACC_PUBLIC | ACC_ABSTRACT | ACC_INTERFACE, PART, null, "java/lang/Object", null);
    api.visitMethod(ACC_PUBLIC | ACC_ABSTRACT, GET, "()" + STRING, null, null).visitEnd();
    part = loader.define(api);
    receiver = Proxy.newProxyInstance(loader, new Class<?>[] {part}, (self, method, args) -> {
      if (failBeforeGetter) {
        failBeforeGetter = false;
        throw new IllegalStateException("not instrumented");
      }
      Object token = MultipartFilename.enter(self, MultipartFilename.PART);
      try {
        reads++;
        if (fail) throw new IllegalStateException("stop");
        if (MultipartFilename.projectedLeaf(RAW, DEFAULT, false) != null) {
          projected++;
          MultipartFilename.deferProjection(RAW);
        }
        return RAW;
      } finally {
        MultipartFilename.exit(token);
      }
    });
  }

  @AfterEach void tearDown() {
    HookActivation.deactivate();
    assertEquals(0, MultipartFilename.kind());
  }

  private void reduction(boolean effective) {
    reduction(effective, false);
  }

  private void reduction(boolean effective, boolean failImmediately) {
    ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
    cw.visit(V1_8, ACC_PUBLIC, REDUCE, null, "java/lang/Object", null);
    MethodVisitor m = cw.visitMethod(ACC_PUBLIC | ACC_STATIC, METHOD, DESC, null, null);
    m.visitCode();
    if (failImmediately) {
      m.visitInsn(ACONST_NULL);
      m.visitInsn(ATHROW);
    } else {
      m.visitVarInsn(ALOAD, 0);
    }
    if (effective && !failImmediately) {
      m.visitInsn(DUP);
      m.visitVarInsn(ILOAD, 1);
      m.visitMethodInsn(INVOKEVIRTUAL, "java/lang/String", "lastIndexOf", "(I)I", false);
      m.visitInsn(ICONST_1);
      m.visitInsn(IADD);
      m.visitMethodInsn(INVOKEVIRTUAL, "java/lang/String", "substring", "(I)" + STRING, false);
    }
    if (!failImmediately) m.visitInsn(ARETURN);
    m.visitMaxs(0, 0);
    m.visitEnd();
    loader.define(cw);
  }

  private Class<?> consumer(boolean presence, String separators, boolean keepCopy) {
    ClassWriter input = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
    input.visit(V1_8, ACC_PUBLIC, "example/Use", null, "java/lang/Object", null);
    MethodVisitor m = input.visitMethod(ACC_PUBLIC | ACC_STATIC, "read", "(L" + PART + ";)" + (presence ? "Z" : STRING), null, null);
    m.visitCode();
    m.visitVarInsn(ALOAD, 0);
    m.visitMethodInsn(INVOKEINTERFACE, PART, GET, "()" + STRING, true);
    if (presence) {
      org.objectweb.asm.Label absent = new org.objectweb.asm.Label();
      m.visitJumpInsn(IFNULL, absent);
      m.visitInsn(ICONST_1);
      m.visitInsn(IRETURN);
      m.visitLabel(absent);
      m.visitInsn(ICONST_0);
      m.visitInsn(IRETURN);
    } else {
      if (keepCopy) {
        m.visitInsn(DUP);
        m.visitVarInsn(ASTORE, 1);
      }
      for (int i = 0; i < separators.length(); i++) {
        m.visitIntInsn(BIPUSH, separators.charAt(i));
        m.visitInsn(ACONST_NULL);
        m.visitInsn(ICONST_2);
        m.visitInsn(ACONST_NULL);
        m.visitMethodInsn(INVOKESTATIC, REDUCE, METHOD, DESC, false);
      }
      if (keepCopy) {
        m.visitInsn(POP);
        m.visitVarInsn(ALOAD, 1);
      }
      m.visitInsn(ARETURN);
    }
    m.visitMaxs(0, 0);
    m.visitEnd();
    ClassReader reader = new ClassReader(input.toByteArray());
    ClassWriter out = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
    MultipartCollectionVisitor visitor = new MultipartCollectionVisitor(out, Type.getType(MultipartProjectionTest.class));
    reader.accept(visitor, ClassReader.EXPAND_FRAMES);
    return loader.define(out);
  }

  @Test void onlyAnUnambiguousHtmlNameCanBecomeAnObservation() {
    assertTrue(MultipartFilename.plainHtmlName("report_3.HTML"));
    assertTrue(MultipartFilename.plainHtmlName("weekly-report.htm"));
    for (String name : new String[] {null, "report.html ", "report.v2.html", "reports/file.html",
        "reports\\file.html", "part%20name.html", "note.js", ".html", "report.xhtml", "a\u0000.html"}) {
      assertFalse(MultipartFilename.plainHtmlName(name));
    }
  }

  @Test void presenceCheckDoesNotAuthorizeAnotherRead() throws Exception {
    assertEquals(Boolean.TRUE, consumer(true, "", false).getMethod("read", part).invoke(null, receiver));
    assertEquals(1, reads);
    assertEquals(1, projected);
    assertSame(RAW, part.getMethod(GET).invoke(receiver));
    assertEquals(1, projected);
  }

  // A collection method with an internal exception handler and two independent
  // reads. Only the first read is eligible, and only when it goes directly to IFNONNULL.
  private void collectionRead(boolean store) throws Exception {
    ClassWriter input = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
    input.visit(V1_8, ACC_PUBLIC, "example/Parts", null, "java/lang/Object", null);
    input.visitField(ACC_PUBLIC | ACC_STATIC, "part", "L" + PART + ";", null, null).visitEnd();
    MethodVisitor m = input.visitMethod(ACC_PUBLIC | ACC_STATIC, "getParts", "()Ljava/util/Collection;", null, null);
    org.objectweb.asm.Label start = new org.objectweb.asm.Label();
    org.objectweb.asm.Label end = new org.objectweb.asm.Label();
    org.objectweb.asm.Label handler = new org.objectweb.asm.Label();
    org.objectweb.asm.Label second = new org.objectweb.asm.Label();
    m.visitCode();
    m.visitTryCatchBlock(start, end, handler, "java/lang/IllegalStateException");
    m.visitFieldInsn(GETSTATIC, "example/Parts", "part", "L" + PART + ";");
    m.visitVarInsn(ASTORE, 14);
    m.visitLabel(start);
    m.visitVarInsn(ALOAD, 14);
    m.visitMethodInsn(INVOKEINTERFACE, PART, GET, "()" + STRING, true);
    if (store) {
      m.visitInsn(DUP);
      m.visitVarInsn(ASTORE, 15);
    }
    m.visitJumpInsn(IFNONNULL, second);
    m.visitLabel(end);
    m.visitInsn(ACONST_NULL);
    m.visitInsn(ARETURN);
    m.visitLabel(handler);
    m.visitInsn(POP);
    m.visitLabel(second);
    m.visitVarInsn(ALOAD, 14);
    m.visitMethodInsn(INVOKEINTERFACE, PART, GET, "()" + STRING, true);
    m.visitMethodInsn(INVOKESTATIC, "java/util/Collections", "singletonList",
        "(Ljava/lang/Object;)Ljava/util/List;", false);
    m.visitInsn(ARETURN);
    m.visitMaxs(0, 0);
    m.visitEnd();
    ClassReader reader = new ClassReader(input.toByteArray());
    ClassWriter out = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
    reader.accept(new MultipartCollectionVisitor(out, Type.getType(MultipartProjectionTest.class)), ClassReader.EXPAND_FRAMES);
    Class<?> type = loader.define(out);
    type.getField("part").set(null, receiver);
    assertEquals(Collections.singletonList(RAW), type.getMethod("getParts").invoke(null));
    assertEquals(0, MultipartFilename.kind());
  }

  @Test void collectionPresenceDoesNotAuthorizeARawReadOfTheSamePart() throws Exception {
    collectionRead(false);
    assertEquals(2, reads);
    assertEquals(1, projected);
  }

  @Test void collectionThatRetainsACopyGetsNoPresenceAllowance() throws Exception {
    collectionRead(true);
    assertEquals(2, reads);
    assertEquals(0, projected);
  }

  @Test void internallyCaughtExceptionCannotCarryAPendingReceiver() throws Exception {
    failBeforeGetter = true;
    collectionRead(false);
    assertEquals(1, reads);
    assertEquals(0, projected);
  }

  @Test void verifiedProjectionLeavesApplicationResultUntouched() throws Exception {
    reduction(true);
    assertEquals("album.png", consumer(false, "/\\", false).getMethod("read", part).invoke(null, receiver));
    assertEquals(1, projected);
    assertEquals(1, reads);
    assertNull(unresolved);
  }

  @Test void changedProjectionResubmitsOriginalForEnforcement() throws Exception {
    reduction(false);
    assertSame(RAW, consumer(false, "/\\", false).getMethod("read", part).invoke(null, receiver));
    assertSame(RAW, unresolved);
    assertEquals(1, reads);
  }

  @Test void duplicateOperandDoesNotQualify() throws Exception {
    reduction(true);
    assertSame(RAW, consumer(false, "/\\", true).getMethod("read", part).invoke(null, receiver));
    assertEquals(0, projected);
  }

  @Test void singleSeparatorDoesNotQualify() throws Exception {
    reduction(true);
    assertEquals("photos\\album.png", consumer(false, "/", false).getMethod("read", part).invoke(null, receiver));
    assertEquals(0, projected);
  }

  @Test void anUninstrumentedReadCannotAuthorizeASecondRead() throws Exception {
    Object use = MultipartFilename.enterUse(true);
    try {
      MultipartFilename.expectPart(receiver);
      MultipartFilename.expectPart(null);
      assertSame(RAW, part.getMethod(GET).invoke(receiver));
      assertEquals(0, projected);
    } finally {
      MultipartFilename.exit(use);
    }
  }

  @Test void projectionExceptionRestoresTheParent() throws Exception {
    reduction(false, true);
    java.lang.reflect.Method read = consumer(false, "/\\", false).getMethod("read", part);
    Object parent = MultipartFilename.enter(receiver, MultipartFilename.PART);
    try {
      InvocationTargetException error = assertThrows(InvocationTargetException.class, () -> read.invoke(null, receiver));
      assertTrue(error.getCause() instanceof NullPointerException);
      assertEquals(1, projected);
      assertSame(receiver, MultipartFilename.receiver());
      assertEquals(MultipartFilename.PART, MultipartFilename.kind());
    } finally {
      MultipartFilename.exit(parent);
    }
  }

  @Test void getterExceptionAndInactiveModeDoNotLeaveState() throws Exception {
    java.lang.reflect.Method read = consumer(true, "", false).getMethod("read", part);
    fail = true;
    assertThrows(InvocationTargetException.class, () -> read.invoke(null, receiver));
    assertEquals(0, MultipartFilename.kind());
    fail = false;
    HookActivation.deactivate();
    assertEquals(Boolean.TRUE, read.invoke(null, receiver));
    assertEquals(0, projected);
  }

  @Test void policyAndUncertainNamesNeverDefer() {
    Object use = MultipartFilename.enterUse(false);
    try {
      MultipartFilename.expectPart(receiver);
      Object getter = MultipartFilename.enter(receiver, MultipartFilename.PART);
      try {
        ControlSnapshot selected = new ControlSnapshot(StartupSettings.Mode.BLOCK, false, false, false,
            Collections.singletonMap("fileUpload_path_traversal", Boolean.TRUE), 1L, null, null);
        assertNull(MultipartFilename.projectedLeaf(RAW, selected, false));
        assertNull(MultipartFilename.projectedLeaf(RAW, DEFAULT, true));
        assertNull(MultipartFilename.projectedLeaf(RAW, null, false));
        for (String name : new String[]{"folder/", "drafts/..", "docs/notes.jar", "photos/50%.jpg"}) {
          assertNull(MultipartFilename.projectedLeaf(name, DEFAULT, false));
        }
        Object nested = MultipartFilename.enter(receiver, MultipartFilename.PART);
        try {
          assertNull(MultipartFilename.projectedLeaf(RAW, DEFAULT, false));
        } finally {
          MultipartFilename.exit(nested);
        }
        assertEquals("album.png", MultipartFilename.projectedLeaf(RAW, DEFAULT, false));
      } finally {
        MultipartFilename.exit(getter);
      }
    } finally {
      MultipartFilename.exit(use);
    }
  }
}
