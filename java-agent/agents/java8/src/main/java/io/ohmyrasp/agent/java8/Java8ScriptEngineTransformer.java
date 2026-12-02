package io.ohmyrasp.agent.java8;

import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.AdviceAdapter;
import org.objectweb.asm.commons.Method;

public final class Java8ScriptEngineTransformer implements ClassFileTransformer {
  private static final Type HOOKS = Type.getType(Java8RaspHooks.class);
  private static final Method BEFORE_SCRIPT_EVAL =
      Method.getMethod("void beforeScriptEval(java.lang.String)");
  private static final Method BEFORE_XPATH_EXPRESSION =
      Method.getMethod("void beforeXPathExpression(java.lang.String)");

  @Override
  public byte[] transform(
      ClassLoader loader,
      String className,
      Class<?> classBeingRedefined,
      ProtectionDomain protectionDomain,
      byte[] classfileBuffer) {
    if (className == null || classfileBuffer == null || !isTarget(className)
        || io.ohmyrasp.agent.http.RequestBodyVisitor.isOsgiLoader(loader)) {
      return null;
    }
    try {
      ClassReader reader = new ClassReader(classfileBuffer);
      ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
      reader.accept(new ScriptEngineClassVisitor(writer, className), ClassReader.EXPAND_FRAMES);
      return writer.toByteArray();
    } catch (Throwable throwable) {
      if (Boolean.getBoolean("ohmyrasp.debug")) {
        System.err.println(
            "[OHMYRASP-JAVA8] script engine transform failed for " + className + ": " + throwable);
      }
      return null;
    }
  }

  private static boolean isTarget(String className) {
    return "javax/script/AbstractScriptEngine".equals(className)
        || "jdk/nashorn/api/scripting/NashornScriptEngine".equals(className)
        || "org/mozilla/javascript/Context".equals(className)
        || className.endsWith("ScriptEngineImpl")
        || isXPathImplementation(className);
  }

  private static boolean isXPathImplementation(String className) {
    return "com/sun/org/apache/xpath/internal/jaxp/XPathImpl".equals(className)
        || "com/sun/org/apache/xpath/internal/jaxp/XPathExpressionImpl".equals(className)
        || "org/apache/xpath/jaxp/XPathImpl".equals(className)
        || "org/apache/xpath/jaxp/XPathExpressionImpl".equals(className)
        || "org/jaxen/BaseXPath".equals(className)
        || "org/apache/commons/jxpath/JXPathContext".equals(className)
        || "org/apache/commons/jxpath/ri/JXPathContextReferenceImpl".equals(className)
        || "org/apache/commons/jxpath/ri/JXPathCompiledExpression".equals(className);
  }

  private static boolean isXPathEvaluationMethod(String methodName) {
    return "evaluate".equals(methodName)
        || "compile".equals(methodName)
        || "<init>".equals(methodName)
        || "getValue".equals(methodName)
        || "setValue".equals(methodName)
        || "iterate".equals(methodName)
        || "selectNodes".equals(methodName)
        || "selectSingleNode".equals(methodName)
        || "removePath".equals(methodName)
        || "createPath".equals(methodName)
        || "createPathAndSetValue".equals(methodName);
  }

  private static int firstStringArgument(String descriptor) {
    Type[] arguments;
    try {
      arguments = Type.getArgumentTypes(descriptor);
    } catch (RuntimeException ignored) {
      return -1;
    }
    for (int i = 0; i < arguments.length; i++) {
      if (arguments[i].getSort() == Type.OBJECT
          && "java/lang/String".equals(arguments[i].getInternalName())) {
        return i;
      }
    }
    return -1;
  }

  private static final class ScriptEngineClassVisitor extends ClassVisitor {
    private final String className;

    ScriptEngineClassVisitor(ClassVisitor delegate, String className) {
      super(Opcodes.ASM9, delegate);
      this.className = className;
    }

    @Override
    public MethodVisitor visitMethod(
        int access, String name, String descriptor, String signature, String[] exceptions) {
      MethodVisitor methodVisitor = super.visitMethod(access, name, descriptor, signature, exceptions);
      if (methodVisitor == null || (access & Opcodes.ACC_ABSTRACT) != 0) {
        return methodVisitor;
      }
      if (isXPathImplementation(className)) {
        if (!isXPathEvaluationMethod(name)) {
          return methodVisitor;
        }
        final int xpathArg = firstStringArgument(descriptor);
        if (xpathArg < 0) {
          return methodVisitor;
        }
        return new AdviceAdapter(Opcodes.ASM9, methodVisitor, access, name, descriptor) {
          @Override
          protected void onMethodEnter() {
            loadArg(xpathArg);
            invokeStatic(HOOKS, BEFORE_XPATH_EXPRESSION);
          }
        };
      }
      final int scriptArg = scriptSourceArg(className, name, descriptor);
      if (scriptArg < 0) {
        return methodVisitor;
      }
      return new AdviceAdapter(Opcodes.ASM9, methodVisitor, access, name, descriptor) {
        @Override
        protected void onMethodEnter() {
          loadArg(scriptArg);
          invokeStatic(HOOKS, BEFORE_SCRIPT_EVAL);
        }
      };
    }

    private static int scriptSourceArg(String className, String name, String descriptor) {
      if ("org/mozilla/javascript/Context".equals(className)) {
        if ("evaluateString".equals(name)
            && descriptor.startsWith("(Lorg/mozilla/javascript/Scriptable;Ljava/lang/String;")) {
          return 1;
        }
        if ("compileFunction".equals(name)
            && descriptor.startsWith("(Lorg/mozilla/javascript/Scriptable;Ljava/lang/String;")) {
          return 1;
        }
        if ("compileString".equals(name) && descriptor.startsWith("(Ljava/lang/String;")) {
          return 0;
        }
        return -1;
      }
      return ("eval".equals(name) || "compile".equals(name)) && descriptor.startsWith("(Ljava/lang/String;")
          ? 0
          : -1;
    }
  }
}
