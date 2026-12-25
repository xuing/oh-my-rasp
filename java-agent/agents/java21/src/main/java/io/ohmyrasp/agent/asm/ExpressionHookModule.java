package io.ohmyrasp.agent.asm;

import java.util.List;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

/**
 * Tells the agent what each interpreter is given to interpret. All we need from one is its text, and a method that stays
 * on the stack while the text is at work. Each line below says where an interpreter has them.
 */
final class ExpressionHookModule implements HookModule {
  /** Where the text is: the object itself, an argument called a source of code, or the first or the last string among the arguments. */
  private enum Place { THIS, SOURCE, FIRST, LAST }

  private record Interpreter(String engine, String type, List<String> methods, Place text) {}

  /** The engine, its class, the place of the text, and the methods. A star stands for any letters at one end. */
  private static final List<Interpreter> INTERPRETERS = """
      spel       org/springframework/expression/spel/standard/SpelExpression  THIS      getValue setValue
      ognl       ognl/Ognl                                                    FIRST     getValue setValue parseExpression
      ognl       org/apache/commons/ognl/Ognl                                 FIRST     getValue setValue parseExpression
      ognl       com/opensymphony/xwork2/ognl/OgnlUtil                        FIRST     getValue setValue
      ognl       org/apache/struts2/ognl/OgnlUtil                             FIRST     getValue setValue
      mvel       org/mvel2/MVEL                                               FIRST     eval* compile*
      jexl       org/apache/commons/jexl/ExpressionFactory                    FIRST     createExpression
      jexl       org/apache/commons/jexl/ScriptFactory                        FIRST     createScript
      jexl       org/apache/commons/jexl2/JexlEngine                          FIRST     createExpression createScript parse
      jexl       org/apache/commons/jexl2/UnifiedJEXL                         FIRST     createTemplate parse
      jexl       org/apache/commons/jexl2/internal/*                          FIRST     compile parse evaluate execute <init>
      jexl       org/apache/commons/jexl3/JexlEngine                          FIRST     createExpression createScript
      jexl       org/apache/commons/jexl3/internal/*                          FIRST     createExpression createScript createTemplate compile parse evaluate execute <init>
      el         javax/el/ExpressionFactory                                   FIRST     createValueExpression createMethodExpression
      el         jakarta/el/ExpressionFactory                                 FIRST     createValueExpression createMethodExpression
      el         javax/el/ELProcessor                                         FIRST     eval getValue setValue
      el         jakarta/el/ELProcessor                                       FIRST     eval getValue setValue
      el         */ExpressionFactoryImpl                                      FIRST     createValueExpression createMethodExpression
      el         */lang/ExpressionBuilder                                     FIRST     createNode build <init>
      freemarker freemarker/core/Environment                                  THIS      process
      template   org/apache/velocity/app/VelocityEngine                       LAST      evaluate
      template   org/apache/velocity/app/Velocity                             LAST      evaluate
      template   org/apache/velocity/runtime/RuntimeInstance                  LAST      evaluate
      xpath      com/sun/org/apache/xpath/internal/jaxp/XPath*                FIRST     evaluate compile
      xpath      org/apache/xpath/jaxp/XPath*                                 FIRST     evaluate compile
      xpath      org/jaxen/BaseXPath                                          FIRST     evaluate selectNodes selectSingleNode <init>
      jxpath     org/apache/commons/jxpath/JXPathContext                      FIRST     compile getValue setValue iterate selectNodes selectSingleNode removePath createPath createPathAndSetValue
      jxpath     org/apache/commons/jxpath/ri/JXPath*                         FIRST     compile getValue setValue iterate selectNodes selectSingleNode removePath createPath createPathAndSetValue <init>
      expression com/googlecode/aviator/AviatorEvaluator*                     FIRST     execute compile eval
      expression com/ql/util/express/ExpressRunner                            FIRST     execute compile eval
      jiffle     it/geosolutions/jaiext/jiffle/Jiffle*                        FIRST     setScript script <init>
      script     */*ScriptEngine                                              FIRST     eval compile
      script     */*ScriptEngineImpl                                          FIRST     eval compile
      groovy     groovy/lang/GroovyShell                                      FIRST     evaluate parse
      groovy     groovy/lang/GroovyClassLoader                                SOURCE    parseClass
      javascript org/mozilla/javascript/Context                               FIRST     evaluateString compileString compileFunction
      beanshell  bsh/Interpreter                                              FIRST     eval
      python     org/python/util/PythonInterpreter                            FIRST     exec eval compile
      ruby       org/jruby/embed/ScriptingContainer                           FIRST     runScriptlet parse
      jshell     jdk/jshell/JShell                                            FIRST     eval
      """.lines().map(ExpressionHookModule::interpreter).toList();

  private static Interpreter interpreter(String line) {
    List<String> words = List.of(line.trim().split(" +"));
    return new Interpreter(words.get(0), words.get(1), words.subList(3, words.size()), Place.valueOf(words.get(2)));
  }

  /** Log4j, Commons Text and Commons Lang each have one, and products carry copies under names of their own. */
  private static boolean isSubstitutor(String className) {
    return className.endsWith("/StrSubstitutor") || className.endsWith("/StringSubstitutor");
  }

  @Override
  public boolean matchesClass(String className) {
    for (Interpreter each : INTERPRETERS) if (matches(each.type, className)) return true;
    return isSubstitutor(className);
  }

  private static boolean matches(String pattern, String name) {
    if (pattern.startsWith("*/")) return name.endsWith(pattern.substring(pattern.startsWith("*/*") ? 3 : 1));
    return pattern.endsWith("*") ? name.startsWith(pattern.substring(0, pattern.length() - 1)) : name.equals(pattern);
  }

  @Override
  public MethodVisitor visitMethod(String className, MethodVisitor methodVisitor, int access, String methodName, String descriptor) {
    if ((access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return methodVisitor;
    if (isSubstitutor(className)) {
      int name = methodName.equals("resolveVariable") ? argument(descriptor, Place.FIRST) : -1;
      return name < 0 ? methodVisitor : new EntryAdvice(methodVisitor, access, methodName, descriptor) {
        @Override
        protected void onMethodEnter() {
          loadArg(name);
          invokeHook("beforeVariableLookup", "(Ljava/lang/String;)V");
        }
      };
    }
    for (Interpreter each : INTERPRETERS) {
      if (!matches(each.type, className) || !isOneOf(each.methods, methodName)) continue;
      int text = each.text == Place.THIS ? 0 : argument(descriptor, each.text);
      if (text >= 0) return telling(each, text, methodVisitor, access, methodName, descriptor);
    }
    return methodVisitor;
  }

  private static MethodVisitor telling(Interpreter each, int text, MethodVisitor methodVisitor, int access, String methodName, String descriptor) {
    return new EntryAdvice(methodVisitor, access, methodName, descriptor) {
      @Override
      protected void onMethodEnter() {
        push(each.engine);
        if (each.text == Place.THIS) loadThis();
        else loadArg(text);
        invokeHook("beforeExpressionEvaluation", "(Ljava/lang/String;Ljava/lang/Object;)V");
      }
    };
  }

  private static boolean isOneOf(List<String> patterns, String name) {
    for (String pattern : patterns) if (matches(pattern, name)) return true;
    return false;
  }

  private static int argument(String descriptor, Place place) {
    Type[] arguments = Type.getArgumentTypes(descriptor);
    int found = -1;
    for (int i = 0; i < arguments.length; i++) {
      if (!arguments[i].getDescriptor().endsWith(place == Place.SOURCE ? "CodeSource;" : "Ljava/lang/String;")) continue;
      if (place != Place.LAST) return i;
      found = i;
    }
    return found;
  }
}
