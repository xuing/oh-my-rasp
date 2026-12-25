package io.ohmyrasp.agent.asm;

/**
 * What an interpreter or a compiler is given. All we need from one is its text, and a method that stays on the stack while
 * the text is at work.
 */
final class EvaluateHookModule extends HookTable {
  EvaluateHookModule() {
    // ELProcessor puts the braces around the expression itself, so what it is given is no template. Aviator may be given
    // a name for the expression first; the method inside has the expression alone.
    given("beforeEvaluate(Ljava/lang/String;Ljava/lang/Object;)V", """
        spel       org/springframework/expression/spel/standard/SpelExpression  THIS             getValue setValue
        ognl       ognl/Ognl                                                    FIRST            getValue setValue parseExpression
        ognl       org/apache/commons/ognl/Ognl                                 FIRST            getValue setValue parseExpression
        ognl       com/opensymphony/xwork2/ognl/OgnlUtil                        FIRST            getValue setValue
        ognl       org/apache/struts2/ognl/OgnlUtil                             FIRST            getValue setValue
        mvel       org/mvel2/MVEL                                               FIRST            eval* compile*
        jexl       org/apache/commons/jexl/ExpressionFactory                    FIRST            createExpression
        jexl       org/apache/commons/jexl/ScriptFactory                        FIRST            createScript
        jexl       org/apache/commons/jexl2/JexlEngine                          FIRST            createExpression createScript parse
        jexl       org/apache/commons/jexl2/UnifiedJEXL                         FIRST            createTemplate parse
        jexl       org/apache/commons/jexl2/internal/*                          FIRST            compile parse evaluate execute <init>
        jexl       org/apache/commons/jexl3/JexlEngine                          FIRST            createExpression createScript
        jexl       org/apache/commons/jexl3/internal/*                          FIRST            createExpression createScript createTemplate compile parse evaluate execute <init>
        expression javax/el/ELProcessor                                         FIRST            eval getValue setValue
        expression jakarta/el/ELProcessor                                       FIRST            eval getValue setValue
        el         */ExpressionFactoryImpl                                      FIRST            createValueExpression createMethodExpression
        el         */lang/ExpressionBuilder                                     FIRST            createNode build <init>
        freemarker freemarker/core/Environment                                  THIS             process
        template   org/apache/velocity/app/VelocityEngine                       LAST             evaluate
        template   org/apache/velocity/app/Velocity                             LAST             evaluate
        template   org/apache/velocity/runtime/RuntimeInstance                  LAST             evaluate
        xpath      com/sun/org/apache/xpath/internal/jaxp/XPath*                FIRST            evaluate compile
        xpath      org/apache/xpath/jaxp/XPath*                                 FIRST            evaluate compile
        xpath      org/jaxen/BaseXPath                                          FIRST            evaluate selectNodes selectSingleNode <init>
        jxpath     org/apache/commons/jxpath/JXPathContext                      FIRST            compile getValue setValue iterate selectNodes selectSingleNode removePath createPath createPathAndSetValue
        jxpath     org/apache/commons/jxpath/ri/JXPath*                         FIRST            compile getValue setValue iterate selectNodes selectSingleNode removePath createPath createPathAndSetValue <init>
        expression com/googlecode/aviator/AviatorEvaluator*                     FIRST            execute compile innerCompile
        expression com/ql/util/express/ExpressRunner                            FIRST            execute compile eval
        expression com/alibaba/qlexpress4/Express4Runner                        FIRST            execute executeTemplate executeWithAliasObjects addFunctionsDefinedInScript
        jiffle     it/geosolutions/jaiext/jiffle/Jiffle*                        FIRST            setScript script <init>
        script     *ScriptEngine                                                FIRST            eval compile
        script     *ScriptEngineImpl                                            FIRST            eval compile
        groovy     groovy/lang/GroovyShell                                      FIRST            evaluate parse
        groovy     groovy/lang/GroovyClassLoader                                GroovyCodeSource parseClass
        javascript org/mozilla/javascript/Context                               FIRST            evaluateString compileString compileFunction
        beanshell  bsh/Interpreter                                              FIRST            eval
        python     org/python/util/PythonInterpreter                            FIRST            exec eval compile
        ruby       org/jruby/embed/ScriptingContainer                           FIRST            runScriptlet parse
        jshell     jdk/jshell/JShell                                            FIRST            eval
        """);

    // Log4j, Commons Text and Commons Lang replace variables in a text. A name may say what to look up.
    given("beforeSubstitute(Ljava/lang/String;)V", "*/StrSubstitutor FIRST resolveVariable");
    given("beforeSubstitute(Ljava/lang/String;)V", "*/StringSubstitutor FIRST resolveVariable");

    after("com/sun/tools/javac/main/JavaCompiler.readSource(Ljavax/tools/JavaFileObject;)Ljava/lang/CharSequence;", "beforeCompile(Ljava/lang/CharSequence;)V", RESULT);
    before("org/codehaus/commons/compiler/Cookable.cook(Ljava/lang/String;Ljava/lang/String;)V", "beforeCompile(Ljava/lang/CharSequence;)V", 1);
  }
}
