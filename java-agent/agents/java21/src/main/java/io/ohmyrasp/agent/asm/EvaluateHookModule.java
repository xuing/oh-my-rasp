package io.ohmyrasp.agent.asm;

/**
 * What an interpreter or a compiler is given. All we need from one is its text, and a method that stays on the stack while
 * the text is at work.
 */
final class EvaluateHookModule extends HookTable {
  private static final String READ = "afterReadingText(Ljava/lang/Object;Ljava/lang/Object;)V";
  private static final String WORKS = "beforeWorkingOn(Ljava/lang/Object;)V";

  /** The first argument, when it is not the text of an expression but what was made of one. */
  private static final Operand TREE = new Operand() {
    @Override
    public boolean isIn(Target method) {
      return method.descriptor().startsWith("(Ljava/lang/Object;");
    }

    @Override
    public void push(Target method, EntryAdvice code) {
      code.loadArg(0);
    }
  };

  EvaluateHookModule() {
    // ELProcessor puts the braces around the expression itself, so what it is given is no template. Aviator may be given
    // a name for the expression first.
    given("beforeEvaluate(Ljava/lang/String;Ljava/lang/Object;)V", """
        spel       org/springframework/expression/spel/standard/SpelExpression  THIS             getValue setValue
        ognl       ognl/Ognl                                                    FIRST            getValue setValue parseExpression
        ognl       org/apache/commons/ognl/Ognl                                 FIRST            getValue setValue parseExpression
        ognl       com/opensymphony/xwork2/ognl/OgnlUtil                        FIRST            getValue setValue
        ognl       org/apache/struts2/ognl/OgnlUtil                             FIRST            getValue setValue
        mvel       org/mvel2/MVEL                                               FIRST            eval* compile*
        jexl       org/apache/commons/jexl/ExpressionFactory                    FIRST            createExpression
        jexl       org/apache/commons/jexl/ScriptFactory                        FIRST            createScript
        jexl       org/apache/commons/jexl2/JexlEngine                          FIRST            createExpression createScript
        jexl       org/apache/commons/jexl2/UnifiedJEXL                         FIRST            createTemplate parse
        jexl       org/apache/commons/jexl3/JexlEngine                          FIRST            createExpression createScript
        jexl       org/apache/commons/jexl3/internal/*                          FIRST            createExpression createScript createTemplate parse
        expression javax/el/ELProcessor                                         FIRST            eval getValue setValue
        expression jakarta/el/ELProcessor                                       FIRST            eval getValue setValue
        el         */ExpressionFactoryImpl                                      FIRST            createValueExpression createMethodExpression
        el         */lang/ExpressionBuilder                                     FIRST            createNode <init>
        freemarker freemarker/core/Environment                                  THIS             process
        velocity   org/apache/velocity/app/VelocityEngine                       LAST             evaluate
        velocity   org/apache/velocity/app/Velocity                             LAST             evaluate
        velocity   org/apache/velocity/runtime/RuntimeInstance                  LAST             evaluate
        jxpath     org/apache/commons/jxpath/JXPathContext                      FIRST            compile selectNodes selectSingleNode
        jxpath     org/apache/commons/jxpath/ri/JXPath*                         FIRST            getValue setValue iterate removePath createPath createPathAndSetValue <init>
        expression com/googlecode/aviator/AviatorEvaluator*                     LAST             execute
        expression com/googlecode/aviator/AviatorEvaluator*                     FIRST            innerCompile
        expression com/ql/util/express/ExpressRunner                            FIRST            execute
        expression com/alibaba/qlexpress4/Express4Runner                        FIRST            execute executeTemplate executeWithAliasObjects addFunctionsDefinedInScript
        jiffle     it/geosolutions/jaiext/jiffle/Jiffle                         FIRST            setScript
        jiffle     it/geosolutions/jaiext/jiffle/JiffleBuilder                  FIRST            script
        script     *ScriptEngine                                                FIRST            eval compile
        script     *ScriptEngineImpl                                            FIRST            eval compile
        script     */nashorn/internal/runtime/Context                           FIRST            eval
        groovy     groovy/lang/GroovyShell                                      FIRST            evaluate parse
        groovy     groovy/lang/GroovyClassLoader                                GroovyCodeSource parseClass
        javascript org/mozilla/javascript/Context                               FIRST            evaluateString compileString compileFunction
        python     org/python/util/PythonInterpreter                            FIRST            exec eval compile
        ruby       org/jruby/embed/ScriptingContainer                           FIRST            runScriptlet parse
        beanshell  bsh/Interpreter                                              FIRST            eval
        jshell     jdk/jshell/JShell                                            FIRST            eval
        script     org/graalvm/polyglot/Context                                 Source           eval parse
        template   com/jfinal/template/Engine                                   LAST             getTemplateByString
        pebble     */pebble/loader/StringLoader                                 FIRST            getReader
        jinjava    com/hubspot/jinjava/interpret/JinjavaInterpreter             FIRST            render renderFlat
        template   org/beetl/core/resource/StringTemplateResource               FIRST            <init>
        rythm      org/rythmengine/RythmEngine                                  LAST             renderStr renderString substitute
        rythm      org/rythmengine/resource/StringTemplateResource              FIRST            <init>
        handlebars com/github/jknack/handlebars/Handlebars                      FIRST            compileInline
        template   org/stringtemplate/v4/ST                                     LAST             <init>
        template   org/apache/camel/language/simple/SimpleLanguage              FIRST            createExpression createPredicate
        expression com/mongodb/client/model/Filters                             FIRST            where
        expression co/elastic/clients/elasticsearch/_types/InlineScript$Builder FIRST            source
        expression co/elastic/clients/elasticsearch/_types/Script$Builder       FIRST            source
        expression co/elastic/clients/elasticsearch/_types/ScriptSource$Builder FIRST            scriptString
        """);

    // The same when the text comes from a reader. Groovy makes a GroovyCodeSource of one, and MVEL an array of a file.
    given("beforeEvaluate(Ljava/lang/String;Ljava/lang/Object;)V", """
        velocity   org/apache/velocity/app/VelocityEngine                       Reader           evaluate
        velocity   org/apache/velocity/app/Velocity                             Reader           evaluate
        velocity   org/apache/velocity/runtime/RuntimeInstance                  Reader           evaluate parse
        mvel       org/mvel2/MVEL                                               char[]           eval* compile*
        jexl       org/apache/commons/jexl2/UnifiedJEXL                         Reader           createTemplate
        jexl       org/apache/commons/jexl3/internal/TemplateEngine             Reader           createTemplate
        script     *ScriptEngine                                                Reader           eval compile
        script     *ScriptEngineImpl                                            Reader           eval compile
        javascript org/mozilla/javascript/Context                               Reader           evaluateReader compileReader
        python     org/python/util/PythonInterpreter                            Reader           compile
        python     org/python/util/PythonInterpreter                            InputStream      execfile
        ruby       org/jruby/embed/ScriptingContainer                           Reader           runScriptlet parse
        ruby       org/jruby/embed/ScriptingContainer                           InputStream      runScriptlet parse
        beanshell  bsh/Interpreter                                              Reader           eval
        """);

    before("com/googlecode/aviator/AviatorEvaluator*.compile(Ljava/lang/String;Z)Lcom/googlecode/aviator/Expression;",
        "beforeEvaluate(Ljava/lang/String;Ljava/lang/Object;)V", "expression", 0);
    before("com/googlecode/aviator/AviatorEvaluator*.compile(Ljava/lang/String;Ljava/lang/String;Z)Lcom/googlecode/aviator/Expression;",
        "beforeEvaluate(Ljava/lang/String;Ljava/lang/Object;)V", "expression", 1);

    // The rules of a program are files that it puts into a file system of its own. They become classes.
    before("org/drools/compiler/kie/builder/impl/KieFileSystemImpl.write(Ljava/lang/String;Ljava/lang/String;)Lorg/kie/api/builder/KieFileSystem;",
        "beforeEvaluate(Ljava/lang/String;Ljava/lang/Object;)V", "script", 1);

    // Some engines read a text long before they work on it. We keep the text with what they made of it.
    after("ognl/Ognl.parseExpression", READ, OBJECT, 0);
    after("com/jfinal/template/stat/Parser.<init>", READ, new Argument("Env", false), new Argument("StringBuilder", false));
    after("com/jfinal/template/Template.<init>", READ, THIS, new Argument("Env", false));
    after("*/pebble/PebbleEngine.getLiteralTemplate", READ, OBJECT, 0);
    after("org/beetl/core/resource/StringTemplateResource.<init>", READ, THIS, 0);
    after("com/github/jknack/handlebars/Handlebars.compileInline", READ, OBJECT, 0);
    after("org/stringtemplate/v4/ST.<init>", READ, THIS, new Argument("String", true));
    // Velocity knows its text only while it reads it.
    after("org/apache/velocity/runtime/RuntimeInstance.parse", "afterReading(Ljava/lang/Object;)V", OBJECT);
    for (String tree : new String[] {"ognl/Ognl.getValue", "ognl/Ognl.setValue"}) before(tree, WORKS, TREE);
    before("org/apache/velocity/runtime/parser/node/SimpleNode.render", "beforeWorkingOnPart(Ljava/lang/Object;)V", THIS);
    before("com/jfinal/template/Template.render*", WORKS, THIS);
    before("*/pebble/template/PebbleTemplateImpl.evaluate", WORKS, THIS);
    before("org/beetl/core/statement/Program.execute", WORKS, new Field("res", "Lorg/beetl/core/Resource;"));
    before("com/github/jknack/handlebars/internal/ForwardingTemplate.apply", WORKS, THIS);
    before("org/stringtemplate/v4/ST.write", WORKS, THIS);
    before("org/stringtemplate/v4/ST.render", WORKS, THIS);

    // Log4j, Commons Text and Commons Lang replace variables in a text. A name may say what to look up.
    given("beforeSubstitute(Ljava/lang/String;)V", "*/StrSubstitutor FIRST resolveVariable");
    given("beforeSubstitute(Ljava/lang/String;)V", "*/StringSubstitutor FIRST resolveVariable");

    after("com/sun/tools/javac/main/JavaCompiler.readSource(Ljavax/tools/JavaFileObject;)Ljava/lang/CharSequence;", "beforeCompile(Ljava/lang/CharSequence;)V", RESULT);
    before("org/codehaus/commons/compiler/Cookable.cook(Ljava/lang/String;Ljava/lang/String;)V", "beforeCompile(Ljava/lang/CharSequence;)V", 1);
  }
}
