import java.io.File;
import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import javax.script.ScriptEngine;
import javax.script.ScriptEngineManager;

/** Expressions, scripts and templates. */
public final class Engines {
  private Engines() {}

  static final class Ognl extends Engine {
    @Override
    protected void run() throws Exception {
      same(SAYS, ognl.Ognl.getValue("shelf.note", model()));
      expression("shelf.note");
    }
  }

  /** From 3.2 on the program has to say what an expression may reach. */
  static final class OgnlSince32 extends Engine {
    @Override
    protected void run() throws Exception {
      Class<?> access = Class.forName("ognl.MemberAccess");
      Object all = Proxy.newProxyInstance(access.getClassLoader(), new Class<?>[] {access},
          (proxy, method, arguments) -> method.getName().equals("isAccessible") ? true : null);
      Map<String, Object> model = model();
      Object context = ognl.Ognl.class.getMethod("createDefaultContext", Object.class, access).invoke(null, model, all);
      for (Method method : ognl.Ognl.class.getMethods()) {
        Class<?>[] types = method.getParameterTypes();
        if (method.getName().equals("getValue") && types.length == 3 && types[0] == String.class && types[1].isInstance(context) && types[2] == Object.class) {
          same(SAYS, method.invoke(null, "shelf.note", context, model));
        }
      }
      expression("shelf.note");
    }
  }

  static final class Aviator extends Engine {
    @Override
    protected void run() throws Exception {
      same(SAYS, com.googlecode.aviator.AviatorEvaluator.execute("shelf.note", model()));
      expression("shelf.note");
    }
  }

  static final class Enjoy extends Engine {
    @Override
    protected void run() throws Exception {
      String letter = "On the shelf: #(shelf.note)";
      same("On the shelf: green tea", com.jfinal.template.Engine.use().getTemplateByString(letter).renderToString(model()));
      template(letter);
    }
  }

  static final class Pebble extends Engine {
    @Override
    protected void run() throws Exception {
      String letter = "On the shelf: {{ shelf.note }}";
      Object engine = engine();
      Object template = engine.getClass().getMethod("getLiteralTemplate", String.class).invoke(engine, letter);
      StringWriter out = new StringWriter();
      Class<?> type = Class.forName(template.getClass().getName().replace("Impl", ""));
      type.getMethod("evaluate", java.io.Writer.class, Map.class).invoke(template, out, model());
      same("On the shelf: green tea", out.toString());
      template(letter);
    }

    /** The package has another name from 3.1 on. */
    private static Object engine() throws ReflectiveOperationException {
      String name;
      try {
        name = Class.forName("io.pebbletemplates.pebble.PebbleEngine").getPackage().getName();
      } catch (ClassNotFoundException older) {
        name = "com.mitchellbosecke.pebble";
      }
      Class<?> all = Class.forName(name + ".attributes.methodaccess.NoOpMethodAccessValidator");
      Object builder = Class.forName(name + ".PebbleEngine$Builder").getConstructor().newInstance();
      Object validator;
      try {
        validator = all.getConstructor().newInstance();
      } catch (NoSuchMethodException newer) {
        Object made = all.getMethod("builder").invoke(null);
        validator = made.getClass().getMethod("build").invoke(made);
      }
      builder.getClass().getMethod("methodAccessValidator", all.getInterfaces()[0]).invoke(builder, validator);
      return builder.getClass().getMethod("build").invoke(builder);
    }
  }

  static final class PebbleBefore3 extends Engine {
    @Override
    protected void run() throws Exception {
      String letter = "On the shelf: {{ shelf.note }}";
      StringWriter out = new StringWriter();
      new com.mitchellbosecke.pebble.PebbleEngine.Builder().loader(new com.mitchellbosecke.pebble.loader.StringLoader()).build()
          .getTemplate(letter).evaluate(out, model());
      same("On the shelf: green tea", out.toString());
      evaluates("TEMPLATE", letter);
      // It does not say that the name of the template is its text.
      reads("EXPRESSION", "");
    }
  }

  static final class Jinjava extends Engine {
    @Override
    protected void run() throws Exception {
      String letter = "On the shelf: {{ shelf.note }}";
      same("On the shelf: green tea", new com.hubspot.jinjava.Jinjava().render(letter, model()));
      template(letter);
    }
  }

  static final class Thymeleaf extends Engine {
    @Override
    protected void run() throws Exception {
      org.thymeleaf.context.Context context = new org.thymeleaf.context.Context();
      context.setVariables(model());
      same("<p>GREEN TEA</p>", new org.thymeleaf.TemplateEngine().process("<p th:text=\"${shelf.note.toUpperCase()}\">what is on it</p>", context));
      expression("shelf.note.toUpperCase()");
    }
  }

  static final class ThymeleafOfSpring extends Engine {
    @Override
    protected void run() throws Exception {
      org.thymeleaf.context.Context context = new org.thymeleaf.context.Context();
      context.setVariables(model());
      same("<p>GREEN TEA</p>", new org.thymeleaf.spring5.SpringTemplateEngine().process("<p th:text=\"${shelf.note.toUpperCase()}\">what is on it</p>", context));
      expression("shelf.note.toUpperCase()");
    }
  }

  static final class Beetl extends Engine {
    @Override
    protected void run() throws Exception {
      String letter = "On the shelf: ${shelf.note}";
      org.beetl.core.GroupTemplate group = new org.beetl.core.GroupTemplate(
          new org.beetl.core.resource.StringTemplateResourceLoader(), org.beetl.core.Configuration.defaultConfiguration());
      org.beetl.core.Template template = read(group, letter);
      template.binding(model());
      same("On the shelf: green tea", template.render());
      template(letter);
    }

    /** Version 3 takes any object as the key of a template. */
    private static org.beetl.core.Template read(org.beetl.core.GroupTemplate group, String text) throws ReflectiveOperationException {
      for (Class<?> key : new Class<?>[] {String.class, Object.class}) {
        try {
          return (org.beetl.core.Template) org.beetl.core.GroupTemplate.class.getMethod("getTemplate", key).invoke(group, text);
        } catch (NoSuchMethodException other) {
          // the other one
        }
      }
      throw new NoSuchMethodException();
    }
  }

  static final class Rythm extends Engine {
    @Override
    protected void run() throws Exception {
      String letter = "@args String who;\nHello @who.toUpperCase()";
      same("Hello ANNA", new org.rythmengine.RythmEngine(new HashMap<String, Object>()).renderString(letter, Collections.singletonMap("who", "Anna")).trim());
      evaluates("TEMPLATE", letter);
    }
  }

  static final class Handlebars extends Engine {
    @Override
    protected void run() throws Exception {
      String letter = "On the shelf: {{shelf.note}}";
      same("On the shelf: green tea", new com.github.jknack.handlebars.Handlebars().compileInline(letter).apply(model()));
      template(letter);
    }
  }

  /** The page becomes a class in Java, and the compiler shows its text. */
  static final class Jte extends Engine {
    @Override
    protected void run() throws Exception {
      gg.jte.resolve.DirectoryCodeResolver pages = new gg.jte.resolve.DirectoryCodeResolver(here.toPath());
      file("letter.jte", "@param String who\nHello ${who}");
      gg.jte.output.StringOutput out = new gg.jte.output.StringOutput();
      gg.jte.TemplateEngine.create(pages, new File(here, "classes").toPath(), gg.jte.ContentType.Plain, Engines.class.getClassLoader()).render("letter.jte", "Anna", out);
      same("Hello Anna", out.toString().trim());
      evaluates("EXPRESSION", text(new File(here, "classes/gg/jte/generated/ondemand/JteletterGenerated.java")));
    }
  }

  static final class StringTemplate extends Engine {
    @Override
    protected void run() throws Exception {
      String letter = "On the shelf: <shelf.note>";
      org.stringtemplate.v4.ST template = new org.stringtemplate.v4.ST(letter);
      template.add("shelf", shelf());
      same("On the shelf: green tea", template.render());
      template(letter);
    }
  }

  static final class SpringValue extends Engine {
    public static class Page {
      @org.springframework.beans.factory.annotation.Value("#{shelf.note}")
      public String text;
    }

    @Override
    protected void run() throws Exception {
      Shelf shelf = shelf();
      try (org.springframework.context.annotation.AnnotationConfigApplicationContext context =
          new org.springframework.context.annotation.AnnotationConfigApplicationContext()) {
        context.registerBean("shelf", Shelf.class, () -> shelf);
        context.registerBean(Page.class);
        context.refresh();
        same(SAYS, context.getBean(Page.class).text);
      }
      expression("shelf.note");
    }
  }

  static final class SpringFunction extends Engine {
    @org.springframework.boot.autoconfigure.EnableAutoConfiguration
    public static class Shop {
      @org.springframework.context.annotation.Bean
      public Function<String, String> loud() {
        return new Function<String, String>() {
          @Override
          public String apply(String text) {
            return text.toUpperCase();
          }
        };
      }
    }

    @Override
    protected void run() throws Exception {
      String which = "payload.length() > 1 ? 'loud' : 'quiet'";
      org.springframework.boot.SpringApplication shop = new org.springframework.boot.SpringApplication(Shop.class);
      shop.setBannerMode(org.springframework.boot.Banner.Mode.OFF);
      try (org.springframework.context.ConfigurableApplicationContext context =
          shop.run("--logging.level.root=OFF", "--spring.cloud.function.routing-expression=" + which)) {
        Function<Object, Object> router = context.getBean(org.springframework.cloud.function.context.FunctionCatalog.class).lookup("functionRouter");
        Object said = router.apply(org.springframework.messaging.support.MessageBuilder.withPayload("tea").build());
        same("TEA", said instanceof org.springframework.messaging.Message ? ((org.springframework.messaging.Message<?>) said).getPayload() : said);
      }
      evaluates("EXPRESSION", which);
    }
  }

  static final class Drools extends Engine {
    @Override
    protected void run() throws Exception {
      String rules = "package shop\nglobal java.util.List orders\nrule \"note each tea\"\nwhen\n  $tea : String(length > 2)\nthen\n  orders.add($tea.toUpperCase());\nend\n";
      List<Object> orders = new ArrayList<>();
      org.kie.api.runtime.KieSession session = new org.kie.internal.utils.KieHelper()
          .addContent(rules, org.kie.api.io.ResourceType.DRL).build().newKieSession();
      session.setGlobal("orders", orders);
      session.insert("green");
      session.fireAllRules();
      session.dispose();
      same(Collections.singletonList("GREEN"), orders);
      evaluates("SCRIPT", rules);
    }
  }

  static final class Nashorn extends Engine {
    @Override
    protected void run() throws Exception {
      ScriptEngine engine = new ScriptEngineManager().getEngineByName("nashorn");
      engine.put("shelf", shelf());
      same(SAYS, engine.eval("shelf.note"));
      script("shelf.note");
    }
  }

  static final class GraalScriptEngine extends Engine {
    @Override
    protected void run() throws Exception {
      ScriptEngine engine = new ScriptEngineManager().getEngineByName("graal.js");
      engine.put("polyglot.js.allowHostAccess", true);
      engine.put("shelf", shelf());
      same(SAYS, engine.eval("shelf.getNote()"));
      script("shelf.getNote()");
    }
  }

  static final class Jython extends Engine {
    @Override
    protected void run() throws Exception {
      try (org.python.util.PythonInterpreter interpreter = new org.python.util.PythonInterpreter()) {
        interpreter.set("shelf", shelf());
        interpreter.exec("said = shelf.note");
        same(SAYS, interpreter.get("said").toString());
      }
      script("said = shelf.note");
    }
  }

  static final class JRuby extends Engine {
    @Override
    protected void run() throws Exception {
      org.jruby.embed.ScriptingContainer ruby = new org.jruby.embed.ScriptingContainer(org.jruby.embed.LocalContextScope.SINGLETHREAD);
      ruby.put("shelf", shelf());
      same(SAYS, ruby.runScriptlet("shelf.note"));
      evaluatesItself("shelf.note");
      reads("SCRIPT", "shelf.note");
    }
  }

  static final class Groovy extends Engine {
    @Override
    protected void run() throws Exception {
      same(SAYS, groovy.util.Eval.me("shelf", shelf(), "shelf.note"));
      script("shelf.note");
    }
  }

  static final class BeanShell extends Engine {
    @Override
    protected void run() throws Exception {
      bsh.Interpreter interpreter = new bsh.Interpreter();
      interpreter.set("shelf", shelf());
      same(SAYS, interpreter.eval("shelf.getNote()"));
      evaluatesItself("shelf.getNote()");
      reads("SCRIPT", "shelf.getNote()");
      never("Evaluate", "shelf.getNote();");
    }
  }

  /** An expression becomes a class, which runs whenever the program wants. */
  static final class Janino extends Engine {
    @Override
    protected void run() throws Exception {
      org.codehaus.janino.ExpressionEvaluator evaluator = new org.codehaus.janino.ExpressionEvaluator();
      evaluator.setParameters(new String[] {"name"}, new Class<?>[] {String.class});
      evaluator.setExpressionType(String.class);
      evaluator.cook("name.toUpperCase()");
      same("ANNA", evaluator.evaluate(new Object[] {"Anna"}));
      evaluates("EXPRESSION", "name.toUpperCase()");
    }
  }

  static final class Camel extends Engine {
    @Override
    protected void run() throws Exception {
      org.apache.camel.impl.DefaultCamelContext context = new org.apache.camel.impl.DefaultCamelContext();
      context.start();
      org.apache.camel.Exchange exchange = new org.apache.camel.support.DefaultExchange(context);
      exchange.getIn().setBody(shelf());
      String letter = "On the shelf: ${body.note}";
      same("On the shelf: green tea", context.resolveLanguage("simple").createExpression(letter).evaluate(exchange, String.class));
      context.stop();
      evaluates("TEMPLATE", letter);
    }
  }

  static final class CamelBefore3 extends Engine {
    @Override
    protected void run() throws Exception {
      org.apache.camel.impl.DefaultCamelContext context = new org.apache.camel.impl.DefaultCamelContext();
      Object exchange = Class.forName("org.apache.camel.impl.DefaultExchange").getConstructor(org.apache.camel.CamelContext.class).newInstance(context);
      ((org.apache.camel.Exchange) exchange).getIn().setBody(shelf());
      String letter = "On the shelf: ${body.note}";
      same("On the shelf: green tea", context.resolveLanguage("simple").createExpression(letter).evaluate((org.apache.camel.Exchange) exchange, String.class));
      evaluates("TEMPLATE", letter);
    }
  }

  static final class Jelly extends Engine {
    @Override
    protected void run() throws Exception {
      org.apache.commons.jelly.JellyContext context = new org.apache.commons.jelly.JellyContext();
      context.setVariable("shelf", shelf());
      StringWriter out = new StringWriter();
      org.apache.commons.jelly.XMLOutput output = org.apache.commons.jelly.XMLOutput.createXMLOutput(out);
      context.runScript(new org.xml.sax.InputSource(new StringReader("<j:jelly xmlns:j=\"jelly:core\">${shelf.note}</j:jelly>")), output);
      output.flush();
      same(SAYS, out.toString().trim());
      evaluates("EXPRESSION", "shelf.note");
    }
  }

  /** The expressions of a page. The shelf is a variable of it. */
  static final class JBossEl extends Engine {
    @Override
    protected void run() throws Exception {
      javax.el.ExpressionFactory factory = new org.jboss.el.ExpressionFactoryImpl();
      javax.el.CompositeELResolver resolver = new javax.el.CompositeELResolver();
      resolver.add(new javax.el.BeanELResolver());
      javax.el.ValueExpression shelf = factory.createValueExpression(shelf(), Object.class);
      javax.el.ELContext page = new javax.el.ELContext() {
        @Override
        public javax.el.ELResolver getELResolver() {
          return resolver;
        }

        @Override
        public javax.el.FunctionMapper getFunctionMapper() {
          return null;
        }

        @Override
        public javax.el.VariableMapper getVariableMapper() {
          return new javax.el.VariableMapper() {
            @Override
            public javax.el.ValueExpression resolveVariable(String name) {
              return name.equals("shelf") ? shelf : null;
            }

            @Override
            public javax.el.ValueExpression setVariable(String name, javax.el.ValueExpression expression) {
              return null;
            }
          };
        }
      };
      same(SAYS, factory.createValueExpression(page, "#{shelf.note}", String.class).getValue(page));
      evaluates("TEMPLATE", "#{shelf.note}");
      same(SAYS, factory.createMethodExpression(page, "#{shelf.getNote}", String.class, new Class<?>[0]).invoke(page, new Object[0]));
      evaluates("TEMPLATE", "#{shelf.getNote}");
    }
  }

  /** It computes the points of a picture. The script becomes a class. */
  static final class Jiffle extends Engine {
    @Override
    protected void run() throws Exception {
      java.awt.image.BufferedImage picture = new java.awt.image.BufferedImage(2, 2, java.awt.image.BufferedImage.TYPE_BYTE_GRAY);
      Map<String, it.geosolutions.jaiext.jiffle.Jiffle.ImageRole> images = new HashMap<>();
      images.put("picture", it.geosolutions.jaiext.jiffle.Jiffle.ImageRole.DEST);
      String script = "picture = 6 * 7;";
      it.geosolutions.jaiext.jiffle.runtime.JiffleDirectRuntime runtime = new it.geosolutions.jaiext.jiffle.Jiffle(script, images).getRuntimeInstance();
      runtime.setDestinationImage("picture", picture);
      runtime.evaluateAll(null);
      same(42, picture.getRaster().getSample(1, 1, 0));
      evaluates("SCRIPT", script);
      never("Evaluate", "DEST");
    }
  }

  static final class Jexl3 extends Engine {
    @Override
    protected void run() throws Exception {
      org.apache.commons.jexl3.JexlEngine engine = new org.apache.commons.jexl3.JexlBuilder().create();
      org.apache.commons.jexl3.MapContext context = new org.apache.commons.jexl3.MapContext(new HashMap<>(Collections.singletonMap("who", "Anna")));
      same("anna", engine.createExpression("who.toLowerCase()").evaluate(context));
      evaluates("EXPRESSION", "who.toLowerCase()");
      never("Evaluate", "toLowerCase");
      StringWriter out = new StringWriter();
      engine.createJxltEngine().createTemplate("$$", new StringReader("Hello ${who}")).evaluate(context, out);
      same("Hello Anna", out.toString().trim());
      evaluates("EXPRESSION", "Hello ${who}");
      never("Evaluate", "$$");
    }
  }

  static final class Jexl2 extends Engine {
    @Override
    protected void run() throws Exception {
      org.apache.commons.jexl2.JexlEngine engine = new org.apache.commons.jexl2.JexlEngine();
      org.apache.commons.jexl2.MapContext context = new org.apache.commons.jexl2.MapContext(new HashMap<>(Collections.singletonMap("who", "Anna")));
      same("anna", engine.createExpression("who.toLowerCase()").evaluate(context));
      evaluates("EXPRESSION", "who.toLowerCase()");
      never("Evaluate", "toLowerCase");
      StringWriter out = new StringWriter();
      new org.apache.commons.jexl2.UnifiedJEXL(engine).createTemplate("$$", new StringReader("Hello ${who}"), new String[0]).evaluate(context, out);
      same("Hello Anna", out.toString().trim());
      evaluates("EXPRESSION", "Hello ${who}");
      never("Evaluate", "$$");
    }
  }

  static final class AviatorWithKey extends Engine {
    @Override
    protected void run() throws Exception {
      same(SAYS + "!", com.googlecode.aviator.AviatorEvaluator.execute("note", "shelf.note + '!'", model(), true));
      expression("shelf.note + '!'");
      never("Evaluate", "note");
      same(5L, com.googlecode.aviator.AviatorEvaluator.compile("sum", "2 + 3", true).execute());
      evaluates("EXPRESSION", "2 + 3");
      never("Evaluate", "sum");
    }
  }
}
