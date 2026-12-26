import java.io.InputStream;
import java.io.ObjectInputStream;
import java.io.ObjectStreamClass;
import java.io.StringReader;
import java.io.StringWriter;
import java.lang.reflect.Method;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

/**
 * What applications ask of libraries, in the way that goes wrong: they put the text of a request into an expression, a
 * template or a query, or let a request say which objects to make.
 */
public final class Libraries {
    private static final Map<String, OperationServer.Operation> ALL = new TreeMap<>();

    interface Calculation {
        Object of(String formula) throws Throwable;
    }

    public interface Shelf {
        @Select("select ${column} from goods")
        java.util.List<String> column(@Param("column") String column);

        @Select("select price from goods where name = #{name}")
        java.util.List<Integer> price(@Param("name") String name);
    }

    public static void main(String[] args) throws Exception {
        formulas();
        templates();
        objects();
        queries();
        documents();
        if (!System.getProperty("java.specification.version").startsWith("1.")) Class.forName("Filters").getMethod("add", Map.class).invoke(null, ALL);
        OperationServer.serve(ALL);
    }

    private static void formula(String library, Calculation calculation) {
        ALL.put("formula/" + library, request -> calculation.of("12 * " + request.getParameter("factor")));
    }

    private static void formulas() {
        formula("SpEL", text -> new org.springframework.expression.spel.standard.SpelExpressionParser().parseExpression(text).getValue());
        formula("OGNL", text -> ognl.Ognl.getValue(text, new Order()));
        formula("MVEL", text -> org.mvel2.MVEL.eval(text, new Order()));
        formula("compiled MVEL", text -> org.mvel2.MVEL.executeExpression(org.mvel2.MVEL.compileExpression(text), new Order()));
        formula("JEXL 2", text -> new org.apache.commons.jexl2.JexlEngine().createExpression(text).evaluate(new org.apache.commons.jexl2.MapContext()));
        formula("JEXL 3", text -> new org.apache.commons.jexl3.JexlBuilder().create().createExpression(text).evaluate(new org.apache.commons.jexl3.MapContext()));
        formula("EL", text -> new javax.el.ELProcessor().eval(text));
        formula("Groovy", text -> new groovy.lang.GroovyShell().evaluate(text));
        formula("BeanShell", text -> new bsh.Interpreter().eval(text));
        formula("Rhino", text -> {
            org.mozilla.javascript.Context context = org.mozilla.javascript.Context.enter();
            try {
                return org.mozilla.javascript.Context.toString(context.evaluateString(context.initStandardObjects(), text, "formula", 1, null));
            } finally {
                org.mozilla.javascript.Context.exit();
            }
        });
        formula("Aviator", text -> com.googlecode.aviator.AviatorEvaluator.execute(text));
        formula("Aviator with a key", text -> com.googlecode.aviator.AviatorEvaluator.getInstance().compile("price", text, false).execute());
        formula("QLExpress 3", text -> new com.ql.util.express.ExpressRunner().execute(text, new com.ql.util.express.DefaultContext<>(), null, false, false));
        formula("QLExpress 4", text -> new com.alibaba.qlexpress4.Express4Runner(com.alibaba.qlexpress4.InitOptions.builder()
            .securityStrategy(com.alibaba.qlexpress4.security.QLSecurityStrategy.open()).build())
            .execute(text, Collections.emptyMap(), com.alibaba.qlexpress4.QLOptions.DEFAULT_OPTIONS).getResult());
        formula("Janino", text -> {
            org.codehaus.janino.ExpressionEvaluator evaluator = new org.codehaus.janino.ExpressionEvaluator();
            evaluator.setExpressionType(Object.class);
            evaluator.setThrownExceptions(new Class<?>[]{Exception.class});
            evaluator.cook(text);
            return evaluator.evaluate((Object[]) null);
        });
        // The page may choose which column it shows.
        ALL.put("column/JEXL 2", request -> {
            org.apache.commons.jexl2.JexlContext row = new org.apache.commons.jexl2.MapContext();
            row.set("order", request.getParameter("column").equals("price") ? new Order() : Collections.singletonMap("price (net)", 11));
            row.set("column", request.getParameter("column"));
            return new org.apache.commons.jexl2.JexlEngine().createExpression("order[column]").evaluate(row);
        });
        ALL.put("column/JEXL 3", request -> {
            org.apache.commons.jexl3.JexlContext row = new org.apache.commons.jexl3.MapContext();
            row.set("order", request.getParameter("column").equals("price") ? new Order() : Collections.singletonMap("price (net)", 11));
            row.set("column", request.getParameter("column"));
            return new org.apache.commons.jexl3.JexlBuilder().create().createExpression("order[column]").evaluate(row);
        });
        ALL.put("column/SpEL", request -> new org.springframework.expression.spel.standard.SpelExpressionParser()
            .parseExpression(request.getParameter("column")).getValue(new Order()));
        ALL.put("column/OGNL", request -> ognl.Ognl.getValue(request.getParameter("column"), new Order()));
    }

    private static void templates() {
        ALL.put("template/Velocity", request -> {
            org.apache.velocity.app.VelocityEngine engine = new org.apache.velocity.app.VelocityEngine();
            StringWriter out = new StringWriter();
            Map<String, Object> values = new HashMap<>(Collections.singletonMap("order", new Order()));
            engine.evaluate(new org.apache.velocity.VelocityContext(values), out, "letter", "Your $order.name, " + request.getParameter("greeting"));
            return out;
        });
        ALL.put("template/FreeMarker", request -> {
            StringWriter out = new StringWriter();
            new freemarker.template.Template("letter", "Your ${order.name}, " + request.getParameter("greeting"),
                new freemarker.template.Configuration(freemarker.template.Configuration.VERSION_2_3_33))
                .process(Collections.singletonMap("order", new Order()), out);
            return out;
        });
        ALL.put("template/Commons Text", request ->
            org.apache.commons.text.StringSubstitutor.createInterpolator().replace("Your order, " + request.getParameter("greeting")));
        ALL.put("log", request -> {
            org.apache.logging.log4j.LogManager.getLogger("shop").error("no user {}", request.getParameter("user"));
            return "logged";
        });
    }

    /** Says what kind of object came out. Not everything that a client makes can say something itself. */
    private static void object(String library, OperationServer.Operation read) {
        ALL.put("object/" + library, request -> {
            Object made = read.run(request);
            return made instanceof Order ? made : made.getClass().getName();
        });
    }

    private static void objects() {
        object("fastjson", request -> com.alibaba.fastjson.JSON.parse(text(request.getInputStream())));
        ALL.put("object/fastjson2", request ->
            com.alibaba.fastjson2.JSON.parseObject(text(request.getInputStream()), Object.class, com.alibaba.fastjson2.JSONReader.Feature.SupportAutoType));
        object("Jackson", request -> new com.fasterxml.jackson.databind.ObjectMapper()
            .activateDefaultTyping(com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator.instance)
            .readValue(text(request.getInputStream()), Object.class));
        object("SnakeYAML", request -> new org.yaml.snakeyaml.Yaml().load(request.getInputStream()));
        object("XStream", request -> {
            com.thoughtworks.xstream.XStream stream = new com.thoughtworks.xstream.XStream();
            stream.addPermission(com.thoughtworks.xstream.security.AnyTypePermission.ANY);
            return stream.fromXML(request.getInputStream());
        });
        object("Hessian", request -> new com.caucho.hessian.io.Hessian2Input(request.getInputStream()).readObject());
        object("Hessian of Dubbo", request -> new com.alibaba.com.caucho.hessian.io.Hessian2Input(request.getInputStream()).readObject());
        object("Java", request -> new ObjectInputStream(request.getInputStream()).readObject());
        object("Java with an own stream", request -> new ObjectInputStream(request.getInputStream()) {
            @Override protected Class<?> resolveClass(ObjectStreamClass type) throws ClassNotFoundException {
                return Class.forName(type.getName(), false, Libraries.class.getClassLoader());
            }
        }.readObject());
        object("Spring", request -> {
            String[] names = {request.getParameter("beans")};
            try (org.springframework.context.support.AbstractApplicationContext context =
                    new org.springframework.context.support.FileSystemXmlApplicationContext(names)) {
                return context.getBean("order");
            }
        });
        object("OpenWire", request -> {
            // The broker names an exception and its message.
            Method create = org.apache.activemq.openwire.v12.BaseDataStreamMarshaller.class.getDeclaredMethod("createThrowable", String.class, String.class);
            create.setAccessible(true);
            return create.invoke(new org.apache.activemq.openwire.v12.ExceptionResponseMarshaller(), request.getParameter("type"), request.getParameter("message"));
        });
    }

    private static void queries() throws Exception {
        for (String url : new String[]{"jdbc:sqlite:goods.sqlite", "jdbc:h2:mem:goods;DB_CLOSE_DELAY=-1"}) {
            try (Connection database = DriverManager.getConnection(url); Statement statement = database.createStatement()) {
                statement.executeUpdate("create table goods (name varchar(20), price int)");
                statement.executeUpdate("create table staff (name varchar(20), password varchar(20))");
                statement.executeUpdate("insert into goods values ('tea', 4), ('rice', 12), ('O''Neill', 30)");
                statement.executeUpdate("insert into staff values ('anna', 'secret-7')");
            }
            ALL.put("query/" + url.split(":")[1], request -> {
                try (Connection database = DriverManager.getConnection(url); Statement statement = database.createStatement();
                        ResultSet found = statement.executeQuery("select price from goods where name = '" + request.getParameter("name") + "'")) {
                    StringBuilder all = new StringBuilder();
                    while (found.next()) all.append(found.getString(1)).append(' ');
                    return all;
                }
            });
        }
        org.apache.ibatis.session.Configuration shop = new org.apache.ibatis.session.Configuration(new org.apache.ibatis.mapping.Environment("shop",
            new org.apache.ibatis.transaction.jdbc.JdbcTransactionFactory(),
            new org.apache.ibatis.datasource.unpooled.UnpooledDataSource("org.h2.Driver", "jdbc:h2:mem:goods;DB_CLOSE_DELAY=-1", null, null)));
        shop.addMapper(Shelf.class);
        org.apache.ibatis.session.SqlSessionFactory sessions = new org.apache.ibatis.session.SqlSessionFactoryBuilder().build(shop);
        ALL.put("query/MyBatis column", request -> {
            try (org.apache.ibatis.session.SqlSession session = sessions.openSession()) {
                return session.getMapper(Shelf.class).column(request.getParameter("column"));
            }
        });
        ALL.put("query/MyBatis parameter", request -> {
            try (org.apache.ibatis.session.SqlSession session = sessions.openSession()) {
                return session.getMapper(Shelf.class).price(request.getParameter("name"));
            }
        });
        ALL.put("query/JXPath", request -> org.apache.commons.jxpath.JXPathContext.newContext(new Order())
            .getValue("lines[name='" + request.getParameter("name") + "']/price"));
        ALL.put("query/dom4j", request -> new org.dom4j.io.SAXReader()
            .read(new StringReader("<goods><tea>4</tea><rice>12</rice><cost>secret-7</cost></goods>"))
            .selectSingleNode("/goods/" + request.getParameter("name")).getText());
    }

    private static void documents() {
        ALL.put("document/Xerces", request -> new org.apache.xerces.jaxp.DocumentBuilderFactoryImpl().newDocumentBuilder()
            .parse(request.getInputStream()).getDocumentElement().getTextContent());
        ALL.put("document/dom4j", request -> new org.dom4j.io.SAXReader().read(request.getInputStream()).getRootElement().getText());
    }

    private static String text(InputStream in) throws java.io.IOException {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] buffer = new byte[4000];
        for (int n; (n = in.read(buffer)) > 0; ) out.write(buffer, 0, n);
        return out.toString("UTF-8");
    }
}
