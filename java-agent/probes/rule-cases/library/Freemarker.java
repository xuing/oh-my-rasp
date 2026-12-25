import freemarker.template.Configuration;
import freemarker.template.Template;
import java.io.StringReader;
import java.io.StringWriter;
import java.util.Collections;

public final class Freemarker implements Library {
  @Override public String run(String text) throws Exception {
    StringWriter page = new StringWriter();
    new Template("page", new StringReader(text), new Configuration(Configuration.VERSION_2_3_34))
        .process(Collections.singletonMap("person", new Person()), page);
    return "wrote " + page;
  }
}
