import java.sql.Connection;
import java.sql.Statement;
import java.util.Properties;

/** Opens the database that the text names, or sends the text to one with two people in it. */
public final class H2 implements Library {
  @Override public String run(String text) throws Exception {
    boolean address = text.startsWith("jdbc:");
    try (Connection connection = new org.h2.Driver().connect(address ? text : "jdbc:h2:mem:people", new Properties());
        Statement statement = connection.createStatement()) {
      if (address) return "opened";
      statement.execute("CREATE TABLE people (name VARCHAR(80), city VARCHAR(80))");
      statement.execute("INSERT INTO people VALUES ('Anna', 'Leiden'), ('O''Brien', 'Cork')");
      return "answered " + statement.execute(text);
    }
  }
}
