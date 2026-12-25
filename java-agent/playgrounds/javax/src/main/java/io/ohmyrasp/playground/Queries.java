package io.ohmyrasp.playground;

import java.io.StringReader;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import javax.xml.xpath.XPathExpressionException;
import javax.xml.xpath.XPathFactory;
import org.xml.sax.InputSource;

/** Queries that are put together from text. */
final class Queries {
  private static final String CUSTOMERS =
      "<customers><customer name='alice' phone='100'/><customer name='bob' phone='200'/></customers>";

  private Queries() {}

  static String sql(String name) throws SQLException {
    try (Connection connection = connection("jdbc:h2:mem:customers"); Statement statement = connection.createStatement()) {
      statement.execute("create table customers(name varchar(80))");
      statement.execute("insert into customers values('alice'), ('bob')");
      try (ResultSet found = statement.executeQuery("select * from customers where name = '" + name + "'")) {
        int rows = 0;
        while (found.next()) rows++;
        return "rows=" + rows;
      }
    }
  }

  static String xpath(String name) throws XPathExpressionException {
    return "found=" + XPathFactory.newInstance().newXPath()
        .evaluate("count(//customer[@name='" + name + "'])", new InputSource(new StringReader(CUSTOMERS)));
  }

  static String connect(String name) throws SQLException {
    try (Connection connection = connection("jdbc:h2:mem:" + name);
        ResultSet functions = connection.getMetaData().getProcedures(null, "PUBLIC", "%")) {
      return functions.next() ? "connected, and it has the function " + functions.getString("PROCEDURE_NAME") : "connected";
    }
  }

  private static Connection connection(String url) throws SQLException {
    // A driver inside a web application does not register itself when another application has asked before.
    new org.h2.Driver();
    return DriverManager.getConnection(url);
  }
}
