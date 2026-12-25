import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Hashtable;
import java.util.List;
import java.util.Map;

/** Questions to a directory, a document or a database in another language than SQL. */
final class Queries {
  private Queries() {}

  static final class DirectoryOfTheJdk extends Directory {
    @Override
    void ask() throws Exception {
      Hashtable<String, Object> settings = new Hashtable<>();
      settings.put(javax.naming.Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
      settings.put(javax.naming.Context.PROVIDER_URL, "ldap://127.0.0.1:" + port);
      javax.naming.directory.DirContext directory = new javax.naming.directory.InitialDirContext(settings);
      javax.naming.directory.SearchControls below = new javax.naming.directory.SearchControls();
      below.setSearchScope(javax.naming.directory.SearchControls.SUBTREE_SCOPE);
      same("anna@shop.example", directory.search(PEOPLE, ANNA, below).next().getAttributes().get("mail").get());
      filtered(ANNA);
      // The values that are given apart from the filter are escaped in it.
      same("anna@shop.example", directory.search(PEOPLE, "(|(uid={0})(cn={1}))", new Object[] {"anna", "a (b)"}, below).next().getAttributes().get("mail").get());
      filtered("(|(uid=anna)(cn=a \\28b\\29))");
      directory.close();
    }
  }

  static final class SpringLdap extends Directory {
    @Override
    void ask() throws Exception {
      org.springframework.ldap.core.support.LdapContextSource source = new org.springframework.ldap.core.support.LdapContextSource();
      source.setUrl("ldap://127.0.0.1:" + port);
      source.setAnonymousReadOnly(true);
      source.afterPropertiesSet();
      org.springframework.ldap.core.LdapTemplate directory = new org.springframework.ldap.core.LdapTemplate(source);
      org.springframework.ldap.core.AttributesMapper<Object> mail = found -> found.get("mail").get();
      same(Arrays.<Object>asList("anna@shop.example"), directory.search(PEOPLE, ANNA, mail));
      filtered(ANNA);
    }
  }

  static final class UnboundId extends Directory {
    @Override
    void ask() throws Exception {
      com.unboundid.ldap.sdk.LDAPConnection directory = new com.unboundid.ldap.sdk.LDAPConnection("127.0.0.1", port);
      same("anna@shop.example", directory.search(PEOPLE, com.unboundid.ldap.sdk.SearchScope.SUB, ANNA).getSearchEntries().get(0).getAttributeValue("mail"));
      filtered(ANNA);
      directory.close();
    }
  }

  static final class ApacheDirectory extends Directory {
    @Override
    void ask() throws Exception {
      org.apache.directory.ldap.client.api.LdapConnection directory = new org.apache.directory.ldap.client.api.LdapNetworkConnection("127.0.0.1", port);
      directory.anonymousBind();
      org.apache.directory.api.ldap.model.cursor.EntryCursor found = directory.search(PEOPLE, ANNA, org.apache.directory.api.ldap.model.message.SearchScope.SUBTREE);
      same(true, found.next());
      same("anna@shop.example", found.get().get("mail").getString());
      filtered(ANNA);
      found.close();
      directory.close();
    }
  }

  private static final String GOODS = "<goods><good name='tea'><price>4</price></good></goods>";
  private static final String PRICE = "//good[@name='tea']/price";

  private static org.w3c.dom.Document goods() throws Exception {
    return javax.xml.parsers.DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(new org.xml.sax.InputSource(new StringReader(GOODS)));
  }

  static final class XPathOfTheJdk extends Use {
    @Override
    protected void run() throws Exception {
      same("4", javax.xml.xpath.XPathFactory.newInstance().newXPath().evaluate(PRICE, goods()));
      seen("Query", "XPATH", PRICE, null, null);
    }
  }

  static final class XalanXPath extends Use {
    @Override
    protected void run() throws Exception {
      same("4", org.apache.xpath.XPathAPI.eval(goods(), PRICE).str());
      seen("Query", "XPATH", PRICE, null, null);
      String count = "count(//good[@name='tea'])";
      same("1", new org.apache.xpath.CachedXPathAPI().eval(goods(), count).str());
      seen("Query", "XPATH", count, null, null);
    }
  }

  static final class Jaxen extends Use {
    @Override
    protected void run() throws Exception {
      same("4", new org.jaxen.dom.DOMXPath(PRICE).stringValueOf(goods()));
      seen("Query", "XPATH", PRICE, null, null);
    }
  }

  static final class Saxon extends Use {
    @Override
    protected void run() throws Exception {
      String standard = PRICE + "/text()";
      same("4", new net.sf.saxon.xpath.XPathFactoryImpl().newXPath().evaluate(standard, new org.xml.sax.InputSource(new StringReader(GOODS))));
      seen("Query", "XPATH", standard, null, null);

      net.sf.saxon.s9api.Processor processor = new net.sf.saxon.s9api.Processor(false);
      net.sf.saxon.s9api.XdmNode goods = processor.newDocumentBuilder().build(new javax.xml.transform.stream.StreamSource(new StringReader(GOODS)));
      same("4", processor.newXPathCompiler().evaluateSingle(PRICE, goods).getStringValue());
      seen("Query", "XPATH", PRICE, null, null);

      String question = "for $good in //good where $good/@name = 'tea' return $good/price";
      net.sf.saxon.s9api.XQueryEvaluator evaluator = processor.newXQueryCompiler().compile(question).load();
      evaluator.setContextItem(goods);
      same("4", evaluator.evaluateSingle().getStringValue());
      seen("Query", "XPATH", question, null, null);
    }
  }

  /** An entity without annotations, whose package changed. */
  public static class Good {
    private String name;
    private int price;

    public String getName() {
      return name;
    }

    public void setName(String name) {
      this.name = name;
    }

    public int getPrice() {
      return price;
    }

    public void setPrice(int price) {
      this.price = price;
    }
  }

  private static final String NAMED = "from Good where name = 'tea'";

  private static org.hibernate.cfg.Configuration hibernate(String dialect) {
    String mapping = "<?xml version='1.0'?><!DOCTYPE hibernate-mapping PUBLIC '-//Hibernate/Hibernate Mapping DTD 3.0//EN' "
        + "'http://www.hibernate.org/dtd/hibernate-mapping-3.0.dtd'>"
        + "<hibernate-mapping><class name='Queries$Good' entity-name='Good' table='goods'><id name='name'/><property name='price'/></class></hibernate-mapping>";
    org.hibernate.cfg.Configuration configuration = new org.hibernate.cfg.Configuration();
    configuration.addInputStream(new ByteArrayInputStream(mapping.getBytes(StandardCharsets.UTF_8)));
    configuration.setProperty("hibernate.connection.url", "jdbc:h2:mem:goods;DB_CLOSE_DELAY=-1");
    configuration.setProperty("hibernate.connection.driver_class", "org.h2.Driver");
    configuration.setProperty("hibernate.dialect", dialect);
    configuration.setProperty("hibernate.hbm2ddl.auto", "create");
    return configuration;
  }

  static final class Hibernate extends Use {
    @Override
    protected void run() throws Exception {
      try (org.hibernate.SessionFactory factory = hibernate("org.hibernate.dialect.H2Dialect").buildSessionFactory();
          org.hibernate.Session session = factory.openSession()) {
        same(0, session.createQuery(NAMED).list().size());
        seen("Query", "SQL", NAMED, null, null);
        String price = "select price " + NAMED;
        same(0, session.createQuery(price, Integer.class).list().size());
        seen("Query", "SQL", price, null, null);
      }
    }
  }

  /** Before 5.2 a session was no entity manager. */
  static final class HibernateBefore52 extends Use {
    @Override
    protected void run() throws Exception {
      org.hibernate.SessionFactory factory = hibernate("org.hibernate.dialect.H2Dialect").buildSessionFactory();
      org.hibernate.Session session = factory.openSession();
      Object query = org.hibernate.Session.class.getMethod("createQuery", String.class).invoke(session, NAMED);
      same(0, ((List<?>) query.getClass().getMethod("list").invoke(query)).size());
      seen("Query", "SQL", NAMED, null, null);
    }
  }

  @javax.persistence.Entity(name = "Book")
  public static class Book {
    @javax.persistence.Id
    private String name;

    public String getName() {
      return name;
    }

    public void setName(String name) {
      this.name = name;
    }
  }

  private static void books(String provider) {
    Map<String, Object> settings = new HashMap<>();
    settings.put("javax.persistence.provider", provider);
    javax.persistence.EntityManagerFactory factory = javax.persistence.Persistence.createEntityManagerFactory("books", settings);
    javax.persistence.EntityManager manager = factory.createEntityManager();
    String named = "select b from Book b where b.name = 'tea'";
    Use.same(0, manager.createQuery(named).getResultList().size());
    Use.seen("Query", "SQL", named, null, null);
    String names = "select b.name from Book b where b.name = 'tea'";
    Use.same(0, manager.createQuery(names, String.class).getResultList().size());
    Use.seen("Query", "SQL", names, null, null);
    manager.close();
    factory.close();
  }

  static final class EclipseLink extends Use {
    @Override
    protected void run() {
      books("org.eclipse.persistence.jpa.PersistenceProvider");
    }
  }

  static final class OpenJpa extends Use {
    @Override
    protected void run() {
      books("org.apache.openjpa.persistence.PersistenceProviderImpl");
    }
  }

  private static final String CQL = "select price from goods where name = 'tea'";

  /** A statement is made in the client, so this needs no server. */
  static final class Cassandra4 extends Use {
    @Override
    protected void run() {
      same(CQL, com.datastax.oss.driver.api.core.cql.SimpleStatement.newInstance(CQL).getQuery());
      seen("Query", "SQL", CQL, null, null);
    }
  }

  static final class Cassandra3 extends Use {
    @Override
    protected void run() {
      same(CQL, new com.datastax.driver.core.SimpleStatement(CQL).getQueryString());
      seen("Query", "SQL", CQL, null, null);
    }
  }

  private static final String CYPHER = "match (g:Good {name: 'tea'}) return g.price";

  static final class Neo4j extends Use {
    @Override
    protected void run() {
      same(CYPHER, new org.neo4j.driver.Query(CYPHER).text());
      seen("Query", "EXPRESSION", CYPHER, null, null);
    }
  }

  static final class Neo4jBefore4 extends Use {
    @Override
    protected void run() {
      same(CYPHER, new org.neo4j.driver.v1.Statement(CYPHER).text());
      seen("Query", "EXPRESSION", CYPHER, null, null);
    }
  }

  static final class MongoWhere extends Use {
    @Override
    protected void run() {
      String cheap = "this.price < 5";
      com.mongodb.client.model.Filters.where(cheap);
      seen("Evaluate", "EXPRESSION", cheap, null, null);
    }
  }

  static final class ElasticsearchScript extends Use {
    @Override
    protected void run() {
      String twice = "doc['price'].value * 2";
      co.elastic.clients.elasticsearch._types.InlineScript.of(script -> script.source(twice));
      seen("Evaluate", "EXPRESSION", twice, null, null);
    }
  }
}
