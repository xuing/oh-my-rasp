/** The same for libraries that need Java 11. */
final class QueriesSince11 {
  private QueriesSince11() {}

  static final class Ldaptive extends Directory {
    @Override
    void ask() throws Exception {
      org.ldaptive.SearchOperation search = new org.ldaptive.SearchOperation(new org.ldaptive.DefaultConnectionFactory("ldap://127.0.0.1:" + port));
      same("anna@shop.example", search.execute(new org.ldaptive.SearchRequest(PEOPLE, ANNA)).getEntry().getAttribute("mail").getStringValue());
      filtered(ANNA);
    }
  }

  static final class ElasticsearchScript extends Use {
    @Override
    protected void run() {
      String twice = "doc['price'].value * 2";
      co.elastic.clients.elasticsearch._types.Script.of(script -> script.source(twice));
      seen("Evaluate", "EXPRESSION", twice, null, null);
    }
  }
}
