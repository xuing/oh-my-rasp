/** The same for libraries that need Java 17. */
final class QueriesSince17 {
  private QueriesSince17() {}

  static final class ElasticsearchScript extends Use {
    @Override
    protected void run() {
      String twice = "doc['price'].value * 2";
      co.elastic.clients.elasticsearch._types.Script.of(script -> script.source(source -> source.scriptString(twice)));
      seen("Evaluate", "EXPRESSION", twice, null, null);
    }
  }
}
