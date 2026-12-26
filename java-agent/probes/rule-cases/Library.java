/** Hands one text to a library, as a program would. There is one class for each library, so that a case needs only its own. */
public interface Library {
  String run(String text) throws Exception;

  /** What expressions and templates can read. */
  final class Person {
    public String getName() { return "Anna"; }
    public int getAge() { return 41; }
    public Address getAddress() { return new Address(); }
    /** Asks the database for the people that meet a condition, as the scripts in the pages of a wiki do. */
    public String having(String condition) {
      new StubStatement().executeQuery("SELECT name FROM people " + condition);
      return getName();
    }
  }

  final class Address {
    public String getCity() { return "Leiden"; }
  }
}
