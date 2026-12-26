package clojure.lang;

/** Stands for a name in Clojure, with the namespace that it is in. */
public final class Symbol {
  final String namespace;
  final String name;

  private Symbol(String namespace, String name) {
    this.namespace = namespace;
    this.name = name;
  }

  public static Symbol intern(String whole) {
    int slash = whole.indexOf('/');
    return new Symbol(whole.substring(0, slash), whole.substring(slash + 1));
  }

  public static Symbol intern(String namespace, String name) {
    return new Symbol(namespace, name);
  }
}
