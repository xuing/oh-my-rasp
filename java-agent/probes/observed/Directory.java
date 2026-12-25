/** A directory of this program with one person in it. */
abstract class Directory extends Use {
  static final String PEOPLE = "ou=people,dc=shop";
  static final String ANNA = "(uid=anna)";
  int port;

  abstract void ask() throws Exception;

  @Override
  protected void run() throws Exception {
    com.unboundid.ldap.listener.InMemoryDirectoryServerConfig config = new com.unboundid.ldap.listener.InMemoryDirectoryServerConfig("dc=shop");
    config.setSchema(null);
    config.setListenerConfigs(com.unboundid.ldap.listener.InMemoryListenerConfig.createLDAPConfig("shop", java.net.InetAddress.getLoopbackAddress(), 0, null));
    com.unboundid.ldap.listener.InMemoryDirectoryServer server = new com.unboundid.ldap.listener.InMemoryDirectoryServer(config);
    server.add("dn: dc=shop", "objectClass: domain", "dc: shop");
    server.add("dn: " + PEOPLE, "objectClass: organizationalUnit", "ou: people");
    server.add("dn: uid=anna," + PEOPLE, "objectClass: person", "uid: anna", "mail: anna@shop.example");
    server.startListening();
    port = server.getListenPort();
    try {
      ask();
    } finally {
      server.shutDown(true);
    }
  }

  static void filtered(String filter) {
    seen("Query", "LDAP", filter, null, null);
  }
}
