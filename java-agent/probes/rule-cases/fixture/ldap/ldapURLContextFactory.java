package fixture.ldap;

import java.util.Hashtable;
import javax.naming.*;
import javax.naming.directory.InitialDirContext;
import javax.naming.spi.*;

/** An empty local directory: JAAS lookups never open a connection. */
public final class ldapURLContextFactory extends InitialDirContext implements ObjectFactory, InitialContextFactory {
  public ldapURLContextFactory() throws NamingException { super(true); }
  public Context getInitialContext(Hashtable<?,?> env) { return this; }
  public Object getObjectInstance(Object obj, Name name, Context context, Hashtable<?,?> env) { return this; }
  @Override public Object lookup(String name) throws NamingException { throw new NameNotFoundException(name); }
}
