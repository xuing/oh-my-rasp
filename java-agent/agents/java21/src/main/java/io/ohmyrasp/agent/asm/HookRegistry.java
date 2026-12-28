package io.ohmyrasp.agent.asm;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/** All modules, in the order in which their calls are added to a method. */
public final class HookRegistry {
  private static final HookRegistry DEFAULT = new HookRegistry(List.of(
      new AgentReachHookModule(),
      new OwnRightsHookModule(),
      // Where a request comes in, and what the program learns from it.
      new EntranceHookModule(),
      new ParameterHookModule(),
      new CipherHookModule(),
      new RequestBodyHookModule(),
      new WebFluxHookModule(),
      new LoginHookModule(),
      new ArrivalHookModule(),
      // What the program does.
      new ProcessHookModule(),
      new LoadHookModule(),
      new FileHookModule(),
      new ArchiveHookModule(),
      new ConnectHookModule(),
      new EvaluateHookModule(),
      new CreateHookModule(),
      new QueryHookModule(),
      new IncludeHookModule(),
      new ManageHookModule(),
      new ForwardHookModule(),
      new ResponseHookModule(),
      // What nothing general can stop.
      new KnownBugHookModule(),
      new NamedRuleHookModule()));

  /** What the classes of a program that a module chooses by their looks extend or implement. */
  private static final Set<String> LOOKS = Set.of("java.lang.ClassLoader",
      "java.sql.Connection", "java.sql.Statement", "java.sql.Driver", "javax.sql.DataSource",
      "javax.persistence.EntityManager", "jakarta.persistence.EntityManager",
      "javax.servlet.Filter", "javax.servlet.Servlet", "javax.servlet.ServletRequest", "javax.servlet.ServletContext", "javax.servlet.ServletInputStream", "javax.servlet.http.Part",
      "jakarta.servlet.Filter", "jakarta.servlet.Servlet", "jakarta.servlet.ServletRequest", "jakarta.servlet.ServletContext", "jakarta.servlet.ServletInputStream", "jakarta.servlet.http.Part",
      "org.springframework.security.web.server.context.ServerSecurityContextRepository");

  private static final Pattern PLATFORM = Pattern.compile("(java|javax|jdk|sun|com/sun)/");

  private final List<HookModule> modules;
  private final Map<String, HookModule> byName = new HashMap<>();

  private HookRegistry(List<HookModule> modules) {
    this.modules = List.copyOf(modules);
    for (HookModule module : this.modules) byName.put(module.getClass().getSimpleName(), module);
  }

  /** A registry of exactly these modules, for a test that needs a module the defaults do not have. */
  static HookRegistry of(List<HookModule> modules) {
    return new HookRegistry(modules);
  }

  public static HookRegistry defaults() {
    return DEFAULT;
  }

  /** The module with that simple class name, as the recorded hook maps name it, or null. */
  HookModule module(String simpleName) {
    return byName.get(simpleName);
  }

  /** @param className with slashes */
  public boolean names(String className) {
    for (HookModule module : modules) if (module.names(className)) return true;
    return false;
  }

  /** The classes of the platform that have something to tell, as some version of it names them. */
  public Set<String> ofThePlatform() {
    var names = new TreeSet<String>();
    for (HookModule module : modules) for (String type : module.types()) if (PLATFORM.matcher(type).lookingAt()) names.add(type.replace('/', '.'));
    return names;
  }

  List<HookModule> concernedBy(ClassShape type) {
    var concerned = new ArrayList<HookModule>();
    for (HookModule module : modules) if (module.concerns(type)) concerned.add(module);
    return concerned;
  }

  /** Whether a class that the program had loaded before the agent came may have something to tell. */
  public boolean mayConcern(Class<?> loaded) {
    return !loaded.isInterface() && !loaded.isArray() && (names(loaded.getName().replace('.', '/')) || loaded.getClassLoader() != null && looksLikeOne(loaded));
  }

  private static boolean looksLikeOne(Class<?> type) {
    for (Class<?> each = type; each != null; each = each.getSuperclass()) {
      if (LOOKS.contains(each.getName())) return true;
      for (Class<?> implemented : each.getInterfaces()) if (looksLikeOne(implemented)) return true;
    }
    return false;
  }
}
