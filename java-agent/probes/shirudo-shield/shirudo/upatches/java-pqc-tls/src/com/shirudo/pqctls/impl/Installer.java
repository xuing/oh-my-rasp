// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.pqctls.impl;

import com.shirudo.agent.api.v1.Context;
import com.shirudo.agent.api.v1.Shield;
import java.lang.instrument.Instrumentation;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.Security;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;

/*
 * Loaded by the shield's private class loader, which also holds ASM and,
 * from the first TLS use, BouncyCastle, so nothing here can clash with
 * the application's own copies of them.
 *
 * uninstall() takes back what install() did that the JVM lets go of:
 * the provider, the properties strict mode set, the default context and
 * the HttpsURLConnection socket factory where they are still the
 * shield's. A context or a factory the application took from BCJSSE
 * before, and SSLSocketFactory.getDefault(), which the JDK keeps from its
 * first call, stay on BouncyCastle until the JVM restarts.
 *
 * Mode, from the system property shirudo.pqctls.mode:
 *   strict (default)  hybrid ML-KEM groups only and TLS 1.3 only, whatever
 *                     the application's properties and parameters ask for
 *   prefer            hybrid ML-KEM groups first, classical groups when a
 *                     peer has no hybrid
 */
public final class Installer implements Shield {
	public static final String MODE = "shirudo.pqctls.mode";
	private static final String[] HYBRIDS = { "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024" };
	private static final String DISABLED = "jdk.tls.disabledAlgorithms";
	private static final String OLD_PROTOCOLS = "SSLv3, TLSv1, TLSv1.1, TLSv1.2";

	private final Runnable fetch;
	/* What strict mode replaced, and with what: restored only while it holds that value. */
	private final Map<String, String[]> properties = new LinkedHashMap<>();
	private String[] disabled;
	private Instrumentation inst;
	private GroupFilter filter;
	private LazyJsseProvider jsse;

	/* fetch puts BouncyCastle on this class's loader. */
	public Installer(Runnable fetch) {
		this.fetch = fetch;
	}

	/* The hybrid groups a jdk.tls.namedGroups value names, in its order, or all of them. */
	private static String hybrids(String groups) {
		StringBuilder kept = new StringBuilder();

		if (groups != null) {
			for (String name : groups.split(",")) {
				for (String hybrid : HYBRIDS) {
					if (hybrid.equalsIgnoreCase(name.trim()))
						kept.append(kept.length() > 0 ? "," : "").append(hybrid);
				}
			}
		}
		return kept.length() > 0 ? kept.toString() : String.join(",", HYBRIDS);
	}

	/* A property strict mode decides: say so when the JVM had another value. */
	private void force(String key, String value) {
		String old = System.setProperty(key, value);

		properties.put(key, new String[] { old, value });
		if (old != null && !old.equals(value))
			System.err.println("java-pqc-tls: strict mode replaces " + key + "=" + old + " with " + value);
	}

	/*
	 * The jdk.tls.* properties set what a context starts with, also one that
	 * SunJSSE still serves. They do not bind an application that names a
	 * protocol or a group itself, so each gets a limit that nothing lifts:
	 * the protocols in the security property that BCJSSE and SunJSSE read
	 * once, the groups in GroupFilter. BouncyCastle is not loaded yet: the
	 * stand-in checks the filter's rewrite when it loads it.
	 */
	private GroupFilter strict(Instrumentation inst) {
		GroupFilter filter = new GroupFilter();
		String old = Security.getProperty(DISABLED);
		String now = old == null || old.trim().isEmpty() ? OLD_PROTOCOLS : old + ", " + OLD_PROTOCOLS;

		inst.addTransformer(filter);
		Security.setProperty(DISABLED, now);
		disabled = new String[] { old, now };
		force("jdk.tls.namedGroups", hybrids(System.getProperty("jdk.tls.namedGroups")));
		force("jdk.tls.client.protocols", "TLSv1.3");
		force("jdk.tls.server.protocols", "TLSv1.3");
		return filter;
	}

	/*
	 * BCJSSE in the first place builds the default context when it is first
	 * asked for, from javax.net.ssl.keyStore and trustStore as the JDK does.
	 * Before an attach SunJSSE may have built it from them already: this is
	 * BCJSSE's to set in its place, or null. A default the application made
	 * itself holds key and trust managers that nothing can read back, and
	 * stays.
	 */
	private static SSLContext defaultToReplace(Provider jsse) throws Exception {
		SSLContext current;

		try {
			current = SSLContext.getDefault();
		} catch (NoSuchAlgorithmException e) {
			/* The properties name no usable store: there is no default to replace. */
			return null;
		}
		if (!current.getProvider().getName().equals("SunJSSE") || !current.getProtocol().equals("Default"))
			return null;
		return SSLContext.getInstance("Default", jsse);
	}

	/*
	 * HttpsURLConnection keeps the socket factory of the default context from
	 * its first use. After an attach, replace one that belongs to SunJSSE's
	 * default context and no other: a factory the application set comes from
	 * a context of its own, of the same class. Only the private field with
	 * the context tells the two apart, and from Java 9 on, only an agent can
	 * open the package of that field to itself.
	 */
	private static void replaceHttpsFactory(Instrumentation inst, SSLContext def) throws Exception {
		SSLSocketFactory cached = HttpsURLConnection.getDefaultSSLSocketFactory();
		Class<?> type = cached.getClass();

		if (!type.getName().equals("sun.security.ssl.SSLSocketFactoryImpl"))
			return;
		try {
			Method getModule = Class.class.getMethod("getModule");
			Map<String, Set<Object>> opens = Collections.singletonMap("sun.security.ssl",
				Collections.singleton(getModule.invoke(Installer.class)));

			Instrumentation.class.getMethod("redefineModule", getModule.getReturnType(), Set.class, Map.class,
							Map.class, Set.class, Map.class)
				.invoke(inst, getModule.invoke(type), Collections.emptySet(), Collections.emptyMap(),
					opens, Collections.emptySet(), Collections.emptyMap());
		} catch (NoSuchMethodException e) {
			/* Java 8 has no modules. */
		}

		Field context = type.getDeclaredField("context");

		context.setAccessible(true);
		if (context.get(cached).getClass().getName().equals("sun.security.ssl.SSLContextImpl$DefaultSSLContext"))
			HttpsURLConnection.setDefaultSSLSocketFactory(def.getSocketFactory());
	}

	/* SSLContext.getInstance's two overloads that take a provider, as Redirect's slots. */
	private static int[] hooks(Context ctx) throws ReflectiveOperationException {
		MethodHandles.Lookup lookup = MethodHandles.lookup();
		MethodType byName = MethodType.methodType(String.class, String.class, String.class);
		MethodType byObject = MethodType.methodType(Provider.class, String.class, Provider.class);
		MethodHandle keepName = MethodHandles.dropArguments(MethodHandles.identity(String.class), 0,
								    String.class);
		MethodHandle keepObject = MethodHandles.dropArguments(MethodHandles.identity(Provider.class), 0,
								      String.class);

		return new int[] {
			ctx.hook("redirect-name", lookup.findStatic(Redirect.class, "name", byName), keepName),
			ctx.hook("redirect-provider", lookup.findStatic(Redirect.class, "provider", byObject),
				 keepObject),
		};
	}

	/*
	 * attached is true for a JVM that runs already, whose default SSLContext
	 * may be SunJSSE's: BouncyCastle loads at once to replace it.
	 */
	@Override
	public void install(Context ctx) throws Exception {
		Instrumentation inst = ctx.instrumentation();
		boolean attached = ctx.attached();
		String mode = System.getProperty(MODE, "strict");

		Metrics.use(ctx.metrics());

		if (!mode.equals("prefer") && !mode.equals("strict"))
			throw new IllegalArgumentException(MODE + " is " + mode + ", not prefer or strict");
		if (Security.getProvider(LazyJsseProvider.NAME) != null)
			throw new IllegalStateException("a provider named " + LazyJsseProvider.NAME
							+ " is registered already; not shadowing it");
		if (!inst.isRetransformClassesSupported())
			throw new IllegalStateException("the JVM cannot retransform classes");

		this.inst = inst;
		/* Before BouncyCastle reads the properties and loads its group table. */
		filter = mode.equals("strict") ? strict(inst) : null;
		jsse = new LazyJsseProvider(fetch, filter);

		/* Before anything is registered: an attach that fails here leaves the JVM as it was. */
		SSLContext def = attached ? defaultToReplace(jsse) : null;

		/*
		 * Pins by name or object: rewrite before any application code can reach
		 * them. The transformer stays registered until the shield is
		 * uninstalled: another agent that retransforms SSLContext starts from
		 * the original bytes, and this runs over them again.
		 */
		int[] slots = hooks(ctx);
		PinRewriter rewriter = PinRewriter.forThisJvm(slots[0], slots[1]);

		ctx.transform(PinRewriter.TARGET, rewriter);
		ctx.retransform(SSLContext.class);
		if (rewriter.patched != 2)
			throw new IllegalStateException("SSLContext was not rewritten", rewriter.failure);

		if (Security.insertProviderAt(jsse, 1) != 1)
			throw new IllegalStateException("BCJSSE did not take the first place");

		if (def != null) {
			SSLContext.setDefault(def);
			try {
				replaceHttpsFactory(inst, def);
			} catch (Exception e) {
				/* As with a context the application holds, what was built stays. */
				System.err.println("java-pqc-tls: HttpsURLConnection keeps the socket factory of SunJSSE: " + e);
			}
		}

		Metrics.count(attached ? "pqctls.agent_attached" : "pqctls.agent_loaded", 1);
		Metrics.gauge("pqctls.mode_strict", filter != null ? 1 : 0);
		System.err.println("java-pqc-tls: BCJSSE is the first TLS provider, "
				   + (attached ? "loaded" : "to load at the first TLS use") + ", mode " + mode
				   + ", SSLContext rewritten with " + rewriter.with());
	}

	/* A context or a factory of the shield's: of its stand-in, or of a class of its loader. */
	private boolean ours(Object o) {
		return o == jsse || o.getClass().getClassLoader() == Installer.class.getClassLoader();
	}

	private static void restore(String key, String[] was) {
		if (!was[1].equals(System.getProperty(key)))
			return;
		if (was[0] == null)
			System.clearProperty(key);
		else
			System.setProperty(key, was[0]);
	}

	/*
	 * The default context and the factory it gave HttpsURLConnection back to
	 * SunJSSE. getDefault() builds a context where there is none, from the
	 * properties of that moment, and the JVM keeps it: an application that
	 * names its trust store later would find it ignored.
	 */
	private void restoreDefault() throws Exception {
		Provider sun = Security.getProvider("SunJSSE");
		SSLContext def;

		if (jsse == null || !jsse.madeDefault() || sun == null)
			return;
		try {
			def = SSLContext.getDefault();
		} catch (NoSuchAlgorithmException e) {
			/* No default was ever built, nor can one be. */
			return;
		}
		if (!ours(def.getProvider()))
			return;

		SSLContext back = SSLContext.getInstance("Default", sun);

		SSLContext.setDefault(back);
		if (ours(HttpsURLConnection.getDefaultSSLSocketFactory()))
			HttpsURLConnection.setDefaultSSLSocketFactory(back.getSocketFactory());
	}

	/*
	 * The agent unbinds the redirect and restores SSLContext around this.
	 * The default context and HttpsURLConnection's factory go back to
	 * SunJSSE's only where they are the shield's: one the application set
	 * stays.
	 */
	@Override
	public void uninstall() throws Exception {
		if (inst == null)
			return;
		if (jsse != null && Security.getProvider(LazyJsseProvider.NAME) == jsse)
			Security.removeProvider(LazyJsseProvider.NAME);
		if (filter != null)
			inst.removeTransformer(filter);
		for (Map.Entry<String, String[]> e : properties.entrySet())
			restore(e.getKey(), e.getValue());
		if (disabled != null && disabled[1].equals(Security.getProperty(DISABLED)))
			Security.setProperty(DISABLED, disabled[0] == null ? "" : disabled[0]);
		restoreDefault();
		System.err.println("java-pqc-tls: BCJSSE removed, SunJSSE is the TLS provider");
		jsse = null;
		inst = null;
	}
}
