// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.shirudo.agent.impl;

import com.shirudo.agent.JarBytes;
import com.shirudo.agent.api.v1.Shield;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.lang.instrument.Instrumentation;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.Attributes;
import java.util.jar.JarInputStream;
import java.util.jar.Manifest;

/*
 * The agent's implementation, which the stub runs. It installs the shields
 * the index names, each from its jar next to the index and in a class
 * loader of its own, and takes out those it no longer names.
 *
 * Each installed shield sets shirudo.agent.<name>=<payload>; the whole
 * index applied sets shirudo.agent=<digest>, which tells shirudo that this
 * JVM runs what the target has loaded.
 */
public final class Agent {
	static final String PROPERTY = "shirudo.agent";
	static final String VERSION = "2";
	private static final String AFFECTS = "Shirudo-Shield-Affects";
	private static final int JAR_MAX = 64 << 20;

	final Instrumentation inst;
	final Object capability;
	final Reporter reporter;
	final Dispatcher dispatcher = new Dispatcher();
	private final Path dir;
	private final long started = StartTime.ofThisJvm();
	/* Name to installed shield, in the order they installed. */
	private final Map<String, Installed> installed = new LinkedHashMap<>();

	private static final class Installed {
		final String payload;
		final Shield shield;
		final ShieldContext ctx;

		Installed(String payload, Shield shield, ShieldContext ctx) {
			this.payload = payload;
			this.shield = shield;
			this.ctx = ctx;
		}
	}

	/*
	 * nonce is the JVM's, which the stub drew once: the first report binds
	 * it at the metrics-bridge upatch, and the implementations that follow
	 * report under the same one.
	 */
	public Agent(Instrumentation inst, Object capability, String dir, String nonce) {
		this.inst = inst;
		this.capability = capability;
		this.dir = Paths.get(dir);
		this.reporter = new Reporter(nonce);
		reporter.count("agent.enroll", 1);
		inst.addTransformer(dispatcher, true);
		System.err.println("shirudo agent: started from " + dir);
	}

	/*
	 * Brings the shields in line with the index. null when every shield
	 * the index names runs, or was skipped as not affecting the JVM's
	 * Java version; otherwise what failed, for the stub to throw
	 * where it must. A shield that fails to install leaves the others
	 * installed, and leaves shirudo.agent unset so the next attach tries
	 * it again. So does a shield whose transformer threw since it
	 * installed, which goes out here and is installed again.
	 *
	 * A held shield counts as applied in a JVM that ran before its load,
	 * which does not install it. One that is starting takes every shield.
	 */
	public synchronized String apply(boolean attached, String digest) throws Exception {
		Index index = Index.read(dir);
		List<String> failed = new ArrayList<>();
		String required = null;

		if (digest != null && !digest.equals(index.digest))
			System.err.println("shirudo agent: the index changed since the attach; applying the one there now");
		for (String name : new ArrayList<>(installed.keySet())) {
			Installed s = installed.get(name);
			String want = index.shields.get(name);

			if (want == null || !want.equals(s.payload) || s.ctx.transformFailure() != null)
				uninstall(name);
		}
		for (Map.Entry<String, String> e : index.shields.entrySet()) {
			if (installed.containsKey(e.getKey()))
				continue;
			if (attached && index.heldFrom(e.getKey(), started)) {
				System.err.println("shirudo agent: held back: " + e.getKey()
						   + ": this JVM started before its load");
				continue;
			}
			try {
				install(e.getKey(), e.getValue(), attached);
			} catch (Throwable t) {
				String why = e.getKey() + ": " + t;

				System.err.println("shirudo agent: not installed: " + why);
				failed.add(why);
				if (required == null && requiredShield(e.getKey()))
					required = why;
			}
		}
		if (failed.isEmpty())
			System.setProperty(PROPERTY, index.digest);
		/*
		 * After the digest: a transformer that throws once its shield is
		 * live clears the properties itself, and one that threw before
		 * shows here.
		 */
		for (Installed s : installed.values()) {
			Throwable t = s.ctx.transformFailure();

			if (t != null) {
				String why = s.ctx.name() + ": " + t.getMessage();

				System.clearProperty(PROPERTY + "." + s.ctx.name());
				failed.add(why);
				if (required == null && requiredShield(s.ctx.name()))
					required = why;
			}
		}
		if (failed.isEmpty())
			return null;
		System.clearProperty(PROPERTY);
		if (!attached)
			return required;
		return String.join("; ", failed);
	}

	/* Takes every shield out, last installed first, for the implementation that follows. */
	public synchronized void stop() {
		List<String> names = new ArrayList<>(installed.keySet());

		for (int i = names.size() - 1; i >= 0; i--)
			uninstall(names.get(i));
		inst.removeTransformer(dispatcher);
		System.clearProperty(PROPERTY);
	}

	private void install(String name, String payload, boolean attached) throws Exception {
		Map<String, byte[]> entries = new HashMap<>();
		Manifest manifest = readJar(name, entries);
		Attributes main = manifest.getMainAttributes();
		String version = main.getValue("Shirudo-Agent-Version");
		String type = main.getValue("Shirudo-Shield-Class");

		if (!VERSION.equals(version))
			throw new IllegalStateException("Shirudo-Agent-Version is " + version + ", not " + VERSION);
		if (type == null)
			throw new IllegalStateException("the manifest names no Shirudo-Shield-Class");
		if (!affected(name, main.getValue(AFFECTS)))
			return;

		/*
		 * The agent's loader as parent: a shield sees the API and java.*,
		 * never another shield's classes nor the application's.
		 */
		ClassLoader loader = new JarBytes.Loader(entries, Agent.class.getClassLoader());
		Shield shield = (Shield) Class.forName(type, true, loader).getConstructor().newInstance();
		ShieldContext ctx = new ShieldContext(this, name, attached);

		try {
			shield.install(ctx);
			ctx.checkTransforms();
		} catch (Throwable t) {
			takeDown(name, shield, ctx);
			throw t;
		}
		installed.put(name, new Installed(payload, shield, ctx));
		System.setProperty(PROPERTY + "." + name, payload);
		ctx.setLive(true);
	}

	private void uninstall(String name) {
		Installed s = installed.remove(name);

		System.clearProperty(PROPERTY + "." + name);
		if (s == null)
			return;
		s.ctx.setLive(false);
		takeDown(name, s.shield, s.ctx);
	}

	/* Every step runs, whatever the one before it threw. */
	private void takeDown(String name, Shield shield, ShieldContext ctx) {
		ctx.unbindHooks();
		try {
			shield.uninstall();
		} catch (Throwable t) {
			System.err.println("shirudo agent: " + name + ": uninstall failed: " + t);
		}
		try {
			ctx.restoreClasses();
		} catch (Throwable t) {
			System.err.println("shirudo agent: " + name + ": classes not restored: " + t);
		}
	}

	/*
	 * Whether the JVM is of a Java version the shield's
	 * Shirudo-Shield-Affects names; every one is without the line. A value
	 * or a java.version the agent cannot read counts as affected, since
	 * only a skip leaves a JVM unguarded.
	 */
	private static boolean affected(String name, String value) {
		if (value == null)
			return true;

		String javaVersion = System.getProperty("java.version");
		List<int[][]> ranges = Affects.parse(value);
		int[] version = Affects.version(javaVersion);

		if (ranges == null) {
			System.err.println("shirudo agent: " + name + ": Shirudo-Shield-Affects " + value
					   + " is no list of Java version ranges; installing the shield");
			return true;
		}
		if (version == null) {
			System.err.println("shirudo agent: " + name + ": java.version " + javaVersion
					   + " is no Java version; installing the shield");
			return true;
		}
		if (Affects.within(ranges, version))
			return true;
		System.err.println("shirudo agent: skipped: " + name + ": Java " + javaVersion
				   + " is outside its Shirudo-Shield-Affects " + value);
		return false;
	}

	private boolean requiredShield(String name) {
		try {
			Manifest m = readJar(name, new HashMap<String, byte[]>());

			return "true".equals(m.getMainAttributes().getValue("Shirudo-Shield-Required"));
		} catch (Exception e) {
			return false;
		}
	}

	/* The shield's jar read whole, so a jar replaced later changes nothing loaded from it. */
	private Manifest readJar(String name, Map<String, byte[]> entries) throws IOException {
		Path jar = dir.resolve(name + ".jar");

		if (Files.size(jar) > JAR_MAX)
			throw new IOException(jar + " is larger than " + JAR_MAX + " bytes");

		try (JarInputStream in = new JarInputStream(new ByteArrayInputStream(Files.readAllBytes(jar)))) {
			Manifest manifest = in.getManifest();

			if (manifest == null)
				throw new IOException(jar + " has no manifest");
			entries.putAll(JarBytes.entries(in));
			return manifest;
		}
	}
}
