// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.shirudo.agent;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.instrument.Instrumentation;
import java.lang.reflect.InvocationTargetException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Map;
import java.util.jar.JarFile;
import java.util.zip.ZipInputStream;

/*
 * The Premain-Class and Agent-Class of the shirudo Java agent. A JVM keeps
 * the first copy of a class on its system class path, so this one never
 * changes: what the agent does lives in the implementation, which this
 * loads from the agent jar as it is on disk, into a class loader of its
 * own, and loads again when an attach finds the jar replaced.
 *
 * shirudo hands the options "2:shirudo.agent=<digest>", the SHA-256 of
 * the index of shields next to the jar. The implementation installs what
 * the index names and sets that property once it has.
 *
 * The stub also watches the file apply next to the jar, where shirudo
 * writes the index's digest in place of an attach, and runs again with
 * each digest it finds there: a JVM started with the agent takes a new
 * index without an attach, which a JVM may refuse. The same watch takes
 * every shield out once the index is gone, which is how a JVM learns that
 * java-agent was unloaded: shirudo can tell it nothing after that.
 */
public final class Stub {
	private static final String PREFIX = "2:shirudo.agent=";
	private static final String DIGEST = "[0-9a-f]{64}";
	private static final String HOOKS = "com.shirudo.agent.hooks.v1.ShirudoHooks";
	private static final String IMPL = "com.shirudo.agent.impl.Agent";
	private static final String HOOKS_JAR = "hooks.jar";
	private static final String APPLY = "apply";
	private static final String INDEX = "index";
	/* The digest in apply that the watch has run with, "none" while there is no file. */
	private static final String WATCH_PROPERTY = "shirudo.watch";
	private static final long WATCH_PERIOD_MS = 1000;
	private static final int APPLY_MAX = 128;
	private static final int JAR_MAX = 64 << 20;

	private static Object capability;
	private static Object impl;
	private static byte[] implDigest;
	private static String nonce;
	private static Thread watch;

	private Stub() {
	}

	/* An exception from premain ends the JVM: only a shield that asks for that gets it. */
	public static void premain(String options, Instrumentation inst) throws Exception {
		try {
			run(options, inst, false);
		} catch (RequiredShieldFailed e) {
			throw e;
		} catch (Throwable e) {
			System.err.println("shirudo agent: not started: " + e);
		}
	}

	/* An exception from agentmain is the answer to whoever asked for the attach. */
	public static void agentmain(String options, Instrumentation inst) throws Exception {
		run(options, inst, true);
	}

	/* A shield whose manifest says the JVM must not run without it failed in premain. */
	static final class RequiredShieldFailed extends Exception {
		private static final long serialVersionUID = 1L;

		RequiredShieldFailed(String message) {
			super(message);
		}
	}

	private static synchronized void run(String options, Instrumentation inst, boolean attached)
		throws Exception {
		String digest = digestOf(options);
		File jar = selfJar();
		byte[] bytes = read(jar);
		byte[] jarDigest = MessageDigest.getInstance("SHA-256").digest(bytes);
		Map<String, byte[]> entries = unzip(bytes);

		if (capability == null)
			capability = claimHooks(inst, entries);
		if (nonce == null)
			nonce = drawNonce();
		if (impl == null || !Arrays.equals(jarDigest, implDigest)) {
			stopImpl();
			impl = startImpl(inst, entries, jar);
			implDigest = jarDigest;
		}
		if (watch == null || !watch.isAlive())
			watch = startWatch(inst, jar.getParentFile().toPath());

		String failed = (String) call("apply", new Class<?>[] { boolean.class, String.class },
					      attached, digest);

		if (failed != null) {
			if (!attached)
				throw new RequiredShieldFailed(failed);
			throw new IllegalStateException(failed);
		}
	}

	/* The index digest in the options, or null for a -javaagent written by hand. */
	private static String digestOf(String options) {
		if (options == null || options.isEmpty())
			return null;
		if (!options.startsWith(PREFIX) || !options.substring(PREFIX.length()).matches(DIGEST))
			throw new IllegalArgumentException("options are not of Shirudo-Agent-Version 2: " + options);
		return options.substring(PREFIX.length());
	}

	private static File selfJar() throws Exception {
		return new File(Stub.class.getProtectionDomain().getCodeSource().getLocation().toURI());
	}

	private static byte[] read(File file) throws IOException {
		long len = file.length();

		if (len > JAR_MAX)
			throw new IOException(file + " is larger than " + JAR_MAX + " bytes");
		return Files.readAllBytes(file.toPath());
	}

	private static Map<String, byte[]> unzip(byte[] jar) throws IOException {
		try (ZipInputStream in = new ZipInputStream(new ByteArrayInputStream(jar))) {
			return JarBytes.entries(in);
		}
	}

	/*
	 * Puts ShirudoHooks on the bootstrap class path, the first time in this
	 * JVM, and claims its capability. The bootstrap loader takes a jar
	 * file: a private directory of the JVM's user holds it until the class
	 * is loaded, and the loader keeps the file open after.
	 */
	private static Object claimHooks(Instrumentation inst, Map<String, byte[]> entries) throws Exception {
		if (!hooksLoaded()) {
			byte[] hooks = entries.get(HOOKS_JAR);

			if (hooks == null)
				throw new IOException("the agent jar has no " + HOOKS_JAR);

			Path dir = Files.createTempDirectory("shirudo-agent");
			Path file = dir.resolve(HOOKS_JAR);

			try {
				Files.write(file, hooks);
				try (JarFile jar = new JarFile(file.toFile())) {
					inst.appendToBootstrapClassLoaderSearch(jar);
				}
				Class.forName(HOOKS, true, null);
			} finally {
				Files.deleteIfExists(file);
				Files.deleteIfExists(dir);
			}
		}

		Object cap = Class.forName(HOOKS, true, null).getMethod("claim").invoke(null);

		if (cap == null)
			throw new IllegalStateException("another agent holds the ShirudoHooks capability");
		return cap;
	}

	private static boolean hooksLoaded() {
		try {
			Class.forName(HOOKS, false, null);
			return true;
		} catch (ClassNotFoundException e) {
			return false;
		}
	}

	/* 16 random bytes in lowercase hex, what the metrics-bridge upatch takes. */
	private static String drawNonce() {
		byte[] b = new byte[16];
		StringBuilder hex = new StringBuilder(32);

		new SecureRandom().nextBytes(b);
		for (byte x : b)
			hex.append(Character.forDigit((x >> 4) & 0xf, 16)).append(Character.forDigit(x & 0xf, 16));
		return hex.toString();
	}

	/*
	 * The digest in apply when the watch starts counts as run with: the run
	 * that starts the watch reads the index after it, and shirudo writes
	 * the index before the digest.
	 */
	private static Thread startWatch(Instrumentation inst, Path dir) {
		Path file = dir.resolve(APPLY);
		String seen = applyDigest(file);
		Thread t = new Thread(new Watch(inst, file, dir.resolve(INDEX), seen), "shirudo-agent-watch");

		System.setProperty(WATCH_PROPERTY, seen != null ? seen : "none");
		t.setDaemon(true);
		t.start();
		return t;
	}

	/* What apply holds, or null when it is not there or is larger than a digest. */
	private static String applyDigest(Path file) {
		byte[] buf = new byte[APPLY_MAX + 1];
		int len = 0, n;

		try (InputStream in = Files.newInputStream(file)) {
			while (len < buf.length && (n = in.read(buf, len, buf.length - len)) > 0)
				len += n;
		} catch (IOException e) {
			return null;
		}
		if (len > APPLY_MAX)
			return null;
		return new String(buf, 0, len, StandardCharsets.US_ASCII).trim();
	}

	/*
	 * Runs the agent with each digest apply holds next, as an attach with
	 * that digest would. A failure is printed and waits for the digest
	 * after it: a shield that failed stays out until then.
	 *
	 * shirudo keeps the index while java-agent is loaded and removes it,
	 * before apply, with the unload. Without an index the watch stops the
	 * implementation, which takes its shields out, and forgets the digest
	 * it ran with: java-agent loaded again may bring the same one.
	 */
	static final class Watch implements Runnable {
		private final Instrumentation inst;
		private final Path file;
		private final Path index;
		private String seen;

		Watch(Instrumentation inst, Path file, Path index, String seen) {
			this.inst = inst;
			this.file = file;
			this.index = index;
			this.seen = seen;
		}

		@Override
		public void run() {
			for (;;) {
				try {
					Thread.sleep(WATCH_PERIOD_MS);
				} catch (InterruptedException e) {
					continue;
				}

				/* Not on an error: only an index known to be gone. */
				if (Files.notExists(index)) {
					if (unloaded()) {
						seen = null;
						System.setProperty(WATCH_PROPERTY, "none");
					}
					continue;
				}

				String digest = applyDigest(file);

				if (digest == null || digest.equals(seen))
					continue;
				seen = digest;
				if (!digest.matches(DIGEST))
					System.err.println("shirudo agent: " + file + " holds no index digest");
				else
					apply(digest);
				System.setProperty(WATCH_PROPERTY, digest);
			}
		}

		private void apply(String digest) {
			try {
				Stub.run(PREFIX + digest, inst, true);
			} catch (Throwable t) {
				System.err.println("shirudo agent: index " + digest + " not applied: " + t);
			}
		}
	}

	/* The platform loader as parent: java.* is visible, the application's classes are not. */
	private static Object startImpl(Instrumentation inst, Map<String, byte[]> entries, File jar)
		throws Exception {
		ClassLoader loader = new JarBytes.Loader(entries, ClassLoader.getSystemClassLoader().getParent());

		return Class.forName(IMPL, true, loader)
			.getConstructor(Instrumentation.class, Object.class, String.class, String.class)
			.newInstance(inst, capability, jar.getParent(), nonce);
	}

	/* The implementation running takes its shields out before the next one starts. */
	/* Whether an implementation ran, which is stopped. */
	private static synchronized boolean unloaded() {
		if (impl == null)
			return false;
		System.err.println("shirudo agent: java-agent is unloaded; taking the shields out");
		try {
			stopImpl();
		} catch (Throwable t) {
			System.err.println("shirudo agent: not stopped: " + t);
		}
		return true;
	}

	private static void stopImpl() throws Exception {
		if (impl == null)
			return;
		try {
			call("stop", new Class<?>[0]);
		} finally {
			impl = null;
			implDigest = null;
		}
	}

	private static Object call(String method, Class<?>[] types, Object... args) throws Exception {
		try {
			return impl.getClass().getMethod(method, types).invoke(impl, args);
		} catch (InvocationTargetException e) {
			Throwable cause = e.getCause();

			if (cause instanceof Exception)
				throw (Exception) cause;
			throw e;
		}
	}
}
