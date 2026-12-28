// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.pqctls;

import com.shirudo.agent.api.v1.Context;
import com.shirudo.agent.api.v1.Shield;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.lang.reflect.InvocationTargetException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

/*
 * Makes the JVM's TLS use hybrid ML-KEM key exchange: registers
 * BouncyCastle's JSSE provider ahead of the JDK's, which then builds
 * the default SSLContext too, and redirects code that pins SunJSSE.
 *
 * This class is all the agent loads from the shield's jar. BouncyCastle,
 * ASM and the installer ride as nested jars that a private class loader
 * reads, whose parent is this class's loader: java.* and the shield API
 * are visible, the application's classes are not. The BouncyCastle jars
 * come out of the shield's jar at the JVM's first TLS use, not at its
 * start. See README.md.
 */
public final class PqcTls implements Shield {
	private static final String LIB = "/com/shirudo/pqctls/lib/";
	private static final String[] PRIVATE = { "impl.jar", "asm.jar" };
	private static final String[] BOUNCYCASTLE = { "bcprov.jar", "bcutil.jar", "bctls.jar" };

	private Shield installer;

	/* A URLClassLoader that takes the BouncyCastle jars once they are needed. */
	private static final class PrivateLoader extends URLClassLoader {
		PrivateLoader(URL[] urls, ClassLoader parent) {
			super(urls, parent);
		}

		void add(URL url) {
			addURL(url);
		}
	}

	private static File extract(Path dir, String name) throws IOException {
		Path out = dir.resolve(name);

		try (InputStream in = PqcTls.class.getResourceAsStream(LIB + name)) {
			if (in == null)
				throw new IllegalStateException(name + " is missing from the shield's jar");
			Files.copy(in, out, StandardCopyOption.REPLACE_EXISTING);
		}
		out.toFile().deleteOnExit();
		return out.toFile();
	}

	@Override
	public void install(Context ctx) throws Exception {
		Path dir = Files.createTempDirectory("shirudo-pqctls");
		URL[] urls = new URL[PRIVATE.length];

		dir.toFile().deleteOnExit();
		for (int i = 0; i < PRIVATE.length; i++)
			urls[i] = extract(dir, PRIVATE[i]).toURI().toURL();

		PrivateLoader loader = new PrivateLoader(urls, PqcTls.class.getClassLoader());
		/* An inner class, not a lambda, which would start the lambda machinery at every start. */
		Runnable fetch = new Runnable() {
			@Override
			public void run() {
				try {
					for (String name : BOUNCYCASTLE)
						loader.add(extract(dir, name).toURI().toURL());
				} catch (IOException e) {
					throw new UncheckedIOException(e);
				}
			}
		};

		try {
			installer = (Shield) Class.forName("com.shirudo.pqctls.impl.Installer", true, loader)
				.getConstructor(Runnable.class).newInstance(fetch);
		} catch (InvocationTargetException e) {
			Throwable cause = e.getCause();

			if (cause instanceof Exception)
				throw (Exception) cause;
			throw e;
		}
		installer.install(ctx);
	}

	@Override
	public void uninstall() throws Exception {
		if (installer != null)
			installer.uninstall();
	}
}
