// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.shirudo.agent;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/*
 * A jar read into memory, so that one replaced on disk changes nothing
 * loaded from it. The stub loads the implementation this way and the
 * implementation each shield, each with the copy of this class in its own
 * jar: an implementation never depends on the stub a JVM started with.
 */
public final class JarBytes {
	private JarBytes() {
	}

	/* The files left in the jar, by name. */
	public static Map<String, byte[]> entries(ZipInputStream in) throws IOException {
		Map<String, byte[]> entries = new HashMap<>();
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		byte[] chunk = new byte[8192];

		for (ZipEntry e = in.getNextEntry(); e != null; e = in.getNextEntry()) {
			int n;

			if (e.isDirectory())
				continue;
			buf.reset();
			while ((n = in.read(chunk)) > 0)
				buf.write(chunk, 0, n);
			entries.put(e.getName(), buf.toByteArray());
		}
		return entries;
	}

	/* The classes and resources of such a jar. */
	public static final class Loader extends ClassLoader {
		private final Map<String, byte[]> entries;

		public Loader(Map<String, byte[]> entries, ClassLoader parent) {
			super(parent);
			this.entries = entries;
		}

		@Override
		protected Class<?> findClass(String name) throws ClassNotFoundException {
			byte[] b = entries.get(name.replace('.', '/') + ".class");

			if (b == null)
				throw new ClassNotFoundException(name);
			return defineClass(name, b, 0, b.length);
		}

		@Override
		public InputStream getResourceAsStream(String name) {
			byte[] b = entries.get(name);

			return b != null ? new ByteArrayInputStream(b) : super.getResourceAsStream(name);
		}
	}
}
