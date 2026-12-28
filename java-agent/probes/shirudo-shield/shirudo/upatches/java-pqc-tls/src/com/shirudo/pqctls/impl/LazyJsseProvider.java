// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.pqctls.impl;

import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.ProviderException;
import java.util.Arrays;
import java.util.Collections;

/*
 * Stands in for BCJSSE until the JVM first asks for an SSLContext or a
 * key or trust manager factory, so a JVM that never uses TLS does not
 * load BouncyCastle, about 250 ms and 8 MB of jars at every start. It
 * offers the algorithms and aliases BCJSSE offers, and its first
 * instance loads BouncyCastle and hands out BCJSSE's.
 *
 * BCJSSE asks a key manager for a TLS 1.3 key by names such as
 * "EC/secp256r1". The key managers of SunJSSE do not know them and find
 * no EC key, and SunX509 is the algorithm the JDK names by default: the
 * stand-in gives its names, and NewSunX509's, to BCJSSE's key manager.
 *
 * A failure to load BouncyCastle, a NamedGroupInfo that strict mode did
 * not rewrite, or an algorithm BCJSSE lacks throws a ProviderException,
 * never a NoSuchAlgorithmException: on the latter the JDK would go on to
 * the next provider, SunJSSE, and the JVM would use a classical key
 * exchange without saying so.
 */
final class LazyJsseProvider extends Provider {
	static final String NAME = "BCJSSE";
	private static final long serialVersionUID = 1L;
	private static final String SPI = "org.bouncycastle.jsse.provider.";

	private final transient Runnable fetch;
	private final transient GroupFilter filter;
	private final transient Object lock = new Object();
	private transient Provider real;
	private transient RuntimeException failure;
	private transient volatile boolean madeDefault;

	private final class Lazy extends Provider.Service {
		Lazy(String type, String algorithm, String spi, String... aliases) {
			super(LazyJsseProvider.this, type, algorithm, SPI + spi,
			      aliases.length == 0 ? Collections.<String>emptyList() : Arrays.asList(aliases), null);
		}

		@Override
		public Object newInstance(Object param) {
			Provider.Service s = real().getService(getType(), getAlgorithm());

			if (s == null)
				throw new ProviderException(NAME + " has no " + getType() + " " + getAlgorithm());
			try {
				Object instance = s.newInstance(param);

				if (getType().equals("SSLContext"))
					Metrics.count("pqctls.sslcontexts", 1);
				if (getAlgorithm().equals("Default"))
					madeDefault = true;
				return instance;
			} catch (NoSuchAlgorithmException e) {
				throw new ProviderException(NAME + " cannot make a " + getType() + " " + getAlgorithm(), e);
			}
		}
	}

	/* fetch puts BouncyCastle on this class's loader; filter is strict mode's, or null. */
	@SuppressWarnings("deprecation")
	LazyJsseProvider(Runnable fetch, GroupFilter filter) {
		super(NAME, 1.0, "BouncyCastle JSSE, loaded by java-pqc-tls at the first TLS use");
		this.fetch = fetch;
		this.filter = filter;
		putService(new Lazy("SSLContext", "TLS", "SSLContext.TLS", "SSL"));
		putService(new Lazy("SSLContext", "TLSv1", "SSLContext.TLSv1", "SSLv3"));
		putService(new Lazy("SSLContext", "TLSv1.1", "SSLContext.TLSv1_1"));
		putService(new Lazy("SSLContext", "TLSv1.2", "SSLContext.TLSv1_2"));
		putService(new Lazy("SSLContext", "TLSv1.3", "SSLContext.TLSv1_3"));
		putService(new Lazy("SSLContext", "Default", "SSLContext.Default"));
		putService(new Lazy("KeyManagerFactory", "X.509", "KeyManagerFactory", "X509", "PKIX", "SunX509",
				    "NewSunX509"));
		putService(new Lazy("TrustManagerFactory", "PKIX", "TrustManagerFactory", "X.509", "X509"));
	}

	/*
	 * Provider is a Hashtable, and so Cloneable. A copy would share the
	 * lock and load BouncyCastle a second time: refuse it.
	 */
	@Override
	public synchronized Object clone() {
		throw new UnsupportedOperationException(NAME + " stand-in cannot be cloned");
	}

	/* Whether the JVM's default SSLContext may be one of BCJSSE's. */
	boolean madeDefault() {
		return madeDefault;
	}

	/* Loads BouncyCastle once; a failure stays the answer for the JVM's life. */
	Provider real() {
		synchronized (lock) {
			if (real != null)
				return real;
			if (failure != null)
				throw failure;
			try {
				fetch.run();
				if (filter != null)
					filter.check(getClass().getClassLoader());
				real = (Provider) Class.forName("com.shirudo.pqctls.impl.BcJsse", true,
								getClass().getClassLoader())
					.getMethod("provider").invoke(null);
				Metrics.count("pqctls.bc_loaded", 1);
				return real;
			} catch (Throwable t) {
				failure = new ProviderException("java-pqc-tls cannot load BouncyCastle", t);
				Metrics.count("pqctls.bc_load_failed", 1);
				throw failure;
			}
		}
	}
}
