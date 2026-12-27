// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.pqctls.impl;

import java.security.Provider;
import java.security.Security;

/*
 * Called from the body of javax.net.ssl.SSLContext.getInstance(String,
 * String) and getInstance(String, Provider), through the ShirudoHooks
 * slots the installer binds them to: java.base code sees no class of
 * this loader. An application that pins SunJSSE by name or by object gets
 * the BCJSSE provider the shield registered instead, when that provider
 * implements the protocol asked for. Every other provider is left alone.
 */
public final class Redirect {
	private static final String SUN = "SunJSSE";
	private static final String BC = "BCJSSE";

	private Redirect() {
	}

	private static Provider replacement(String protocol, String name) {
		if (!SUN.equals(name) || protocol == null)
			return null;

		Provider bc = Security.getProvider(BC);

		if (bc == null || bc.getService("SSLContext", protocol) == null)
			return null;
		return bc;
	}

	public static String name(String protocol, String provider) {
		if (replacement(protocol, provider) == null)
			return provider;
		Metrics.count("pqctls.pin_rewrites", 1);
		return BC;
	}

	public static Provider provider(String protocol, Provider provider) {
		if (provider == null)
			return null;

		Provider bc = replacement(protocol, provider.getName());

		if (bc == null)
			return provider;
		Metrics.count("pqctls.pin_rewrites", 1);
		return bc;
	}
}
