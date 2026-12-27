// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.pqctls.impl;

import java.security.Provider;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;

/*
 * The one class of the agent that names BouncyCastle. LazyJsseProvider
 * loads it by name once BouncyCastle is on the private class loader: a
 * class that named it earlier would make the verifier look for it at
 * the JVM's start.
 */
final class BcJsse {
	private BcJsse() {
	}

	/* BC itself stays unregistered: only BCJSSE uses it, by object. */
	public static Provider provider() {
		return new BouncyCastleJsseProvider(false, new BouncyCastleProvider());
	}
}
