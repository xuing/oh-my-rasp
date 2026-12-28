// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.pqctls.impl;

import java.lang.instrument.ClassFileTransformer;

/*
 * Prepends "provider = Redirect.x(protocol, provider)" to the two
 * SSLContext.getInstance overloads that take a provider, as a call
 * through the ShirudoHooks slot the installer bound Redirect.x to:
 * "ShirudoHooks.handle(slot).invokeExact(protocol, provider)". The method
 * bodies gain straight-line code at their start and nothing else. Once
 * the shield is uninstalled the slot passes the provider through.
 *
 * A JVM of release 24 or newer rewrites with its own Class-File API,
 * which reads every class file of that JVM, the releases after this
 * agent was built included. An older one rewrites with ASM, which reads
 * the class files of releases 8 to 23.
 */
abstract class PinRewriter implements ClassFileTransformer {
	static final String TARGET = "javax/net/ssl/SSLContext";
	static final String HOOKS = "com/shirudo/agent/hooks/v1/ShirudoHooks";
	static final String HANDLE_DESC = "(I)Ljava/lang/invoke/MethodHandle;";
	static final String MH = "java/lang/invoke/MethodHandle";
	static final String BY_NAME = "(Ljava/lang/String;Ljava/lang/String;)Ljavax/net/ssl/SSLContext;";
	static final String BY_OBJECT = "(Ljava/lang/String;Ljava/security/Provider;)Ljavax/net/ssl/SSLContext;";
	static final String NAME_DESC = "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;";
	static final String OBJECT_DESC = "(Ljava/lang/String;Ljava/security/Provider;)Ljava/security/Provider;";
	private static final int CLASS_FILE_API = 24;

	/* The slots of Redirect.name and Redirect.provider. */
	final int nameSlot;
	final int providerSlot;
	volatile int patched;
	volatile Throwable failure;

	PinRewriter(int nameSlot, int providerSlot) {
		this.nameSlot = nameSlot;
		this.providerSlot = providerSlot;
	}

	/* What rewrites SSLContext, for the line the agent logs. */
	abstract String with();

	/* "1.8" up to Java 8, "9", "24" and so on from Java 9. */
	static int feature() {
		String v = System.getProperty("java.specification.version");

		try {
			return Integer.parseInt(v.startsWith("1.") ? v.substring(2) : v);
		} catch (NumberFormatException e) {
			throw new IllegalStateException("java.specification.version is " + v, e);
		}
	}

	static PinRewriter forThisJvm(int nameSlot, int providerSlot) throws ReflectiveOperationException {
		if (feature() < CLASS_FILE_API)
			return new AsmPinRewriter(nameSlot, providerSlot);
		/* Compiled for release 24, so loaded only on a JVM that has the API. */
		return (PinRewriter) Class.forName("com.shirudo.pqctls.impl.ClassFilePinRewriter")
			.getDeclaredConstructor(int.class, int.class).newInstance(nameSlot, providerSlot);
	}
}
