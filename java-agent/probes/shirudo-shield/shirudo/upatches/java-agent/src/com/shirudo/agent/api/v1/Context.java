// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.shirudo.agent.api.v1;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.lang.invoke.MethodHandle;

/* What the agent gives a shield while it installs and runs it. */
public interface Context {
	/* The shield's upatch name. */
	String name();

	/* Whether the JVM ran before the agent got to it: an attach, not a start. */
	boolean attached();

	/*
	 * The JVM's Instrumentation, for what the Context does not cover: a
	 * module to open, a transformer for classes the shield cannot name. A
	 * shield takes back in uninstall() what it does with it.
	 */
	Instrumentation instrumentation();

	/*
	 * The ShirudoHooks slot for key, which the agent prefixes with the
	 * shield's name, with impl in it until the shield is uninstalled and
	 * fallback after. Both must be of the same type, the type rewritten
	 * code calls invokeExact() with. A slot that code rewritten earlier
	 * names stays the same across installs.
	 */
	int hook(String key, MethodHandle impl, MethodHandle fallback);

	/*
	 * Has t transform the class of internal name className ("java/util/
	 * Base64$Decoder") when it loads or is retransformed. t sees no other
	 * class. Classes loaded already need retransform().
	 */
	void transform(String className, ClassFileTransformer t);

	/*
	 * Retransforms the classes given, through every shield that names them.
	 * Throws once a transformer of this shield has thrown, on these classes
	 * or before: the class it threw on runs without the shield's change,
	 * and the agent counts the shield as failed.
	 */
	void retransform(Class<?>... classes) throws Exception;

	/*
	 * Where the shield reports its metrics. The reporter stays valid after
	 * uninstall(), so code that still runs then needs no check.
	 */
	Metrics metrics();
}
