// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.shirudo.agent.api.v1;

/*
 * What a shield jar's Shirudo-Shield-Class implements. The agent makes one
 * with its public constructor that takes no arguments, in a class loader of
 * the shield's own, and calls install() once.
 *
 * What install() set up through the Context the agent takes down itself
 * on uninstall: the hooks go back to their fallbacks, the transformers go,
 * and the classes they changed are retransformed back. uninstall() then
 * undoes the rest, what the shield did outside the Context: a provider it
 * registered, a thread it started, a transformer it added to the
 * Instrumentation itself.
 *
 * An install() that throws is taken down the same way, uninstall()
 * included, to undo what it did before it threw: uninstall() must work
 * wherever install() stopped.
 */
public interface Shield {
	void install(Context ctx) throws Exception;

	void uninstall() throws Exception;
}
