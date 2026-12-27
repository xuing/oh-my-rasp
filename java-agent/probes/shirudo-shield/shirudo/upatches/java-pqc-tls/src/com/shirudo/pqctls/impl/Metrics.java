// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.pqctls.impl;

/*
 * Where the shield's classes report, without each holding the Context:
 * the reporter java-agent gives the shield as it installs, which sends
 * each report to the metrics-bridge upatch under the agent's nonce for
 * this JVM. Before the install, nothing is reported.
 */
final class Metrics {
	private static volatile com.shirudo.agent.api.v1.Metrics sink;

	private Metrics() {
	}

	static void use(com.shirudo.agent.api.v1.Metrics reporter) {
		sink = reporter;
	}

	static void count(String name, long n) {
		com.shirudo.agent.api.v1.Metrics s = sink;

		if (s != null)
			s.count(name, n);
	}

	static void gauge(String name, long n) {
		com.shirudo.agent.api.v1.Metrics s = sink;

		if (s != null)
			s.gauge(name, n);
	}
}
