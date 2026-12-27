// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.shirudo.agent.impl;

import com.shirudo.agent.api.v1.Metrics;
import java.io.File;

/*
 * A report is a stat() of a path that never exists, which the
 * metrics-bridge upatch reads as the kernel resolves it. The first report
 * of the JVM binds the nonce in it; the bridge refuses one with another.
 */
final class Reporter implements Metrics {
	private static final String PREFIX = "/.shirudo-m/v2/";

	private final String nonce;

	Reporter(String nonce) {
		this.nonce = nonce;
	}

	@Override
	public void count(String name, long n) {
		report('c', name, n);
	}

	@Override
	public void gauge(String name, long n) {
		report('g', name, n);
	}

	private void report(char kind, String name, long n) {
		try {
			new File(PREFIX + kind + "/" + nonce + "/" + name + "/" + n).exists();
		} catch (RuntimeException e) {
			/* A report is never worth failing the application for. */
		}
	}
}
