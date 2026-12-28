// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.shirudo.agent.api.v1;

/*
 * Reports to the metrics-bridge upatch, under the nonce the agent drew for
 * this JVM. A name is 1 to 47 characters of a-z, 0-9, _ and ., and n is 0
 * to 18 decimal digits; the bridge counts only names it allows. A report
 * costs one stat() and never throws: a JVM on a node without the upatch
 * gets ENOENT and nothing else happens.
 */
public interface Metrics {
	/* Adds n to the counter name. */
	void count(String name, long n);

	/* Sets the gauge name to n. */
	void gauge(String name, long n);
}
