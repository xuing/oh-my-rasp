package io.ohmyrasp.agent.rules.general;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Test;

final class BuildActivityTest {
  private static final List<String> JGIT =
      Arrays.asList("org.eclipse.jgit.util.FS", "org.eclipse.jgit.util.SystemReader");
  private static final List<String> GRADLE =
      Arrays.asList("org.codehaus.groovy.runtime.ProcessGroovyMethods", "org.gradle.internal.classpath.Instrumented");

  @Test
  void queryAndCallerMustMatchEachOther() {
    List<String> version = Arrays.asList("/usr/bin/git", "--version");
    List<String> config = Arrays.asList("/usr/bin/git", "config", "--system", "--show-origin", "--list", "-z");
    List<String> branch = Arrays.asList("git", "branch", "--show-current");
    List<String> directory = Arrays.asList("git", "-C", "/workspace/reports", "rev-parse", "--git-common-dir");
    for (List<String> argv : Arrays.asList(version, config, branch, directory)) {
      boolean jgit = argv == version || argv == config;
      assertTrue(BuildActivity.gitMetadata(argv, jgit ? JGIT : GRADLE));
      assertFalse(BuildActivity.gitMetadata(argv, jgit ? GRADLE : JGIT));
      assertFalse(BuildActivity.gitMetadata(argv, Collections.<String>emptyList()));
      assertFalse(BuildActivity.gitMetadata(argv, Collections.singletonList(jgit ? JGIT.get(0) : GRADLE.get(0))));
    }
  }

  @Test
  void doesNotInferCommandBoundariesOrTrustOtherOptions() {
    for (List<String> argv : Arrays.asList(
        Arrays.asList("/other/git", "--version"), Arrays.asList("git", "--version", "extra"),
        Arrays.asList("git", "branch --show-current"), Arrays.asList("git", "branch", "--list"),
        Arrays.asList("git", "-C", "../outside", "rev-parse", "--git-common-dir"),
        Arrays.asList("git", "-C", "/a/../b", "rev-parse", "--git-common-dir"))) {
      assertFalse(BuildActivity.gitMetadata(argv, GRADLE));
      assertFalse(BuildActivity.gitMetadata(argv, JGIT));
    }
  }
}
