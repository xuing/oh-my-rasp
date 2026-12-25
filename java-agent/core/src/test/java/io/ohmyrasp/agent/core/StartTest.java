package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.start;

import org.junit.jupiter.api.Test;

/** What people send to a program that starts others. */
class StartTest {

  /** The program meant a word for its own command, and took two. A person who may hand in a script did not do it here. */
  @Test
  void whoeverBringsTheOptionBringsNoScript() {
    start("cmd", "/C", "id").sends("form name", "/C id").byUser().isBlocked(Choice.COMMAND_GRAMMAR);
    start("bash", "-c", "id").sends("form name", "-c id").byUser().isBlocked(Choice.COMMAND_GRAMMAR);
    start("bash", "-c", "id").sends("form script", "id").byUser().isRecorded(Choice.RUN_SCRIPT);
  }
}
