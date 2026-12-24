package io.ohmyrasp.core;

import static io.ohmyrasp.core.Action.ALLOW;
import static io.ohmyrasp.core.Action.BLOCK;
import static io.ohmyrasp.core.Action.RECORD;

/**
 * What a part of an operation can decide, and what we do depending on who wrote that part.
 *
 * <p>This table is the policy. A program may decide everything about its own operations. Data may fill in values, and
 * nothing else. The last two columns differ by what is lost: running code or changing files cannot be undone, so
 * content of unknown origin may not do it; reading and asking are recorded.
 */
public enum Choice {
  //               PROGRAM OUTSIDE CONTENT UNKNOWN
  START_PROGRAM   (ALLOW,  BLOCK,  BLOCK,  RECORD, "which program starts"),
  COMMAND_GRAMMAR (ALLOW,  BLOCK,  BLOCK,  RECORD, "the grammar of a command, or an option that runs code"),
  LOAD_CODE       (ALLOW,  BLOCK,  BLOCK,  RECORD, "where code is loaded from"),
  WRITE_RUNNABLE  (ALLOW,  BLOCK,  BLOCK,  RECORD, "a file that this server will run"),
  WRITE_ELSEWHERE (ALLOW,  BLOCK,  BLOCK,  RECORD, "a change outside the directory the program chose"),
  CHANGE_SETTINGS (ALLOW,  BLOCK,  BLOCK,  RECORD, "a setting of the framework itself"),
  WRITE_CODE      (ALLOW,  BLOCK,  RECORD, ALLOW,  "what a piece of code does"),
  QUERY_GRAMMAR   (ALLOW,  BLOCK,  RECORD, ALLOW,  "the grammar of a query"),
  READ_ELSEWHERE  (ALLOW,  BLOCK,  RECORD, ALLOW,  "a read outside the directory the program chose"),
  CONNECT_INSIDE  (ALLOW,  BLOCK,  RECORD, ALLOW,  "a connection to this machine or its private network, or another protocol"),
  CREATE_TYPE     (ALLOW,  BLOCK,  RECORD, ALLOW,  "a type that the interface does not accept");

  private final Action program;
  private final Action outside;
  private final Action content;
  private final Action unknown;
  /** What was decided, as the end of "the request decided ...". */
  public final String meaning;

  Choice(Action program, Action outside, Action content, Action unknown, String meaning) {
    this.program = program;
    this.outside = outside;
    this.content = content;
    this.unknown = unknown;
    this.meaning = meaning;
  }

  public Action when(Author author) {
    return switch (author) {
      case PROGRAM -> program;
      case OUTSIDE -> outside;
      case CONTENT -> content;
      case UNKNOWN -> unknown;
    };
  }
}
