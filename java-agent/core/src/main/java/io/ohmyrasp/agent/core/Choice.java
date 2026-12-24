package io.ohmyrasp.agent.core;

/**
 * What a part of an operation can decide.
 *
 * <p>This list is the policy. A program may decide everything about its own operations. A request may fill in values and
 * decide nothing in this list. Content that is being interpreted, such as a template or a stream of objects, may decide
 * how it reads and asks, because that is what documents do, but nothing that runs code or changes the machine.
 */
public enum Choice {
  START_PROGRAM(Content.MAY_NOT, "which program starts"),
  COMMAND_GRAMMAR(Content.MAY_NOT, "the grammar of a command, or an option that runs code"),
  RUN_SCRIPT(Content.MAY_NOT, "a whole script that runs"),
  LOAD_CODE(Content.MAY_NOT, "where code is loaded from"),
  CREATE_TYPE(Content.MAY_NOT, "a type that is only useful for an attack"),
  WRITE_RUNNABLE(Content.MAY_NOT, "a file that this server will run"),
  DEPLOY(Content.MAY_NOT, "an application that this server will run"),
  WRITE_ELSEWHERE(Content.MAY_NOT, "a change outside the directory the program chose"),
  CHANGE_SETTINGS(Content.MAY_NOT, "a setting of the framework itself"),
  READ_PRIVATE(Content.MAY_NOT, "a file that belongs to the operating system or keeps secrets"),
  READ_ELSEWHERE(Content.MAY, "a read outside the directory the program chose"),
  CONNECT_INSIDE(Content.MAY, "a connection to this machine, to what its hoster keeps for it, or over another protocol"),
  CONNECT_PRIVATE(Content.MAY, "a connection into the private network, where the client cannot go itself"),
  WRITE_CODE(Content.MAY, "what a piece of code does"),
  QUERY_GRAMMAR(Content.MAY, "the grammar of a query"),
  MISLEAD_CHECK(Content.MAY, "a page other than the one that a login takes it for"),
  /** Refused whoever decided it. */
  KNOWN_ATTACK(Content.MAY_NOT, "something that only attackers do");

  private enum Content { MAY, MAY_NOT }

  private final Content content;
  /** What was decided, as the end of "the request decided ...". */
  public final String meaning;

  Choice(Content content, String meaning) {
    this.content = content;
    this.meaning = meaning;
  }

  /** What we do when {@code author} decided this. About an author we cannot name we have nothing to say. */
  public Action when(Author author) {
    return switch (author) {
      case OUTSIDE -> Action.BLOCK;
      case CONTENT -> content == Content.MAY_NOT ? Action.BLOCK : Action.ALLOW;
      case PROGRAM, UNKNOWN -> Action.ALLOW;
    };
  }
}
