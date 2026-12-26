package io.ohmyrasp.agent.core;

/**
 * What a part of an operation can decide.
 *
 * <p>This list is the policy. A program may decide everything about its own operations. A request may fill in values and
 * decide nothing in this list. Content that is being interpreted, such as a template or a stream of objects, may decide
 * how it reads and asks, because that is what documents do, but nothing that runs code or changes the machine.
 */
public enum Choice {
  START_PROGRAM(Data.GRAVE, "which program starts"),
  COMMAND_GRAMMAR(Data.GRAVE, "the grammar of a command, or an option that runs code"),
  RUN_SCRIPT(Data.MAY_NOT, "a whole script that runs"),
  LOAD_CODE(Data.GRAVE, "where code is loaded from"),
  CREATE_TYPE(Data.GRAVE, "a type that is only useful for an attack"),
  WRITE_RUNNABLE(Data.GRAVE, "a file that this server will run"),
  DEPLOY(Data.GRAVE, "an application that this server will run"),
  WRITE_ELSEWHERE(Data.MAY_NOT, "a change outside the directory the program chose"),
  CHANGE_SETTINGS(Data.GRAVE, "a setting of the framework itself"),
  READ_PRIVATE(Data.GRAVE, "a file that belongs to the operating system or keeps secrets"),
  READ_MEMORY(Data.MAY_NOT, "that all the program remembers is written down, its passwords too"),
  READ_ELSEWHERE(Data.MAY, "a read outside the directory the program chose"),
  CONNECT_INSIDE(Data.MAY, "a connection to this machine, to what its hoster keeps for it, or over another protocol"),
  CONNECT_PRIVATE(Data.MAY, "a connection into the private network, where the client cannot go itself"),
  WRITE_CODE(Data.MAY, "what a piece of code does"),
  QUERY_GRAMMAR(Data.MAY, "the grammar of a query"),
  MISLEAD_CHECK(Data.MAY, "a page other than the one that a login takes it for"),
  PAGE_GRAMMAR(Data.MAY, "what a browser runs in a page"),
  /** Refused whoever decided it. */
  KNOWN_ATTACK(Data.MAY_NOT, "something that only attackers do");

  /** Whether data may decide it that is being interpreted, such as a template or a stream of objects. */
  private enum Data {
    /** Yes. Documents say what they read and ask, because that is what they are for. */
    MAY,
    /** No. Where nobody can tell who wrote it, it often is a setting in a database. */
    MAY_NOT,
    /** No, and a program has it in its code or in its configuration. When nobody can tell who wrote it, that is worth a look. */
    GRAVE
  }

  private final Data data;
  /** What was decided, as the end of "the request decided ...". */
  public final String meaning;

  Choice(Data data, String meaning) {
    this.data = data;
    this.meaning = meaning;
  }

  /** What we do when {@code author} decided this. */
  public Action when(Author author) {
    return switch (author) {
      case OUTSIDE -> Action.BLOCK;
      case CONTENT -> data == Data.MAY ? Action.ALLOW : Action.BLOCK;
      case UNKNOWN -> data == Data.GRAVE ? Action.RECORD : Action.ALLOW;
      case PROGRAM -> Action.ALLOW;
    };
  }
}
