package io.ohmyrasp.agent.core;

/** Who wrote a part of an operation. */
public enum Author {
  /** The program: the text is in its code or its configuration. */
  PROGRAM,
  /** Someone outside: the text is in the request being served. */
  OUTSIDE,
  /** Content that is being interpreted or rebuilt right now, such as a script or an object stream. Its origin is unknown. */
  CONTENT,
  /** Nobody we can name. */
  UNKNOWN
}
