package io.ohmyrasp.agent.core;

/** What happens to an operation. The order matters: a later action is the stronger one. */
public enum Action {
  ALLOW,
  /** The operation goes on and an event says why it was looked at. */
  RECORD,
  BLOCK
}
