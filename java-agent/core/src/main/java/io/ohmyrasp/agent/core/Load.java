package io.ohmyrasp.agent.core;

import java.util.List;

/**
 * Loads code, or an object that brings its own code, from a location.
 *
 * @param library whether it is a native library, which runs wherever it is
 * @param isSent whether somebody sent the code itself, and {@code from} is only the file where the program put it
 */
public record Load(String from, boolean library, boolean isSent) implements Operation {

  public Load(String from, boolean library) {
    this(from, library, false);
  }

  @Override
  public List<String> texts() {
    return List.of(from);
  }

  @Override
  public Choice whole() {
    return library || Address.isRemote(from) ? Choice.LOAD_CODE : null;
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    if (isSent) return part.covers(0, from.length()) ? Choice.RUN_SCRIPT : null;
    // A program unpacks its libraries into directories with names that it makes up.
    if (library) return part.author() != Author.UNKNOWN && Places.choosesFile(from, part) ? Choice.LOAD_CODE : null;
    if (!Address.isRemote(from) || !Address.choosesHost(from, part)) return null;
    // Whoever only says that it is this machine leaves it to the program what is loaded there.
    return Address.isInside(Address.host(from)) && !Address.isMoreThanHost(from, part) ? null : Choice.LOAD_CODE;
  }

  @Override
  public boolean mayBeDecidedBy(Request request) {
    return !showsAtAGlance() || request.glance(Glance.For.WORDS).mayName(Address.host(from));
  }

  @Override
  public boolean showsAtAGlance() {
    return !isSent && !library && Address.isRemote(from) && !Address.host(from).isEmpty();
  }

  @Override
  public boolean isKept() {
    return true;
  }

  @Override
  public boolean isKnownAttack() {
    return !library && KnownAttack.namesCallback(from);
  }
}
