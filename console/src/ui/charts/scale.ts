/**
 * Clean axis ticks from zero: steps of 1, 2 or 5 times a power of ten, so labels read 0 / 50 / 100 rather than
 * 0 / 37 / 74. Returns at least [0, 1] so an all-zero series still has an axis.
 */
export function niceTicks(max: number, target = 4): number[] {
  if (!(max > 0)) return [0, 1];
  const raw = max / target;
  const power = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 5, 10].map((m) => m * power).find((candidate) => candidate >= raw) ?? 10 * power;
  const wholeStep = Math.max(1, step);
  const top = Math.ceil(max / wholeStep) * wholeStep;
  return Array.from({ length: Math.round(top / wholeStep) + 1 }, (_, index) => index * wholeStep);
}

/** Indices of the labels to print along an axis of `count` slots, at most `max` of them, evenly spaced, last included. */
export function labelIndices(count: number, max: number): number[] {
  if (count <= max) return Array.from({ length: count }, (_, index) => index);
  const every = Math.ceil(count / max);
  return Array.from({ length: count }, (_, index) => index).filter((index) => (count - 1 - index) % every === 0);
}
