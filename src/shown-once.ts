const INSPECT = Symbol.for("nodejs.util.inspect.custom");

/**
 * Keeps the secrets an answer gives once (a new API key, a trigger's or a webhook's secret, a
 * server's join token) readable on purpose by their names, and out of everything else:
 * JSON.stringify, console.log and util.inspect (with showHidden too), Object.keys, a spread,
 * Object.assign and structuredClone. Each named property becomes a read-only, non-enumerable
 * getter, so JSON or a copy made from the answer leaves the secret behind: keep it by reading it
 * by name. What runs getters on purpose still reaches it: util.inspect with getters: true and
 * customInspect: false, and a browser's devtools when the getter is clicked. Returns the same
 * object, changed in place.
 */
export function hidingShownOnce<T extends object>(answer: T, ...names: (keyof T & string)[]): T {
  for (const name of names) {
    if (answer[name] === undefined) {
      continue;
    }
    // A getter over a closure, not a value: util.inspect with showHidden shows a hidden value, and a getter only as [Getter].
    const secret = answer[name];
    Object.defineProperty(answer, name, { get: () => secret, enumerable: false, configurable: true });
  }
  // util.inspect with showHidden lists non-enumerable properties: show it the copy without them.
  Object.defineProperty(answer, INSPECT, { value: () => ({ ...answer }), enumerable: false, configurable: true });
  return answer;
}
