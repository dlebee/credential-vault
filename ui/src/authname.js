/**
 * The name of the unlock method a request asks by default ("Touch ID",
 * "Mac password"), from the core's unlock settings (`asks`), which takes it
 * from the method itself. The UI has no method names of its own. Empty when
 * no single method answers (a rule that needs several): then the words say
 * "authentication".
 */
let current = "";

/** setAuthName is called by the app when it reads the unlock settings. */
export function setAuthName(name) {
  current = typeof name === "string" ? name : "";
}

/** authName returns the current method name, or "". */
export function authName() {
  return current;
}

/** waitingFor is the pending label: "Waiting for Touch ID", or for
 * authentication when the method is not known. name overrides the default
 * (a backup chosen by hand). */
export function waitingFor(name) {
  return "Waiting for " + ((name === undefined ? current : name) || "authentication");
}

/** withMethod is an approval-gated button: "Add with Mac password". */
export function withMethod(verb, name) {
  return verb + " with " + ((name === undefined ? current : name) || "authentication");
}
