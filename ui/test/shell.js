/** body strips the page and number the shell puts before a message. */
export function body(raw) {
  return raw.replace(/^[0-9a-z]+:[0-9]+:/, "");
}
