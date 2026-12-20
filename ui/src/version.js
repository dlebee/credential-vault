/* global __CV_VERSION__ */
/** App version shown in the footer. Set at build time from CV_VERSION; a
 * development build says "dev". */
export const VERSION = typeof __CV_VERSION__ === "string" && __CV_VERSION__ ? __CV_VERSION__ : "dev";

/** The label for the footer and About: "dev", or "v0.2.0" for a release. */
export const VERSION_LABEL = VERSION === "dev" ? "dev" : "v" + VERSION;
