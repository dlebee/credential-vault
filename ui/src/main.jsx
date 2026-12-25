import { render } from "preact";
import { App } from "./app.jsx";
import { createBridge } from "./bridge.js";
import { useWindows } from "./windows.js";

useWindows();
const bridge = createBridge();
const root = document.getElementById("app");
render(<App bridge={bridge} />, root);
