import { withMethod } from "../authname.js";
import { Fragment } from "preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";

function textOf(v) {
  return v == null ? "" : String(v);
}

export function Stack({ children }) {
  return <div class="cv-stack">{children}</div>;
}

export function Row({ children }) {
  return <div class="cv-row">{children}</div>;
}

export function Section({ title, children }) {
  return (
    <section class="cv-section">
      {title ? <h3 class="subheading">{title}</h3> : null}
      <div class="cv-stack">{children}</div>
    </section>
  );
}

export function Tabs({ id, selected, tabs, renderChildren, host }) {
  const initial = selected || tabs[0].id;
  const current = host.tabState[id] || initial;
  const shown = tabs.find((t) => t.id === current) || tabs[0];
  return (
    <div class="cv-tabs" data-id={id}>
      <div class="cv-tablist" role="tablist" aria-label={id}>
        {tabs.map((tab) => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            id={id + "-" + tab.id}
            aria-selected={tab.id === current ? "true" : "false"}
            aria-controls={id + "-" + tab.id + "-panel"}
            onClick={() => host.setTab(id, tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </div>
      <div role="tabpanel" id={id + "-" + shown.id + "-panel"} aria-labelledby={id + "-" + shown.id}>
        {renderChildren(shown.children)}
      </div>
    </div>
  );
}

export function Divider() {
  return <hr class="cv-divider" />;
}

export function Text({ value, tone }) {
  const cls = "cv-text" + (tone && tone !== "default" ? " " + tone : "");
  return <p class={cls}>{textOf(value)}</p>;
}

export function Heading({ value, level }) {
  const n = level || 2;
  const Tag = n === 1 ? "h1" : n === 3 ? "h3" : "h2";
  return <Tag class="cv-heading">{textOf(value)}</Tag>;
}

function StatusGlyph({ level }) {
  return <span class={"g " + (level === "ready" ? "r" : level === "warning" ? "w" : "e")} aria-hidden="true" />;
}

export function Status({ level, text, fixId, host }) {
  const word = level === "ready" ? "Ready" : level === "warning" ? "Needs attention" : "Problem";
  return (
    <div class={"cv-status st " + (level === "ready" ? "r" : level === "warning" ? "w" : "e")}>
      <StatusGlyph level={level} />
      <b>{word}</b>
      <span class="grow">{textOf(text)}</span>
      {fixId ? (
        <button type="button" class="btn s" onClick={() => host.emit({ kind: "click", id: fixId })}>
          Fix
        </button>
      ) : null}
    </div>
  );
}

export function Badge({ text, tone }) {
  return <span class={"cv-badge badge" + (tone && tone !== "neutral" ? " " + tone[0] : "")}>{textOf(text)}</span>;
}

export function Code({ value }) {
  return <pre class="cv-code code">{textOf(value)}</pre>;
}

/** CopyLine is one row: a small label chip, the value (cut with … when
 * long, full on hover and in the copy), and Copy. */
export function CopyLine({ value, label }) {
  const [copied, setCopied] = useState(false);
  let codeNode = null;
  const text = textOf(value);
  async function copy() {
    if (await copyText(String(text), codeNode)) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1200);
    }
  }
  return (
    <div class="cv-copy">
      {label ? <span class="cv-copy-label">{label}</span> : null}
      <code class="code" title={text} ref={(n) => (codeNode = n)}>
        {text}
      </code>
      <button type="button" class="btn q s" onClick={copy} aria-label={label ? "Copy " + label : "Copy"}>
        {copied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}

export function List({ items, empty }) {
  if (!items.length) return <p class="cv-text muted">{empty || "None"}</p>;
  return (
    <ul class="cv-list">
      {items.map((item) => (
        <li key={item.id}>
          <div>{item.label}</div>
          {item.detail ? <div class="detail">{item.detail}</div> : null}
        </li>
      ))}
    </ul>
  );
}

export function Table({ id, columns, rows, select, sortable, searchable, empty, host }) {
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState({ col: null, dir: 1 });
  const selected = host.selections[id] || [];

  const visible = useMemo(() => {
    let out = rows.slice();
    if (searchable && query) {
      const q = query.toLowerCase();
      out = out.filter((row) => columns.some((col) => textOf(row.cells[col.id]).toLowerCase().includes(q)));
    }
    if (sortable && sort.col) {
      const col = sort.col;
      out.sort((a, b) => textOf(a.cells[col]).localeCompare(textOf(b.cells[col])) * sort.dir);
    }
    return out;
  }, [rows, columns, searchable, sortable, query, sort]);

  function toggleSort(col) {
    if (!sortable) return;
    setSort((s) => (s.col === col ? { col, dir: -s.dir } : { col, dir: 1 }));
  }

  function clickRow(rowId) {
    if (select === "none") return;
    let next;
    if (select === "single") next = selected[0] === rowId ? [] : [rowId];
    else next = selected.includes(rowId) ? selected.filter((x) => x !== rowId) : selected.concat(rowId);
    host.setSelection(id, next);
    host.emit({ kind: "select", id, rows: next });
  }

  // Select all shown: the rows the search leaves, added to (or, when they
  // are all picked already, taken off) the selection.
  const allShown = select === "many" && visible.length > 0 && visible.every((row) => selected.includes(row.id));
  function toggleAllShown() {
    const ids = visible.map((row) => row.id);
    const next = allShown ? selected.filter((x) => !ids.includes(x)) : Array.from(new Set(selected.concat(ids)));
    host.setSelection(id, next);
    host.emit({ kind: "select", id, rows: next });
  }

  return (
    <div class="cv-table-wrap tw" data-id={id}>
      {select === "many" && rows.length > 0 ? (
        <div class="cv-select-all">
          {query ? `${visible.length} matching` : `${visible.length} rows`}
          {selected.length > 0 ? <span class="muted"> · {selected.length} selected</span> : null}
        </div>
      ) : null}
      {searchable ? (
        <div class="cv-search">
          <label>
            <span class="sr-only">Search</span>
            <input
              class="inp"
              type="search"
              value={query}
              placeholder="Search"
              aria-label="Search"
              onInput={(e) => setQuery(e.currentTarget.value)}
            />
          </label>
        </div>
      ) : null}
      {visible.length === 0 ? (
        <p class="cv-text muted">{empty || "No rows"}</p>
      ) : (
        <table class="cv-table tb">
          <thead>
            <tr>
              {select === "many" ? (
                <th class="cv-check" scope="col">
                  <input
                    type="checkbox"
                    checked={allShown}
                    aria-label={query ? "Select all matching" : "Select all"}
                    onChange={toggleAllShown}
                  />
                </th>
              ) : null}
              {columns.map((col) => (
                <th key={col.id} scope="col">
                  {sortable ? (
                    <button type="button" onClick={() => toggleSort(col.id)}>
                      {col.label}
                    </button>
                  ) : (
                    col.label
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {visible.map((row) => (
              <tr
                key={row.id}
                class={(select !== "none" ? "selectable" : "") + (selected.includes(row.id) ? " selected sel" : "")}
                data-row={row.id}
                tabIndex={select !== "none" ? 0 : undefined}
                aria-selected={select !== "none" ? (selected.includes(row.id) ? "true" : "false") : undefined}
                onClick={() => clickRow(row.id)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    clickRow(row.id);
                  }
                }}
              >
                {select === "many" ? (
                  <td class="cv-check">
                    <input
                      type="checkbox"
                      tabIndex={-1}
                      aria-label={"Select " + textOf(row.cells[columns[0].id])}
                      checked={selected.includes(row.id)}
                      onClick={(e) => e.stopPropagation()}
                      onChange={() => clickRow(row.id)}
                    />
                  </td>
                ) : null}
                {columns.map((col) => (
                  <td key={col.id} class="clip" title={textOf(row.cells[col.id])}>
                    {textOf(row.cells[col.id])}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function KeyValue({ items }) {
  return (
    <dl class="cv-kv">
      {items.map((item, i) => (
        <Fragment key={i}>
          <dt>{item.key}</dt>
          <dd>{item.value}</dd>
        </Fragment>
      ))}
    </dl>
  );
}

export function Progress({ value, label }) {
  return (
    <div class="cv-progress">
      {label ? <div class="cv-text muted">{label}</div> : null}
      <meter min="0" max="100" value={value} />
      <div class="cv-text muted">{String(value)}%</div>
    </div>
  );
}

export function Form({ id, submitLabel, cancel, children, host }) {
  function onSubmit(e) {
    e.preventDefault();
    host.emit({ kind: "submit", id, values: host.collectForm(id) });
  }
  return (
    <form class="cv-form" data-id={id} onSubmit={onSubmit}>
      {children}
      <div class="cv-row">
        <button type="submit" class="btn p">
          {submitLabel || "Submit"}
        </button>
        {cancel ? (
          <button type="button" class="btn" data-id={cancel.id} onClick={() => host.emit({ kind: "click", id: cancel.id })}>
            {cancel.label || "Cancel"}
          </button>
        ) : null}
      </div>
    </form>
  );
}

// SECRET_PROMPT_MS matches the engine's SecretPromptLimit: the secure
// prompt closes after it.
export const SECRET_PROMPT_MS = 5 * 60 * 1000;

/** SecretWait is the token sign-in's wait: the token is typed in the Mac's
 * secure prompt, never on this page, and the prompt closes after 5 min. */
export function SecretWait() {
  const [shownAt] = useState(() => Date.now());
  return (
    <div class="cv-secret-wait">
      <WaitCountdown label="Waiting for the secure prompt" expiresAt={new Date(shownAt + SECRET_PROMPT_MS).toISOString()} />
    </div>
  );
}

export function Field({ id, kind, label, value, placeholder, host }) {
  if (kind === "secret") {
    return <SecretWait />;
  }
  const current = host.values[id] !== undefined ? host.values[id] : value !== undefined ? value : "";
  const type = kind === "number" ? "number" : "text";
  return (
    <label class="cv-field">
      <span class="lbl">{label}</span>
      <input
        class="inp"
        data-id={id}
        type={type}
        value={current}
        placeholder={placeholder || ""}
        onInput={(e) => {
          const raw = e.currentTarget.value;
          host.setValue(id, kind === "number" ? (raw === "" ? "" : Number(raw)) : raw);
        }}
      />
    </label>
  );
}

export function Select({ id, label, value, options, host }) {
  const current = host.values[id] !== undefined ? host.values[id] : value !== undefined ? value : options[0].value;
  return (
    <label class="cv-select">
      {label ? <span class="lbl">{label}</span> : null}
      <select class="inp" data-id={id} value={current} onChange={(e) => host.setValue(id, e.currentTarget.value)}>
        {options.map((opt) => (
          <option key={opt.value} value={opt.value}>
            {opt.label}
          </option>
        ))}
      </select>
    </label>
  );
}

function allPickOptions(mode, options, groups) {
  if (mode === "grouped") return groups.flatMap((g) => g.options);
  return options || [];
}

export function Pick({ id, mode, options, groups, value, label, host }) {
  const opts = allPickOptions(mode, options, groups);
  const fallback = mode === "many" ? [] : opts[0] ? opts[0].value : "";
  const current = host.values[id] !== undefined ? host.values[id] : value !== undefined ? value : fallback;
  if (mode === "many") {
    const selected = Array.isArray(current) ? current : [];
    return (
      <label class="cv-pick">
        {label ? <span class="lbl">{label}</span> : null}
        <select
          class="inp"
          data-id={id}
          multiple
          value={selected}
          onChange={(e) => {
            const next = Array.from(e.currentTarget.selectedOptions).map((o) => o.value);
            host.setValue(id, next);
          }}
        >
          {opts.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
      </label>
    );
  }
  return (
    <label class="cv-pick">
      {label ? <span class="lbl">{label}</span> : null}
      {mode === "grouped"
        ? groups.map((g) => (
            <div key={g.label} class="cv-pick-group">
              <div class="lbl">{g.label}</div>
              <select
                class="inp"
                data-id={id}
                aria-label={g.label}
                value={g.options.some((o) => o.value === current) ? current : ""}
                onChange={(e) => host.setValue(id, e.currentTarget.value)}
              >
                {g.options.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
          ))
        : (
          <select class="inp" data-id={id} value={current} onChange={(e) => host.setValue(id, e.currentTarget.value)}>
            {opts.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        )}
    </label>
  );
}

async function fileToBase64(file) {
  const buf = new Uint8Array(await file.arrayBuffer());
  let bin = "";
  for (let i = 0; i < buf.length; i++) bin += String.fromCharCode(buf[i]);
  return btoa(bin);
}

export function FilePick({ id, label, accept, host }) {
  async function onChange(e) {
    const input = e.currentTarget;
    const file = input.files && input.files[0];
    if (!file) return;
    const contentBase64 = await fileToBase64(file);
    host.emit({ kind: "file", id, name: file.name, contentBase64 });
    input.value = "";
  }
  return (
    <div class="cv-file">
      <label class="btn s">
        {label}
        <input data-id={id} type="file" accept={accept || undefined} onChange={onChange} />
      </label>
    </div>
  );
}

export function Button({ id, label, needs, approval, host }) {
  const blocked = needs ? !(host.selections[needs] && host.selections[needs].length) : false;
  return (
    <button
      class="btn s cv-button"
      type="button"
      data-id={id}
      disabled={blocked}
      onClick={() => {
        if (blocked) return;
        host.emit({ kind: "click", id });
      }}
    >
      {approval ? withMethod(label) : label}
    </button>
  );
}

/** Switch is an on/off control. It shows the state the plugin drew;
 * flipping it sends a toggle event with the new state, and the plugin's
 * next tree says what is true. */
export function Switch({ id, label, on, hint, disabled, host }) {
  return (
    <label class={"cv-switch" + (disabled ? " off-limits" : "")} data-id={id}>
      <button
        type="button"
        role="switch"
        aria-checked={on ? "true" : "false"}
        aria-label={label}
        class={"cv-switch-track" + (on ? " on" : "")}
        disabled={!!disabled}
        onClick={() => {
          if (disabled) return;
          host.emit({ kind: "toggle", id, on: !on });
        }}
      >
        <span class="cv-switch-knob" />
      </button>
      <span class="cv-switch-text">
        <span class="cv-switch-label">{label}</span>
        {hint ? <span class="cv-switch-hint">{hint}</span> : null}
      </span>
    </label>
  );
}

/** copyText puts text on the clipboard. The clipboard API needs a secure
 * context, which the app's own page scheme may not be, so it falls back
 * to selecting the node and the copy command. */
async function copyText(text, node) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through to the selection copy */
  }
  try {
    const sel = window.getSelection();
    const range = document.createRange();
    range.selectNodeContents(node);
    sel.removeAllRanges();
    sel.addRange(range);
    const ok = document.execCommand("copy");
    sel.removeAllRanges();
    return ok;
  } catch {
    return false;
  }
}

function mss(ms) {
  const s = Math.max(0, Math.ceil(ms / 1000));
  return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0");
}

/** WaitCountdown says when the sign-in is checked next and when the code
 * expires, ticking every second. A check that is due rolls forward by the
 * interval, so it keeps counting between page redraws. */
export function WaitCountdown({ expiresAt, nextCheckAt, every, label, now: fixedNow }) {
  const [tick, setTick] = useState(Date.now());
  useEffect(() => {
    if (fixedNow !== undefined) return undefined;
    const t = setInterval(() => setTick(Date.now()), 1000);
    return () => clearInterval(t);
  }, [fixedNow]);
  const now = fixedNow !== undefined ? fixedNow : tick;
  const exp = expiresAt ? Date.parse(expiresAt) : NaN;
  if (!Number.isNaN(exp) && exp <= now) {
    return <div class="cv-text error countdown">{label ? "Timed out. Try again." : "The code expired. Sign in again."}</div>;
  }
  const parts = [];
  let next = nextCheckAt ? Date.parse(nextCheckAt) : NaN;
  const step = (Number(every) || 5) * 1000;
  if (!Number.isNaN(next)) {
    while (next < now) next += step;
    parts.push("next check in " + Math.max(0, Math.ceil((next - now) / 1000)) + "s");
  }
  if (!Number.isNaN(exp)) parts.push("expires in " + mss(exp - now));
  if (parts.length === 0) return null;
  return (
    <div class="cv-text muted countdown" role="status">
      <span>{label || "Waiting for you to approve"}</span> · {parts.join(" · ")}
    </div>
  );
}

// Defaults when a plugin sends no timing: the device flow's usual check
// every 5 seconds and a 15-minute code, counted from when it appears.
const DEVICE_EVERY = 5;
const DEVICE_LIFE_MS = 15 * 60 * 1000;

// bytesText shows a size the way the download button counts it.
function bytesText(n) {
  if (n >= 1e9) return (n / 1e9).toFixed(1) + " GB";
  return Math.round(n / 1e6) + " MB";
}

// BoxButton opens the sign-in page in the throwaway login box: a separate
// VM with only a browser, the code pinned on top, erased when it closes.
// It is an option next to the link. The first time, the app gets the
// box's image (progress in the button, a retry on failure) and then opens
// it; after that it is there. With no box state at all (a screen with no
// vault) it is left out.
function BoxButton({ box, url, code }) {
  const [busy, setBusy] = useState(false);
  const [errorFor, setErrorFor] = useState({});
  const [openWhenReady, setOpenWhenReady] = useState(false);
  // An error belongs to the code it happened under: a new code starts with
  // a clean button. The app remembers the last failed download, so that
  // one shows only if the download ran while this code was up.
  const setError = (text) => setErrorFor({ code, text });
  const error = errorFor.code === code ? errorFor.text : "";
  const ranFor = useRef(null);
  if (box && box.getting) ranFor.current = code;
  const open = async () => {
    setBusy(true);
    setError("");
    try {
      if (box.open) await box.close();
      else await box.openFor(url, code);
    } catch (err) {
      setError((err && err.message) || String(err));
    } finally {
      setBusy(false);
    }
  };
  // Once the image arrives, open the box the person asked for.
  useEffect(() => {
    if (box && box.available && openWhenReady) {
      setOpenWhenReady(false);
      open();
    }
  }, [box && box.available, openWhenReady]);
  if (!box) return null;
  if (!box.available) {
    if (!box.canGet) {
      // A dev build: its image is built locally.
      return (
        <>
          <button type="button" class="btn q s" disabled aria-describedby="cv-box-missing">
            Open in a throwaway browser
          </button>
          <div id="cv-box-missing" class="cv-text muted">
            This development build uses a locally built throwaway browser (make -C apps/macos/images/loginbox install).
          </div>
        </>
      );
    }
    const get = async () => {
      setError("");
      setOpenWhenReady(true);
      try {
        await box.get();
        ranFor.current = code;
      } catch (err) {
        setOpenWhenReady(false);
        setError((err && err.message) || String(err));
      }
    };
    if (box.getting) {
      return (
        <button type="button" class="btn q s" disabled aria-live="polite">
          {box.total ? "Getting the throwaway browser… " + bytesText(box.done) + " of " + bytesText(box.total) : "Getting the throwaway browser…"}
        </button>
      );
    }
    const failed = (ranFor.current === code && box.getError) || error;
    return (
      <>
        <button
          type="button"
          class="btn q s"
          onClick={get}
          title="Sign in from a separate browser box that keeps nothing and is erased when it closes. The first time, the app gets it (about 1 GB, checked before use)."
        >
          {failed ? "Try again: get the throwaway browser" : "Open in a throwaway browser"}
        </button>
        {failed ? (
          <div class="cv-text error" role="alert">
            {failed}
          </div>
        ) : null}
      </>
    );
  }
  return (
    <>
      <button
        type="button"
        class="btn q s"
        onClick={open}
        disabled={busy}
        title="Sign in from a separate browser box that keeps nothing and is erased when it closes"
      >
        {box.open ? "Close the throwaway browser" : busy ? "Opening…" : "Open in a throwaway browser"}
      </button>
      {error ? (
        <div class="cv-text error" role="alert">
          {error}
        </div>
      ) : null}
    </>
  );
}

// BoxGetting shows the throwaway browser's download over a plugin that asks
// for a token: the browser opens by itself when it is there. A device code
// shows its own (BoxButton). An error shows only for a download seen here.
export function BoxGetting({ box, view }) {
  const seen = useRef(false);
  if (!box) return null;
  if (box.getting) seen.current = true;
  if (JSON.stringify(view || null).includes('"deviceCode"')) return null;
  if (box.getting) {
    return (
      <div class="cv-text muted" role="status">
        {"Getting the throwaway browser" + (box.total ? " (" + bytesText(box.done) + " of " + bytesText(box.total) + ")" : "") + ". It opens when it is ready."}
      </div>
    );
  }
  if (!seen.current || !box.getError) return null;
  return (
    <div class="cv-text error" role="alert">
      {box.getError}
    </div>
  );
}

export function DeviceCode({ url, code, expiresAt, nextCheckAt, every, box }) {
  const [copied, setCopied] = useState(false);
  const [shownAt] = useState(() => Date.now());
  const exp = expiresAt || new Date(shownAt + DEVICE_LIFE_MS).toISOString();
  const step = every || DEVICE_EVERY;
  const next = nextCheckAt || new Date(shownAt + step * 1000).toISOString();
  let codeNode = null;
  return (
    <div class="cv-device">
      <div class="cv-text muted">Open this page and enter the code:</div>
      <div>
        <a href={url} rel="noreferrer noopener" target="_blank">
          {url}
        </a>
      </div>
      <div class="code-row">
        <div class="code-large" ref={(n) => (codeNode = n)}>
          {code}
        </div>
        <button
          type="button"
          class="btn q s"
          aria-label="Copy the code"
          onClick={async () => {
            if (await copyText(String(code || ""), codeNode)) {
              setCopied(true);
              setTimeout(() => setCopied(false), 1500);
            }
          }}
        >
          {copied ? "Copied" : "Copy"}
        </button>
        <BoxButton box={box} url={url} code={code} />
      </div>
      <WaitCountdown expiresAt={exp} nextCheckAt={next} every={step} />
    </div>
  );
}

export function Terminal({ channel }) {
  return (
    <div class="cv-terminal" data-channel={channel}>
      Terminal channel: {channel}
    </div>
  );
}

export function Log({ lines }) {
  return <pre class="cv-log">{lines.join("\n")}</pre>;
}
