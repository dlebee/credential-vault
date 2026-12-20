Lines of output, numbered, in a scrolling panel.

Plugins describe it in their screen tree as `log`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "log": {
    "lines": [
      "Downloading az 2.94.1\u2026",
      "Checksum matches",
      "Installed"
    ]
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `lines` | array of strings | yes |

## Events

Sends no event.

## Use

- Use the classes `cv-log` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
