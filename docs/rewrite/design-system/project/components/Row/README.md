Children side by side on one line, wrapping when the window is narrow.

Plugins describe it in their screen tree as `row`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "row": [
    {
      "button": {
        "id": "add",
        "label": "Add clusters\u2026"
      }
    },
    {
      "filePick": {
        "id": "import",
        "label": "Import kubeconfig\u2026"
      }
    }
  ]
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `(value)` | array of nodes | yes |

## Events

Sends no event.

## Use

- Use the classes `cv-row` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
