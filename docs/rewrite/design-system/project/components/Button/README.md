A plugin action. With needs, it waits until that table has a selection.

Plugins describe it in their screen tree as `button`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "button": {
    "id": "remove",
    "label": "Remove",
    "needs": "clusters"
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `id` | id | yes |
| `label` | string | yes |
| `needs` | a table id | no |

## Events

Sends `On click: {"kind":"click","id"}`.

## Use

- Use the classes `cv-button` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
