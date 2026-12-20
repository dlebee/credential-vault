The one status line every tab starts with: a glyph, a word and what's true, plus Fix when the plugin can mend it.

Plugins describe it in their screen tree as `status`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "status": {
    "level": "warning",
    "text": "kubectl can't see these contexts yet",
    "fixId": "fix-kubeconfig"
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `level` | ready | warning | error | yes |
| `text` | string | yes |
| `fixId` | id | no |

## Events

Sends `With fixId: {"kind":"click","id": fixId}`.

## Use

- Use the classes `cv-status` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
