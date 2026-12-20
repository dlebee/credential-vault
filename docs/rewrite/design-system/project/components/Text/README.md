Plain text in one of three tones; never treated as HTML.

Plugins describe it in their screen tree as `text`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "text": {
    "value": "Unlock the vault to use kubectl.",
    "tone": "muted"
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `value` | string | yes |
| `tone` | default | muted | error | no |

## Events

Sends no event.

## Use

- Use the classes `cv-text` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
