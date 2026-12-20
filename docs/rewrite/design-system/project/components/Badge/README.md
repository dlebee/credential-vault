A short label beside a name, in four tones.

Plugins describe it in their screen tree as `badge`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "badge": {
    "text": "optional",
    "tone": "neutral"
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `text` | string | yes |
| `tone` | neutral | ready | warning | error | no |

## Events

Sends no event.

## Use

- Use the classes `cv-badge` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
