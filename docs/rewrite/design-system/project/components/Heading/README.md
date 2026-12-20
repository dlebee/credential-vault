A title inside the screen, at one of three levels.

Plugins describe it in their screen tree as `heading`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "heading": {
    "value": "Clusters",
    "level": 2
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `value` | string | yes |
| `level` | 1 | 2 | 3 | no (2) |

## Events

Sends no event.

## Use

- Use the classes `cv-heading` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
