A hairline between two parts of a screen.

Plugins describe it in their screen tree as `divider`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "divider": {}
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `(none)` | {} | no |

## Events

Sends no event.

## Use

- Use the classes `cv-divider` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
