Children one under the other; the usual root of a plugin screen.

Plugins describe it in their screen tree as `stack`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "stack": [
    {
      "heading": {
        "value": "Clusters",
        "level": 2
      }
    },
    {
      "text": {
        "value": "Three clusters in this vault."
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

- Use the classes `cv-stack` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
