Simple rows with an optional detail, and a line for when it's empty.

Plugins describe it in their screen tree as `list`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "list": {
    "items": [
      {
        "id": "a",
        "label": "Subscription A",
        "detail": "Default"
      }
    ],
    "empty": "No subscriptions yet."
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `id` | id | no |
| `items` | array of {id, label, detail?} | yes |
| `empty` | string | no |

## Events

Sends no event.

## Use

- Use the classes `cv-list` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
