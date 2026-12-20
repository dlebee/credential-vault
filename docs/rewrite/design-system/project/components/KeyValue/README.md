Labelled facts, such as who a plugin is signed in as.

Plugins describe it in their screen tree as `keyValue`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "keyValue": {
    "items": [
      {
        "key": "Account",
        "value": "a@example.com"
      }
    ]
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `items` | array of {key, value} | yes |

## Events

Sends no event.

## Use

- Use the classes `cv-keyvalue` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
