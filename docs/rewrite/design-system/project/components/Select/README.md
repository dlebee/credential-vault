One choice from a short list; also every on/off choice, since there are no toggles.

Plugins describe it in their screen tree as `select`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "select": {
    "id": "push",
    "label": "Push",
    "value": "denied",
    "options": [
      {
        "value": "allowed",
        "label": "Allowed"
      },
      {
        "value": "denied",
        "label": "Denied"
      }
    ]
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `id` | id | yes |
| `label` | string | no |
| `value` | an option value | no |
| `options` | array of {value, label} | yes |

## Events

Sends no event.

## Use

- Use the classes `cv-select` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
