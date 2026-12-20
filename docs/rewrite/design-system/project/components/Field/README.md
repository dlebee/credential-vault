A labelled text box: text, secret or number.

Plugins describe it in their screen tree as `field`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "field": {
    "id": "name",
    "kind": "text",
    "label": "Vault name",
    "placeholder": "prod"
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `id` | id | yes |
| `kind` | text | secret | number | yes |
| `label` | string | yes |
| `value` | string or number | no |
| `placeholder` | string | no |

## Events

Sends no event.

## Use

- Use the classes `cv-field` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
