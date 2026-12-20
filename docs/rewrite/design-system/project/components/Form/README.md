Groups fields and sends their values together on submit.

Plugins describe it in their screen tree as `form`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "form": {
    "id": "add-host",
    "submitLabel": "Add host",
    "children": [
      {
        "field": {
          "id": "pattern",
          "kind": "text",
          "label": "Host"
        }
      }
    ]
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `id` | id | yes |
| `children` | array of nodes | yes |
| `submitLabel` | string | no (Submit) |

## Events

Sends `On submit: {"kind":"submit","id","values":{field id: value}}`.

## Use

- Use the classes `cv-form` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
