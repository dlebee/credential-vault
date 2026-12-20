Tabs inside a plugin screen; switching stays in our app and sends no event.

Plugins describe it in their screen tree as `tabs`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "tabs": {
    "id": "t",
    "selected": "overview",
    "tabs": [
      {
        "id": "overview",
        "label": "Overview",
        "children": []
      },
      {
        "id": "advanced",
        "label": "Advanced",
        "children": []
      }
    ]
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `id` | id | yes |
| `selected` | tab id | no |
| `tabs` | array of {id, label, children} | yes |

## Events

Sends no event.

## Use

- Use the classes `cv-tabs` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
