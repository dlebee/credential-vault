A bar from 0 to 100 for something under way, such as an install.

Plugins describe it in their screen tree as `progress`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "progress": {
    "value": 40,
    "label": "Installing az"
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `value` | number 0–100 | yes |
| `label` | string | no |

## Events

Sends no event.

## Use

- Use the classes `cv-progress` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
