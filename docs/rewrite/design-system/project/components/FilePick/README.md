Choose a file whose contents go to the plugin, such as a kubeconfig.

Plugins describe it in their screen tree as `filePick`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "filePick": {
    "id": "import",
    "label": "Import kubeconfig\u2026"
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `id` | id | yes |
| `label` | string | yes |
| `accept` | string | no |

## Events

Sends `On choose: {"kind":"file","id","name","contentBase64"}`.

## Use

- Use the classes `cv-filepick` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
