A line someone will paste elsewhere, with a Copy button; copying stays in our app.

Plugins describe it in their screen tree as `copyLine`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "copyLine": {
    "label": "KUBECONFIG",
    "value": "export KUBECONFIG=~/.kube/config:~/.cv/exports/kubernetes/kube/config"
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `value` | string | yes |
| `label` | string | no |

## Events

Sends no event.

## Use

- Use the classes `cv-copyline` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
