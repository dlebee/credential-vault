Monospaced text for commands, paths and hosts.

Plugins describe it in their screen tree as `code`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "code": {
    "value": "kubectl --context cv/prod/aks-prod get pods"
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `value` | string | yes |

## Events

Sends no event.

## Use

- Use the classes `cv-code` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
