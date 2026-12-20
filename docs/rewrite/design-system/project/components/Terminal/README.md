A terminal on one of the plugin's channels; the bytes travel on the channel, not in the tree.

Plugins describe it in their screen tree as `terminal`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "terminal": {
    "channel": "terminal"
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `channel` | id | yes |

## Events

Sends no event.

## Use

- Use the classes `cv-terminal` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
