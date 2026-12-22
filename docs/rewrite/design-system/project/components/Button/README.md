A plugin action. With needs, it waits until that table has a selection.

Plugins describe it in their screen tree as `button`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "button": {
    "id": "remove",
    "label": "Remove",
    "needs": "clusters"
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `id` | id | yes |
| `label` | string | yes |
| `needs` | a table id | no |

## Events

Sends `On click: {"kind":"click","id"}`.

## Kinds

- **Filled green** (`primary`): the one main action. Our app's own.
- **Filled gray**: a normal action, and every plugin button.
- **Outline** (`quiet`): a lighter action beside another, such as Copy, Cancel or Back. Our app's own.

Every button has a border or a fill, and its text is `ink` (`on-accent` on green). Never show a button as bare text.

## Use

- Use the classes `cv-button` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
