Choose one, several, or from groups, by clicking rows.

Plugins describe it in their screen tree as `pick`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "pick": {
    "id": "add",
    "mode": "grouped",
    "groups": [
      {
        "label": "Azure \u00b7 Subscription A",
        "options": [
          {
            "value": "a",
            "label": "aks-prod"
          }
        ]
      }
    ]
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `id` | id | yes |
| `mode` | single | many | grouped | yes |
| `label` | string | no |
| `options` | array of {value, label} | unless grouped |
| `groups` | array of {label, options} | when grouped |
| `value` | string, or array for many | no |

## Select all and group selectors

When several can be picked (`many`, and `grouped`), our app draws a **Select all** row at the top and a selector on each group header that picks or clears that group. A selector is filled when all its options are picked and half filled when some are, and shows "2 of 3". Nothing changes in the tree.

Change from the frozen v1 list: `grouped` now picks several, like `many`, so groups can be selected whole. Its `value` is a string array.

## Events

Sends no event.

## Use

- Use the classes `cv-pick` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
