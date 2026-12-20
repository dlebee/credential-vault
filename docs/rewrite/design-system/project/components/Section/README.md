A titled group with its own edge, for one topic inside a tab.

Plugins describe it in their screen tree as `section`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "section": {
    "title": "Sign-in",
    "children": [
      {
        "keyValue": {
          "items": [
            {
              "key": "Account",
              "value": "a@example.com"
            }
          ]
        }
      }
    ]
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `title` | string | no |
| `children` | array of nodes | yes |

## Events

Sends no event.

## Use

- Use the classes `cv-section` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
