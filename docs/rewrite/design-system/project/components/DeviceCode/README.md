A sign-in code and the https page to enter it on, for device-code sign-in.

Plugins describe it in their screen tree as `deviceCode`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "deviceCode": {
    "url": "https://microsoft.com/devicelogin",
    "code": "LABCODE1"
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `url` | https URL | yes |
| `code` | string | yes |

## Events

Sends no event.

## Use

- Use the classes `cv-devicecode` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
