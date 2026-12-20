Rows of text with optional search, sorting and selection by clicking a row (no checkboxes).

Plugins describe it in their screen tree as `table`; our app draws it. Plugins can't style it.

## In a tree

```json
{
  "table": {
    "id": "clusters",
    "select": "many",
    "sortable": true,
    "searchable": true,
    "columns": [
      {
        "id": "name",
        "label": "Cluster"
      }
    ],
    "rows": [
      {
        "id": "r1",
        "cells": {
          "name": "aks-prod"
        }
      }
    ]
  }
}
```

## Props

| Prop | Type | Required |
|---|---|---|
| `id` | id | yes |
| `columns` | array of {id, label} | yes |
| `rows` | array of {id, cells} | yes |
| `select` | none | single | many | yes |
| `sortable` | boolean | yes |
| `searchable` | boolean | yes |
| `empty` | string | no |

## Select all

With `select` `many`, the header dot selects or clears every row that the search shows. It is filled when all are selected, half filled when some are. The bar above says how many are selected and offers **Select all** too. Both are drawn by our app; the plugin gets one `select` event with every selected row id.

## Events

Sends `On selection change: {"kind":"select","id","rows":[row ids]}`.

## Use

- Use the classes `cv-table` and friends from `components/bundle.css`; every value comes from tokens.
- Text is always text: never pass HTML, it shows as written.
