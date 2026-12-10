## What does Protobuf Schema Diff MCP do?

**Protobuf Schema Diff MCP** is a 100% local, zero-browser Python Apify Actor that parses **Protocol Buffers** (`proto2` and `proto3`) schemas into a structured AST, lints definitions, and detects wire-breaking compatibility changes between baseline and candidate `.proto` files.

No external compilers (`protoc`), API keys, or cloud dependencies are required — schemas stay inside the Apify container (or fetch from SSRF-guarded public HTTP/HTTPS URLs when configured).

---

## Key Features

- **Pure-Python Proto2 / Proto3 AST Parser:** Extracts `syntax`, `package`, `imports`, `messages` (nested messages, `oneof`, `map<K,V>`, `reserved` tag ranges and names), `enums` (`allow_alias`), and `services` (unary and streaming `rpc` signatures).
- **Wire-Breaking Compatibility Diff Engine:** Flags removed messages/fields/enums/RPCs, renumbered tags, wire-type incompatible type changes (e.g., `int32` vs `sint32` vs `fixed32` vs `string`), `oneof`/label breaks, reserved tag collisions, and RPC signature changes with `breaking`, `warning`, and `info` severities.
- **Deterministic Linter & CI/CD Gate:** Checks proto3 zero-value enums, duplicate field numbers, internal Protobuf range `19000..19999`, and emits `ciGate.passed` for automated PR checks.

---

## Example Input (`dryRun: false`)

```json
{
    "baselineProto": "syntax = \"proto3\";\npackage acme.billing.v1;\nmessage LineItem { string sku = 1; int32 quantity = 2; }",
    "candidateProto": "syntax = \"proto3\";\npackage acme.billing.v1;\nmessage LineItem { string sku = 1; sint32 quantity = 2; }",
    "includeAst": false,
    "failOnBreaking": true,
    "dryRun": false
}
```

---

## Example Output (Dataset Item)

```json
{
    "mode": "diff",
    "ciGate": {
        "passed": false,
        "failOnBreaking": true,
        "breakingCount": 1,
        "warningCount": 0,
        "infoCount": 0
    },
    "findings": [
        {
            "code": "FIELD_TYPE_CHANGED",
            "severity": "breaking",
            "category": "field",
            "target": "acme.billing.v1.LineItem.quantity",
            "message": "Field 'quantity' (#2) type changed from 'int32' (varint_std) to 'sint32' (varint_zigzag32)."
        }
    ],
    "status": "succeeded",
    "dryRun": false
}
```

---

## MCP Integration

Connect CI/CD or code-review agents via the **Apify MCP Server** (`mcp.apify.com`) to `quickdraw/protobuf-schema-diff-mcp` to gate `.proto` pull requests automatically before release.

---

## Pay-Per-Event Pricing

| Event | Price | Notes |
| :--- | :--- | :--- |
| `schema-diffed` | **$0.003 / run** | Charged once per successful schema diff/lint in live mode (`dryRun: false`). |
| `dryRun: true` | **Free** | Executes full local parsing, linting, and wire-breaking diffing without PPE charges. |
