"""Pure-Python proto2/proto3 AST parser, linter, and wire-breaking compatibility diff engine."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

MAX_FIELD_NUMBER = 536870911
RESERVED_PROTO_MIN = 19000
RESERVED_PROTO_MAX = 19999

SCALAR_WIRE_TYPES: dict[str, str] = {
    'double': 'fixed64',
    'float': 'fixed32',
    'int32': 'varint_std',
    'int64': 'varint_std',
    'uint32': 'varint_std',
    'uint64': 'varint_std',
    'bool': 'varint_std',
    'sint32': 'varint_zigzag32',
    'sint64': 'varint_zigzag64',
    'fixed32': 'fixed32_unsigned',
    'sfixed32': 'fixed32_signed',
    'fixed64': 'fixed64_unsigned',
    'sfixed64': 'fixed64_signed',
    'string': 'length_delimited_utf8',
    'bytes': 'length_delimited_bytes',
}

DEFAULT_BASELINE_PROTO = '''syntax = "proto3";

package acme.billing.v1;

import "google/protobuf/timestamp.proto";

enum InvoiceStatus {
  INVOICE_STATUS_UNSPECIFIED = 0;
  INVOICE_STATUS_DRAFT = 1;
  INVOICE_STATUS_OPEN = 2;
  INVOICE_STATUS_PAID = 3;
}

message LineItem {
  string sku = 1;
  int32 quantity = 2;
  int64 unit_amount_cents = 3;
}

message Invoice {
  string invoice_id = 1;
  string customer_id = 2;
  InvoiceStatus status = 3;
  repeated LineItem items = 4;
  google.protobuf.Timestamp issued_at = 5;
  string legacy_note = 6;
  reserved 99;
}

message GetInvoiceRequest {
  string invoice_id = 1;
}

message GetInvoiceResponse {
  Invoice invoice = 1;
}

service BillingService {
  rpc GetInvoice(GetInvoiceRequest) returns (GetInvoiceResponse);
}
'''

DEFAULT_CANDIDATE_PROTO = '''syntax = "proto3";

package acme.billing.v1;

import "google/protobuf/timestamp.proto";

enum InvoiceStatus {
  INVOICE_STATUS_UNSPECIFIED = 0;
  INVOICE_STATUS_DRAFT = 1;
  INVOICE_STATUS_OPEN = 2;
  INVOICE_STATUS_VOID = 4;
}

message LineItem {
  string sku = 1;
  sint32 quantity = 2;
  int64 unit_amount_cents = 3;
}

message Invoice {
  string invoice_id = 1;
  string customer_id = 2;
  InvoiceStatus status = 3;
  repeated LineItem items = 4;
  google.protobuf.Timestamp issued_at = 5;
  string currency = 7;
  string reuse_reserved = 99;
  reserved 99;
}

message GetInvoiceRequest {
  string invoice_id = 1;
}

message GetInvoiceResponse {
  Invoice invoice = 1;
}

service BillingService {
  rpc GetInvoice(GetInvoiceRequest) returns (stream GetInvoiceResponse);
}
'''


class ProtoParseError(ValueError):
    """Raised when a .proto definition has unrecoverable syntax errors."""


@dataclass(frozen=True)
class Token:
    """Lexical token from a .proto source."""

    kind: str
    value: str
    line: int
    col: int


def tokenize_proto(source: str) -> list[Token]:
    """Tokenize proto2/proto3 source code, stripping line and block comments."""
    tokens: list[Token] = []
    i = 0
    n = len(source)
    line = 1
    col = 1

    while i < n:
        ch = source[i]
        if ch in ' \t\r':
            i += 1
            col += 1
            continue
        if ch == '\n':
            i += 1
            line += 1
            col = 1
            continue

        # Line comment
        if ch == '/' and i + 1 < n and source[i + 1] == '/':
            while i < n and source[i] != '\n':
                i += 1
            continue

        # Block comment
        if ch == '/' and i + 1 < n and source[i + 1] == '*':
            start_line, start_col = line, col
            i += 2
            col += 2
            closed = False
            while i < n:
                if source[i] == '*' and i + 1 < n and source[i + 1] == '/':
                    i += 2
                    col += 2
                    closed = True
                    break
                if source[i] == '\n':
                    line += 1
                    col = 1
                else:
                    col += 1
                i += 1
            if not closed:
                raise ProtoParseError(f'Unterminated block comment at line {start_line}, col {start_col}.')
            continue

        # String literal
        if ch in ('"', "'"):
            quote = ch
            start_line, start_col = line, col
            i += 1
            col += 1
            buf: list[str] = []
            closed = False
            while i < n:
                c = source[i]
                if c == '\\' and i + 1 < n:
                    buf.append(source[i + 1])
                    i += 2
                    col += 2
                    continue
                if c == quote:
                    i += 1
                    col += 1
                    closed = True
                    break
                if c == '\n':
                    line += 1
                    col = 1
                else:
                    col += 1
                buf.append(c)
                i += 1
            if not closed:
                raise ProtoParseError(f'Unterminated string literal at line {start_line}, col {start_col}.')
            tokens.append(Token('STRING', ''.join(buf), start_line, start_col))
            continue

        # Punctuation
        if ch in '{};=,<>[]:().+-':
            tokens.append(Token('SYM', ch, line, col))
            i += 1
            col += 1
            continue

        # Numbers (hex, float, int)
        if ch.isdigit():
            start_col = col
            j = i
            while j < n and (source[j].isalnum() or source[j] in '._xX'):
                j += 1
            val = source[i:j]
            tokens.append(Token('NUMBER', val, line, start_col))
            col += j - i
            i = j
            continue

        # Identifiers
        if ch.isalpha() or ch == '_':
            start_col = col
            j = i
            while j < n and (source[j].isalnum() or source[j] == '_'):
                j += 1
            val = source[i:j]
            tokens.append(Token('IDENT', val, line, start_col))
            col += j - i
            i = j
            continue

        raise ProtoParseError(f'Unexpected character {ch!r} at line {line}, col {col}.')

    return tokens


@dataclass
class _Parser:
    tokens: list[Token]
    pos: int = 0

    def peek(self, offset: int = 0) -> Token | None:
        idx = self.pos + offset
        return self.tokens[idx] if 0 <= idx < len(self.tokens) else None

    def next(self) -> Token:
        tok = self.peek()
        if tok is None:
            raise ProtoParseError('Unexpected end of .proto input.')
        self.pos += 1
        return tok

    def match_sym(self, sym: str) -> bool:
        tok = self.peek()
        if tok and tok.kind == 'SYM' and tok.value == sym:
            self.pos += 1
            return True
        return False

    def expect_sym(self, sym: str) -> Token:
        tok = self.next()
        if tok.kind != 'SYM' or tok.value != sym:
            raise ProtoParseError(f"Expected '{sym}' at line {tok.line}, got {tok.value!r}.")
        return tok

    def parse_int(self) -> int:
        neg = self.match_sym('-')
        tok = self.next()
        if tok.kind != 'NUMBER':
            raise ProtoParseError(f'Expected integer at line {tok.line}, got {tok.value!r}.')
        try:
            val = int(tok.value, 0)
        except ValueError as exc:
            raise ProtoParseError(f'Invalid integer {tok.value!r} at line {tok.line}.') from exc
        return -val if neg else val

    def parse_qualified_name(self) -> str:
        parts: list[str] = []
        if self.match_sym('.'):
            parts.append('')
        tok = self.next()
        if tok.kind != 'IDENT':
            raise ProtoParseError(f'Expected identifier at line {tok.line}, got {tok.value!r}.')
        parts.append(tok.value)
        while self.match_sym('.'):
            nxt = self.next()
            if nxt.kind != 'IDENT':
                raise ProtoParseError(f'Expected identifier after dot at line {nxt.line}, got {nxt.value!r}.')
            parts.append(nxt.value)
        return '.'.join(parts)

    def skip_balanced(self, open_sym: str, close_sym: str) -> str:
        self.expect_sym(open_sym)
        depth = 1
        parts: list[str] = []
        while depth > 0:
            tok = self.next()
            if tok.kind == 'SYM' and tok.value == open_sym:
                depth += 1
                parts.append(tok.value)
            elif tok.kind == 'SYM' and tok.value == close_sym:
                depth -= 1
                if depth > 0:
                    parts.append(tok.value)
            else:
                parts.append(tok.value)
        return ' '.join(parts)

    def parse_inline_options(self) -> dict[str, str]:
        options: dict[str, str] = {}
        if not self.match_sym('['):
            return options
        while True:
            key = self.parse_option_name()
            if self.match_sym('='):
                val = self.parse_option_value()
                options[key] = val
            else:
                options[key] = 'true'
            if self.match_sym(','):
                continue
            self.expect_sym(']')
            break
        return options

    def parse_option_name(self) -> str:
        parts: list[str] = []
        while True:
            tok = self.peek()
            if tok is None:
                raise ProtoParseError('Unexpected EOF inside option name.')
            if tok.kind == 'SYM' and tok.value in ('=', ']', ',', ';'):
                break
            if tok.kind == 'SYM' and tok.value == '(':
                parts.append('(' + self.skip_balanced('(', ')') + ')')
            else:
                self.next()
                parts.append(tok.value)
        return ''.join(parts)

    def parse_option_value(self) -> str:
        tok = self.peek()
        if tok is None:
            raise ProtoParseError('Unexpected EOF inside option value.')
        if tok.kind == 'SYM' and tok.value == '{':
            return '{' + self.skip_balanced('{', '}') + '}'
        parts: list[str] = []
        while True:
            nxt = self.peek()
            if nxt is None or (nxt.kind == 'SYM' and nxt.value in (',', ']', ';')):
                break
            parts.append(self.next().value)
        return ' '.join(parts)

    def parse_option_stmt(self) -> tuple[str, str]:
        name = self.parse_option_name()
        self.expect_sym('=')
        val = self.parse_option_value()
        self.match_sym(';')
        return name, val

    def parse_reserved_stmt(self) -> tuple[list[tuple[int, int]], list[str]]:
        ranges: list[tuple[int, int]] = []
        names: list[str] = []
        while True:
            tok = self.peek()
            if tok is None:
                raise ProtoParseError('Unexpected EOF in reserved statement.')
            if tok.kind == 'STRING':
                names.append(self.next().value)
            elif tok.kind == 'NUMBER':
                start = self.parse_int()
                end = start
                nxt = self.peek()
                if nxt and nxt.kind == 'IDENT' and nxt.value == 'to':
                    self.next()
                    max_tok = self.peek()
                    if max_tok and max_tok.kind == 'IDENT' and max_tok.value == 'max':
                        self.next()
                        end = MAX_FIELD_NUMBER
                    else:
                        end = self.parse_int()
                ranges.append((start, end))
            else:
                raise ProtoParseError(f'Invalid reserved item {tok.value!r} at line {tok.line}.')
            if self.match_sym(','):
                continue
            self.expect_sym(';')
            break
        return ranges, names

    def parse_enum(self, full_name: str, syntax: str) -> dict[str, Any]:
        name_tok = self.next()
        if name_tok.kind != 'IDENT':
            raise ProtoParseError(f'Expected enum name at line {name_tok.line}.')
        enum_name = name_tok.value
        fq_name = f'{full_name}.{enum_name}' if full_name else enum_name
        self.expect_sym('{')
        values: list[dict[str, Any]] = []
        options: dict[str, str] = {}
        reserved_ranges: list[tuple[int, int]] = []
        reserved_names: list[str] = []
        allow_alias = False

        while not self.match_sym('}'):
            tok = self.peek()
            if tok is None:
                raise ProtoParseError(f'Unterminated enum {enum_name}.')
            if tok.kind == 'SYM' and tok.value == ';':
                self.next()
                continue
            if tok.kind == 'IDENT' and tok.value == 'option':
                self.next()
                k, v = self.parse_option_stmt()
                options[k] = v
                if k == 'allow_alias' and v.lower() == 'true':
                    allow_alias = True
                continue
            if tok.kind == 'IDENT' and tok.value == 'reserved':
                self.next()
                r_ranges, r_names = self.parse_reserved_stmt()
                reserved_ranges.extend(r_ranges)
                reserved_names.extend(r_names)
                continue
            val_tok = self.next()
            if val_tok.kind != 'IDENT':
                raise ProtoParseError(f'Expected enum value name at line {val_tok.line}, got {val_tok.value!r}.')
            self.expect_sym('=')
            num = self.parse_int()
            val_opts = self.parse_inline_options()
            self.expect_sym(';')
            values.append(
                {
                    'name': val_tok.value,
                    'number': num,
                    'options': val_opts,
                    'line': val_tok.line,
                }
            )

        return {
            'name': enum_name,
            'fullName': fq_name,
            'syntax': syntax,
            'allowAlias': allow_alias,
            'options': options,
            'values': values,
            'reservedRanges': [[a, b] for a, b in reserved_ranges],
            'reservedNames': reserved_names,
        }

    def parse_field(self, label: str | None, oneof_name: str | None = None) -> dict[str, Any]:
        tok = self.peek()
        if tok is None:
            raise ProtoParseError('Unexpected EOF parsing field.')
        line = tok.line

        if tok.kind == 'IDENT' and tok.value == 'map':
            self.next()
            self.expect_sym('<')
            key_type = self.parse_qualified_name()
            self.expect_sym(',')
            val_type = self.parse_qualified_name()
            self.expect_sym('>')
            field_type = f'map<{key_type},{val_type}>'
            eff_label = 'map'
        else:
            field_type = self.parse_qualified_name()
            eff_label = label or 'singular'

        name_tok = self.next()
        if name_tok.kind != 'IDENT':
            raise ProtoParseError(f'Expected field name at line {name_tok.line}, got {name_tok.value!r}.')
        self.expect_sym('=')
        num = self.parse_int()
        opts = self.parse_inline_options()
        self.expect_sym(';')
        return {
            'name': name_tok.value,
            'number': num,
            'type': field_type,
            'label': eff_label,
            'oneof': oneof_name,
            'options': opts,
            'line': line,
        }

    def parse_message(self, parent_name: str, syntax: str) -> dict[str, Any]:
        name_tok = self.next()
        if name_tok.kind != 'IDENT':
            raise ProtoParseError(f'Expected message name at line {name_tok.line}.')
        msg_name = name_tok.value
        fq_name = f'{parent_name}.{msg_name}' if parent_name else msg_name
        self.expect_sym('{')

        fields: list[dict[str, Any]] = []
        nested_messages: list[dict[str, Any]] = []
        nested_enums: list[dict[str, Any]] = []
        reserved_ranges: list[tuple[int, int]] = []
        reserved_names: list[str] = []
        options: dict[str, str] = {}
        oneofs: list[str] = []

        while not self.match_sym('}'):
            tok = self.peek()
            if tok is None:
                raise ProtoParseError(f'Unterminated message {msg_name}.')
            if tok.kind == 'SYM' and tok.value == ';':
                self.next()
                continue
            if tok.kind == 'IDENT' and tok.value == 'option':
                self.next()
                k, v = self.parse_option_stmt()
                options[k] = v
                continue
            if tok.kind == 'IDENT' and tok.value == 'reserved':
                self.next()
                r_ranges, r_names = self.parse_reserved_stmt()
                reserved_ranges.extend(r_ranges)
                reserved_names.extend(r_names)
                continue
            if tok.kind == 'IDENT' and tok.value == 'extensions':
                self.next()
                while not self.match_sym(';'):
                    self.next()
                continue
            if tok.kind == 'IDENT' and tok.value == 'message':
                self.next()
                nested_messages.append(self.parse_message(fq_name, syntax))
                continue
            if tok.kind == 'IDENT' and tok.value == 'enum':
                self.next()
                nested_enums.append(self.parse_enum(fq_name, syntax))
                continue
            if tok.kind == 'IDENT' and tok.value == 'oneof':
                self.next()
                oneof_tok = self.next()
                if oneof_tok.kind != 'IDENT':
                    raise ProtoParseError(f'Expected oneof name at line {oneof_tok.line}.')
                oneofs.append(oneof_tok.value)
                self.expect_sym('{')
                while not self.match_sym('}'):
                    inner = self.peek()
                    if inner is None:
                        raise ProtoParseError(f'Unterminated oneof {oneof_tok.value}.')
                    if inner.kind == 'SYM' and inner.value == ';':
                        self.next()
                        continue
                    if inner.kind == 'IDENT' and inner.value == 'option':
                        self.next()
                        self.parse_option_stmt()
                        continue
                    fields.append(self.parse_field('optional', oneof_name=oneof_tok.value))
                continue

            if tok.kind == 'IDENT' and tok.value in ('repeated', 'optional', 'required'):
                label = self.next().value
                fields.append(self.parse_field(label))
                continue

            fields.append(self.parse_field(None))

        return {
            'name': msg_name,
            'fullName': fq_name,
            'syntax': syntax,
            'fields': fields,
            'oneofs': oneofs,
            'reservedRanges': [[a, b] for a, b in reserved_ranges],
            'reservedNames': reserved_names,
            'nestedMessages': nested_messages,
            'nestedEnums': nested_enums,
            'options': options,
        }

    def parse_service(self, package_name: str) -> dict[str, Any]:
        name_tok = self.next()
        if name_tok.kind != 'IDENT':
            raise ProtoParseError(f'Expected service name at line {name_tok.line}.')
        svc_name = name_tok.value
        fq_name = f'{package_name}.{svc_name}' if package_name else svc_name
        self.expect_sym('{')
        methods: list[dict[str, Any]] = []
        options: dict[str, str] = {}

        while not self.match_sym('}'):
            tok = self.peek()
            if tok is None:
                raise ProtoParseError(f'Unterminated service {svc_name}.')
            if tok.kind == 'SYM' and tok.value == ';':
                self.next()
                continue
            if tok.kind == 'IDENT' and tok.value == 'option':
                self.next()
                k, v = self.parse_option_stmt()
                options[k] = v
                continue
            if tok.kind == 'IDENT' and tok.value == 'rpc':
                rpc_tok = self.next()
                m_tok = self.next()
                if m_tok.kind != 'IDENT':
                    raise ProtoParseError(f'Expected RPC method name at line {m_tok.line}.')
                self.expect_sym('(')
                client_stream = False
                req_peek = self.peek()
                if req_peek and req_peek.kind == 'IDENT' and req_peek.value == 'stream':
                    self.next()
                    client_stream = True
                req_type = self.parse_qualified_name()
                self.expect_sym(')')
                ret_tok = self.next()
                if ret_tok.kind != 'IDENT' or ret_tok.value != 'returns':
                    raise ProtoParseError(f"Expected 'returns' at line {ret_tok.line}.")
                self.expect_sym('(')
                server_stream = False
                resp_peek = self.peek()
                if resp_peek and resp_peek.kind == 'IDENT' and resp_peek.value == 'stream':
                    self.next()
                    server_stream = True
                resp_type = self.parse_qualified_name()
                self.expect_sym(')')
                rpc_opts: dict[str, str] = {}
                if self.match_sym('{'):
                    while not self.match_sym('}'):
                        inner = self.peek()
                        if inner is None:
                            raise ProtoParseError(f'Unterminated rpc options block for {m_tok.value}.')
                        if inner.kind == 'SYM' and inner.value == ';':
                            self.next()
                            continue
                        if inner.kind == 'IDENT' and inner.value == 'option':
                            self.next()
                            k, v = self.parse_option_stmt()
                            rpc_opts[k] = v
                        else:
                            self.next()
                else:
                    self.match_sym(';')
                methods.append(
                    {
                        'name': m_tok.value,
                        'requestType': req_type,
                        'responseType': resp_type,
                        'clientStreaming': client_stream,
                        'serverStreaming': server_stream,
                        'options': rpc_opts,
                        'line': rpc_tok.line,
                    }
                )
                continue
            raise ProtoParseError(f'Unexpected token {tok.value!r} in service {svc_name} at line {tok.line}.')

        return {
            'name': svc_name,
            'fullName': fq_name,
            'methods': methods,
            'options': options,
        }


def parse_proto(source: str) -> dict[str, Any]:
    """Parse a .proto (proto2 or proto3) text into a structured AST dictionary."""
    if not isinstance(source, str) or not source.strip():
        raise ProtoParseError('Proto source cannot be empty.')

    tokens = tokenize_proto(source)
    parser = _Parser(tokens)

    syntax = 'proto2'
    has_explicit_syntax = False
    package = ''
    imports: list[str] = []
    options: dict[str, str] = {}
    messages: list[dict[str, Any]] = []
    enums: list[dict[str, Any]] = []
    services: list[dict[str, Any]] = []

    while parser.peek() is not None:
        tok = parser.peek()
        assert tok is not None
        if tok.kind == 'SYM' and tok.value == ';':
            parser.next()
            continue
        if tok.kind != 'IDENT':
            raise ProtoParseError(f'Unexpected top-level token {tok.value!r} at line {tok.line}.')

        kw = tok.value
        if kw in ('syntax', 'edition'):
            parser.next()
            parser.expect_sym('=')
            val_tok = parser.next()
            if val_tok.kind != 'STRING':
                raise ProtoParseError(f'Expected string literal for {kw} at line {val_tok.line}.')
            syntax = val_tok.value
            has_explicit_syntax = True
            parser.expect_sym(';')
        elif kw == 'package':
            parser.next()
            package = parser.parse_qualified_name()
            parser.expect_sym(';')
        elif kw == 'import':
            parser.next()
            nxt = parser.peek()
            if nxt and nxt.kind == 'IDENT' and nxt.value in ('weak', 'public'):
                parser.next()
            imp_tok = parser.next()
            if imp_tok.kind != 'STRING':
                raise ProtoParseError(f'Expected import path string at line {imp_tok.line}.')
            imports.append(imp_tok.value)
            parser.expect_sym(';')
        elif kw == 'option':
            parser.next()
            k, v = parser.parse_option_stmt()
            options[k] = v
        elif kw == 'message':
            parser.next()
            messages.append(parser.parse_message(package, syntax))
        elif kw == 'enum':
            parser.next()
            enums.append(parser.parse_enum(package, syntax))
        elif kw == 'service':
            parser.next()
            services.append(parser.parse_service(package))
        elif kw == 'extend':
            parser.next()
            _ = parser.parse_qualified_name()
            parser.skip_balanced('{', '}')
        else:
            raise ProtoParseError(f'Unsupported top-level declaration {kw!r} at line {tok.line}.')

    return {
        'syntax': syntax,
        'hasExplicitSyntax': has_explicit_syntax,
        'package': package,
        'imports': imports,
        'options': options,
        'messages': messages,
        'enums': enums,
        'services': services,
    }


def _flatten_ast(ast: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Flatten top-level and nested messages, enums, and services keyed by fully-qualified name."""
    msg_map: dict[str, dict[str, Any]] = {}
    enum_map: dict[str, dict[str, Any]] = {e['fullName']: e for e in ast.get('enums', [])}
    svc_map: dict[str, dict[str, Any]] = {s['fullName']: s for s in ast.get('services', [])}

    def visit_msg(msg: dict[str, Any]) -> None:
        msg_map[msg['fullName']] = msg
        for ne in msg.get('nestedEnums', []):
            enum_map[ne['fullName']] = ne
        for nm in msg.get('nestedMessages', []):
            visit_msg(nm)

    for m in ast.get('messages', []):
        visit_msg(m)
    return msg_map, enum_map, svc_map


def _in_ranges(num: int, ranges: list[list[int]]) -> bool:
    return any(r[0] <= num <= r[1] for r in ranges)


def lint_proto(ast: dict[str, Any]) -> list[dict[str, Any]]:
    """Run deterministic lint checks on a parsed .proto AST."""
    findings: list[dict[str, Any]] = []
    syntax = ast.get('syntax', 'proto2')

    if not ast.get('hasExplicitSyntax'):
        findings.append(
            {
                'rule': 'SYNTAX_REQUIRED',
                'severity': 'warning',
                'target': '<file>',
                'message': 'Missing explicit syntax declaration (defaults to proto2).',
            }
        )
    if not ast.get('package'):
        findings.append(
            {
                'rule': 'PACKAGE_REQUIRED',
                'severity': 'warning',
                'target': '<file>',
                'message': 'Missing package declaration; strongly recommended for namespace isolation.',
            }
        )

    msg_map, enum_map, svc_map = _flatten_ast(ast)

    for fq_name, msg in msg_map.items():
        if not re.match(r'^[A-Z][A-Za-z0-9]*$', msg['name']):
            findings.append(
                {
                    'rule': 'MESSAGE_PASCAL_CASE',
                    'severity': 'info',
                    'target': fq_name,
                    'message': f"Message '{msg['name']}' should use PascalCase.",
                }
            )
        seen_nums: dict[int, str] = {}
        seen_names: set[str] = set()
        for f in msg.get('fields', []):
            num = f['number']
            fname = f['name']
            if num <= 0 or num > MAX_FIELD_NUMBER:
                findings.append(
                    {
                        'rule': 'FIELD_NUMBER_RANGE',
                        'severity': 'breaking',
                        'target': f'{fq_name}.{fname}',
                        'message': f'Field number {num} is outside valid Protobuf range [1, {MAX_FIELD_NUMBER}].',
                    }
                )
            elif RESERVED_PROTO_MIN <= num <= RESERVED_PROTO_MAX:
                findings.append(
                    {
                        'rule': 'FIELD_NUMBER_PROTOBUF_RESERVED',
                        'severity': 'breaking',
                        'target': f'{fq_name}.{fname}',
                        'message': f'Field number {num} uses Protobuf internal reserved range 19000..19999.',
                    }
                )
            if _in_ranges(num, msg.get('reservedRanges', [])):
                findings.append(
                    {
                        'rule': 'RESERVED_TAG_REUSED',
                        'severity': 'breaking',
                        'target': f'{fq_name}.{fname}',
                        'message': f"Field '{fname}' reuses reserved tag number {num}.",
                    }
                )
            if fname in msg.get('reservedNames', []):
                findings.append(
                    {
                        'rule': 'RESERVED_NAME_REUSED',
                        'severity': 'breaking',
                        'target': f'{fq_name}.{fname}',
                        'message': f"Field '{fname}' reuses a reserved field name.",
                    }
                )
            if num in seen_nums:
                findings.append(
                    {
                        'rule': 'DUPLICATE_FIELD_NUMBER',
                        'severity': 'breaking',
                        'target': f'{fq_name}.{fname}',
                        'message': f"Duplicate field number {num} (already used by '{seen_nums[num]}').",
                    }
                )
            else:
                seen_nums[num] = fname
            if fname in seen_names:
                findings.append(
                    {
                        'rule': 'DUPLICATE_FIELD_NAME',
                        'severity': 'breaking',
                        'target': f'{fq_name}.{fname}',
                        'message': f"Duplicate field name '{fname}' in message {fq_name}.",
                    }
                )
            seen_names.add(fname)
            if not re.match(r'^[a-z][a-z0-9_]*$', fname):
                findings.append(
                    {
                        'rule': 'FIELD_SNAKE_CASE',
                        'severity': 'info',
                        'target': f'{fq_name}.{fname}',
                        'message': f"Field '{fname}' should use lower_snake_case.",
                    }
                )

    for fq_name, enum in enum_map.items():
        vals = enum.get('values', [])
        if syntax == 'proto3' and vals and vals[0]['number'] != 0:
            findings.append(
                {
                    'rule': 'ENUM_ZERO_FIRST_VALUE',
                    'severity': 'breaking',
                    'target': fq_name,
                    'message': f"Proto3 enum '{fq_name}' must define a zero value as its first entry.",
                }
            )
        seen_enum_nums: dict[int, str] = {}
        for v in vals:
            vnum = v['number']
            if vnum in seen_enum_nums and not enum.get('allowAlias'):
                findings.append(
                    {
                        'rule': 'ENUM_DUPLICATE_NUMBER',
                        'severity': 'breaking',
                        'target': f"{fq_name}.{v['name']}",
                        'message': f"Enum value {vnum} duplicates '{seen_enum_nums[vnum]}' without option allow_alias = true.",
                    }
                )
            seen_enum_nums[vnum] = v['name']

    for fq_name, svc in svc_map.items():
        if not svc.get('methods'):
            findings.append(
                {
                    'rule': 'EMPTY_SERVICE',
                    'severity': 'info',
                    'target': fq_name,
                    'message': f"Service '{fq_name}' declares no RPC methods.",
                }
            )

    return findings


def _wire_category(field_type: str, enum_names: set[str], msg_names: set[str]) -> str:
    if field_type.startswith('map<'):
        return 'length_delimited_map'
    if field_type in SCALAR_WIRE_TYPES:
        return SCALAR_WIRE_TYPES[field_type]
    short = field_type.lstrip('.').split('.')[-1]
    if field_type in enum_names or short in enum_names:
        return 'varint_std'
    if field_type in msg_names or short in msg_names:
        return 'length_delimited_msg'
    return f'named:{field_type}'


def diff_protos(baseline: dict[str, Any], candidate: dict[str, Any]) -> list[dict[str, Any]]:
    """Detect wire-breaking and non-breaking changes between baseline and candidate ASTs."""
    findings: list[dict[str, Any]] = []

    if baseline.get('package') != candidate.get('package'):
        findings.append(
            {
                'code': 'PACKAGE_CHANGED',
                'severity': 'breaking',
                'category': 'package',
                'target': candidate.get('package') or '<root>',
                'message': f"Package changed from '{baseline.get('package')}' to '{candidate.get('package')}'.",
            }
        )

    b_msgs, b_enums, b_svcs = _flatten_ast(baseline)
    c_msgs, c_enums, c_svcs = _flatten_ast(candidate)

    b_enum_names = set(b_enums.keys()) | {e['name'] for e in b_enums.values()}
    c_enum_names = set(c_enums.keys()) | {e['name'] for e in c_enums.values()}
    b_msg_names = set(b_msgs.keys()) | {m['name'] for m in b_msgs.values()}
    c_msg_names = set(c_msgs.keys()) | {m['name'] for m in c_msgs.values()}

    # Diff messages
    for m_name, b_msg in b_msgs.items():
        if m_name not in c_msgs:
            findings.append(
                {
                    'code': 'MESSAGE_REMOVED',
                    'severity': 'breaking',
                    'category': 'message',
                    'target': m_name,
                    'message': f"Message '{m_name}' was removed.",
                }
            )
            continue

        c_msg = c_msgs[m_name]
        b_by_num = {f['number']: f for f in b_msg.get('fields', [])}
        c_by_num = {f['number']: f for f in c_msg.get('fields', [])}
        b_by_name = {f['name']: f for f in b_msg.get('fields', [])}

        # Check reserved removals or newly reused reserved tags
        for b_range in b_msg.get('reservedRanges', []):
            if b_range not in c_msg.get('reservedRanges', []):
                findings.append(
                    {
                        'code': 'RESERVED_RANGE_REMOVED',
                        'severity': 'warning',
                        'category': 'reserved',
                        'target': m_name,
                        'message': f'Reserved tag range {b_range[0]}..{b_range[1]} was removed from {m_name}.',
                    }
                )

        for num, bf in b_by_num.items():
            if num not in c_by_num:
                if bf['name'] in {f['name'] for f in c_msg.get('fields', [])}:
                    new_num = next(f['number'] for f in c_msg['fields'] if f['name'] == bf['name'])
                    findings.append(
                        {
                            'code': 'FIELD_RENUMBERED',
                            'severity': 'breaking',
                            'category': 'field',
                            'target': f"{m_name}.{bf['name']}",
                            'message': f"Field '{bf['name']}' renumbered from {num} to {new_num} (wire-breaking).",
                        }
                    )
                else:
                    is_res = _in_ranges(num, c_msg.get('reservedRanges', []))
                    findings.append(
                        {
                            'code': 'FIELD_REMOVED',
                            'severity': 'breaking',
                            'category': 'field',
                            'target': f"{m_name}.{bf['name']}",
                            'message': (
                                f"Field '{bf['name']}' (#{num}) removed"
                                + (' and tag properly reserved.' if is_res else ' WITHOUT reserving its tag number.')
                            ),
                        }
                    )
                continue

            cf = c_by_num[num]
            if bf['name'] != cf['name']:
                findings.append(
                    {
                        'code': 'FIELD_RENAMED_AT_SAME_TAG',
                        'severity': 'warning',
                        'category': 'field',
                        'target': f"{m_name}.#{num}",
                        'message': f"Field #{num} renamed from '{bf['name']}' to '{cf['name']}' (JSON/code-breaking).",
                    }
                )
            if bf['label'] != cf['label']:
                findings.append(
                    {
                        'code': 'FIELD_LABEL_CHANGED',
                        'severity': 'breaking',
                        'category': 'field',
                        'target': f"{m_name}.{cf['name']}",
                        'message': f"Field '{cf['name']}' (#{num}) label changed from '{bf['label']}' to '{cf['label']}'.",
                    }
                )
            if bf.get('oneof') != cf.get('oneof'):
                findings.append(
                    {
                        'code': 'FIELD_ONEOF_CHANGED',
                        'severity': 'breaking',
                        'category': 'field',
                        'target': f"{m_name}.{cf['name']}",
                        'message': f"Field '{cf['name']}' (#{num}) oneof membership changed ({bf.get('oneof')} -> {cf.get('oneof')}).",
                    }
                )
            if bf['type'] != cf['type']:
                b_wire = _wire_category(bf['type'], b_enum_names, b_msg_names)
                c_wire = _wire_category(cf['type'], c_enum_names, c_msg_names)
                sev = 'breaking' if b_wire != c_wire else 'warning'
                findings.append(
                    {
                        'code': 'FIELD_TYPE_CHANGED',
                        'severity': sev,
                        'category': 'field',
                        'target': f"{m_name}.{cf['name']}",
                        'message': (
                            f"Field '{cf['name']}' (#{num}) type changed from '{bf['type']}' ({b_wire}) "
                            f"to '{cf['type']}' ({c_wire})."
                        ),
                    }
                )

        # Newly added fields
        for num, cf in c_by_num.items():
            if num not in b_by_num and cf['name'] not in b_by_name:
                if _in_ranges(num, b_msg.get('reservedRanges', [])):
                    findings.append(
                        {
                            'code': 'BASELINE_RESERVED_TAG_REUSED',
                            'severity': 'breaking',
                            'category': 'reserved',
                            'target': f"{m_name}.{cf['name']}",
                            'message': f"New field '{cf['name']}' (#{num}) reuses a tag reserved in baseline.",
                        }
                    )
                elif cf['label'] == 'required':
                    findings.append(
                        {
                            'code': 'REQUIRED_FIELD_ADDED',
                            'severity': 'breaking',
                            'category': 'field',
                            'target': f"{m_name}.{cf['name']}",
                            'message': f"Added required proto2 field '{cf['name']}' (#{num}).",
                        }
                    )
                else:
                    findings.append(
                        {
                            'code': 'FIELD_ADDED',
                            'severity': 'info',
                            'category': 'field',
                            'target': f"{m_name}.{cf['name']}",
                            'message': f"Added non-breaking field '{cf['type']} {cf['name']} = {num}'.",
                        }
                    )

    for m_name in c_msgs:
        if m_name not in b_msgs:
            findings.append(
                {
                    'code': 'MESSAGE_ADDED',
                    'severity': 'info',
                    'category': 'message',
                    'target': m_name,
                    'message': f"Added new message '{m_name}'.",
                }
            )

    # Diff enums
    for e_name, b_enum in b_enums.items():
        if e_name not in c_enums:
            findings.append(
                {
                    'code': 'ENUM_REMOVED',
                    'severity': 'breaking',
                    'category': 'enum',
                    'target': e_name,
                    'message': f"Enum '{e_name}' was removed.",
                }
            )
            continue
        c_enum = c_enums[e_name]
        b_vals = {v['number']: v['name'] for v in b_enum.get('values', [])}
        c_vals = {v['number']: v['name'] for v in c_enum.get('values', [])}
        for vnum, vname in b_vals.items():
            if vnum not in c_vals:
                findings.append(
                    {
                        'code': 'ENUM_VALUE_REMOVED',
                        'severity': 'breaking',
                        'category': 'enum',
                        'target': f'{e_name}.{vname}',
                        'message': f"Enum value '{vname}' = {vnum} was removed from {e_name}.",
                    }
                )
            elif c_vals[vnum] != vname:
                findings.append(
                    {
                        'code': 'ENUM_VALUE_RENAMED',
                        'severity': 'warning',
                        'category': 'enum',
                        'target': f'{e_name}.#{vnum}',
                        'message': f"Enum value #{vnum} renamed from '{vname}' to '{c_vals[vnum]}'.",
                    }
                )
        for vnum, vname in c_vals.items():
            if vnum not in b_vals:
                findings.append(
                    {
                        'code': 'ENUM_VALUE_ADDED',
                        'severity': 'info',
                        'category': 'enum',
                        'target': f'{e_name}.{vname}',
                        'message': f"Added enum value '{vname}' = {vnum} to {e_name}.",
                    }
                )

    for e_name in c_enums:
        if e_name not in b_enums:
            findings.append(
                {
                    'code': 'ENUM_ADDED',
                    'severity': 'info',
                    'category': 'enum',
                    'target': e_name,
                    'message': f"Added new enum '{e_name}'.",
                }
            )

    # Diff services & RPCs
    for s_name, b_svc in b_svcs.items():
        if s_name not in c_svcs:
            findings.append(
                {
                    'code': 'SERVICE_REMOVED',
                    'severity': 'breaking',
                    'category': 'service',
                    'target': s_name,
                    'message': f"Service '{s_name}' was removed.",
                }
            )
            continue
        c_svc = c_svcs[s_name]
        b_rpcs = {r['name']: r for r in b_svc.get('methods', [])}
        c_rpcs = {r['name']: r for r in c_svc.get('methods', [])}
        for r_name, br in b_rpcs.items():
            if r_name not in c_rpcs:
                findings.append(
                    {
                        'code': 'RPC_REMOVED',
                        'severity': 'breaking',
                        'category': 'service',
                        'target': f'{s_name}.{r_name}',
                        'message': f"RPC method '{r_name}' was removed from {s_name}.",
                    }
                )
                continue
            cr = c_rpcs[r_name]
            if (
                br['requestType'] != cr['requestType']
                or br['responseType'] != cr['responseType']
                or br['clientStreaming'] != cr['clientStreaming']
                or br['serverStreaming'] != cr['serverStreaming']
            ):
                findings.append(
                    {
                        'code': 'RPC_SIGNATURE_CHANGED',
                        'severity': 'breaking',
                        'category': 'service',
                        'target': f'{s_name}.{r_name}',
                        'message': (
                            f"RPC '{r_name}' signature changed from "
                            f"({'stream ' if br['clientStreaming'] else ''}{br['requestType']}) -> "
                            f"({'stream ' if br['serverStreaming'] else ''}{br['responseType']}) to "
                            f"({'stream ' if cr['clientStreaming'] else ''}{cr['requestType']}) -> "
                            f"({'stream ' if cr['serverStreaming'] else ''}{cr['responseType']})."
                        ),
                    }
                )
        for r_name in c_rpcs:
            if r_name not in b_rpcs:
                findings.append(
                    {
                        'code': 'RPC_ADDED',
                        'severity': 'info',
                        'category': 'service',
                        'target': f'{s_name}.{r_name}',
                        'message': f"Added new RPC method '{r_name}' to {s_name}.",
                    }
                )

    for s_name in c_svcs:
        if s_name not in b_svcs:
            findings.append(
                {
                    'code': 'SERVICE_ADDED',
                    'severity': 'info',
                    'category': 'service',
                    'target': s_name,
                    'message': f"Added new service '{s_name}'.",
                }
            )

    return findings
