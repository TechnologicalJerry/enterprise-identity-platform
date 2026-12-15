import { ScimProtocolError } from '../errors/scim.errors.js';

export type ScimCompareOp = 'eq' | 'ne' | 'co' | 'sw' | 'ew' | 'gt' | 'ge' | 'lt' | 'le';

export type ScimFilterAst =
  | {
      readonly type: 'logical';
      readonly op: 'and' | 'or';
      readonly left: ScimFilterAst;
      readonly right: ScimFilterAst;
    }
  | { readonly type: 'not'; readonly inner: ScimFilterAst }
  | { readonly type: 'present'; readonly attribute: string }
  | {
      readonly type: 'compare';
      readonly attribute: string;
      readonly op: ScimCompareOp;
      readonly value: string | number | boolean;
    };

type Token =
  | { kind: 'lparen' }
  | { kind: 'rparen' }
  | { kind: 'string'; value: string }
  | { kind: 'number'; value: number }
  | { kind: 'word'; value: string };

const MAX_FILTER_LENGTH = 1024;
const MAX_NODES = 32;
const MAX_DEPTH = 8;

const COMPARE_OPS = new Set<string>(['eq', 'ne', 'co', 'sw', 'ew', 'gt', 'ge', 'lt', 'le']);

function tokenize(input: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;

  while (i < input.length) {
    const ch = input[i];
    if (!ch) break;

    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === '(') {
      tokens.push({ kind: 'lparen' });
      i += 1;
      continue;
    }
    if (ch === ')') {
      tokens.push({ kind: 'rparen' });
      i += 1;
      continue;
    }
    if (ch === '"') {
      let str = '';
      i += 1;
      let closed = false;
      while (i < input.length) {
        const c = input[i];
        if (c === '\\' && i + 1 < input.length) {
          str += input[i + 1] ?? '';
          i += 2;
          continue;
        }
        if (c === '"') {
          closed = true;
          i += 1;
          break;
        }
        str += c ?? '';
        i += 1;
      }
      if (!closed) {
        throw new ScimProtocolError(
          400,
          'Unterminated string literal in SCIM filter',
          'invalidFilter',
        );
      }
      tokens.push({ kind: 'string', value: str });
      continue;
    }

    let word = '';
    while (i < input.length) {
      const c = input[i];
      if (!c || /\s|[()]/.test(c)) break;
      word += c;
      i += 1;
    }

    if (/^-?\d+(?:\.\d+)?$/.test(word)) {
      tokens.push({ kind: 'number', value: Number(word) });
    } else {
      tokens.push({ kind: 'word', value: word });
    }
  }

  return tokens;
}

export function parseScimFilter(
  rawFilter: string,
  allowedAttributes: ReadonlySet<string>,
): ScimFilterAst {
  if (rawFilter.length > MAX_FILTER_LENGTH) {
    throw new ScimProtocolError(400, 'SCIM filter exceeds maximum length', 'invalidFilter');
  }

  const tokens = tokenize(rawFilter);
  if (tokens.length === 0) {
    throw new ScimProtocolError(400, 'SCIM filter must not be empty', 'invalidFilter');
  }

  let pos = 0;
  let nodeCount = 0;

  function bumpNode(): void {
    nodeCount += 1;
    if (nodeCount > MAX_NODES) {
      throw new ScimProtocolError(400, 'SCIM filter exceeds maximum complexity', 'invalidFilter');
    }
  }

  function peek(): Token | undefined {
    return tokens[pos];
  }

  function consume(): Token | undefined {
    const tok = tokens[pos];
    pos += 1;
    return tok;
  }

  function parseOr(depth: number): ScimFilterAst {
    if (depth > MAX_DEPTH) {
      throw new ScimProtocolError(
        400,
        'SCIM filter exceeds maximum nesting depth',
        'invalidFilter',
      );
    }
    let left = parseAnd(depth);
    for (;;) {
      const next = peek();
      if (next?.kind === 'word' && next.value.toLowerCase() === 'or') {
        consume();
        bumpNode();
        const right = parseAnd(depth);
        left = { type: 'logical', op: 'or', left, right };
      } else {
        break;
      }
    }
    return left;
  }

  function parseAnd(depth: number): ScimFilterAst {
    let left = parseUnary(depth);
    for (;;) {
      const next = peek();
      if (next?.kind === 'word' && next.value.toLowerCase() === 'and') {
        consume();
        bumpNode();
        const right = parseUnary(depth);
        left = { type: 'logical', op: 'and', left, right };
      } else {
        break;
      }
    }
    return left;
  }

  function parseUnary(depth: number): ScimFilterAst {
    const next = peek();
    if (next?.kind === 'word' && next.value.toLowerCase() === 'not') {
      consume();
      bumpNode();
      return { type: 'not', inner: parsePrimary(depth + 1) };
    }
    return parsePrimary(depth);
  }

  function parsePrimary(depth: number): ScimFilterAst {
    const next = peek();
    if (!next) {
      throw new ScimProtocolError(400, 'Unexpected end of SCIM filter', 'invalidFilter');
    }

    if (next.kind === 'lparen') {
      consume();
      const expr = parseOr(depth + 1);
      const close = consume();
      if (close?.kind !== 'rparen') {
        throw new ScimProtocolError(
          400,
          'Missing closing parenthesis in SCIM filter',
          'invalidFilter',
        );
      }
      return expr;
    }

    if (next.kind !== 'word') {
      throw new ScimProtocolError(400, 'Expected attribute name in SCIM filter', 'invalidFilter');
    }

    consume();
    const attribute = next.value;
    if (!allowedAttributes.has(attribute.toLowerCase())) {
      throw new ScimProtocolError(
        400,
        `Unsupported filter attribute '${attribute}'`,
        'invalidFilter',
      );
    }

    const opTok = consume();
    if (!opTok || opTok.kind !== 'word') {
      throw new ScimProtocolError(400, 'Expected SCIM filter operator', 'invalidFilter');
    }
    const opLower = opTok.value.toLowerCase();

    if (opLower === 'pr') {
      bumpNode();
      return { type: 'present', attribute: attribute.toLowerCase() };
    }

    if (!COMPARE_OPS.has(opLower)) {
      throw new ScimProtocolError(
        400,
        `Unsupported SCIM filter operator '${opTok.value}'`,
        'invalidFilter',
      );
    }

    const valTok = consume();
    if (!valTok) {
      throw new ScimProtocolError(400, 'Missing comparison value in SCIM filter', 'invalidFilter');
    }

    let value: string | number | boolean;
    if (valTok.kind === 'string' || valTok.kind === 'number') {
      value = valTok.value;
    } else if (valTok.kind === 'word') {
      const lower = valTok.value.toLowerCase();
      if (lower === 'true') value = true;
      else if (lower === 'false') value = false;
      else {
        throw new ScimProtocolError(
          400,
          `Invalid unquoted filter value '${valTok.value}'`,
          'invalidFilter',
        );
      }
    } else {
      throw new ScimProtocolError(400, 'Invalid value token in SCIM filter', 'invalidFilter');
    }

    bumpNode();
    return {
      type: 'compare',
      attribute: attribute.toLowerCase(),
      op: opLower as ScimCompareOp,
      value,
    };
  }

  const ast = parseOr(0);
  if (pos < tokens.length) {
    throw new ScimProtocolError(400, 'Unexpected trailing tokens in SCIM filter', 'invalidFilter');
  }
  return ast;
}
