import ts from "typescript";
import { redact } from "./secrets.js";
import type { Confidence, Finding, Severity } from "./types.js";

/**
 * AST analysis with light, scope-aware taint tracking.
 * Sources: message.content, req.*, interaction options, process.argv, event args named message/interaction/req.
 * A sink reached by tainted data = confirmed/high; variable data of unknown origin = medium;
 * constant data = not reported (or info where the API itself is risky).
 *
 * Taint is lexical and flow-sensitive within a file (intra-procedural only):
 * each module / function-like / block gets its own scope, inner declarations
 * shadow outer ones, and reassignment to a clean value clears taint while
 * reassignment to a tainted value sets it. A function body is analysed against
 * a snapshot of its enclosing scopes, so assignments inside one function never
 * leak into a sibling function or back into the enclosing flow — calls between
 * functions in the same file are not tracked. Source detection is structural:
 * the contents of string literals and the text parts of template literals are
 * never taint sources (only template substitutions are).
 */

interface Binding {
  tainted: boolean;
  /** Value is (an alias of) a message/interaction/req-like root, so `.content`/`.body`/… on it is a source. */
  sourceRoot: boolean;
  /** Provably a local literal/object, so source-shaped property access on it is not a source. */
  sourceBlocked: boolean;
  /** Value is the result of an authorization check (true ⇒ authorized), e.g. `const ok = member.permissions.has(…)`. */
  auth?: boolean;
}

type ScopeKind = "module" | "function" | "block";

interface Scope {
  parent: Scope | null;
  kind: ScopeKind;
  vars: Map<string, Binding>;
}

interface Frame {
  /** Module frame is the only non-function frame. */
  isFunction: boolean;
  isHandlerOrCommand: boolean;
  /** Authorization evidence seen so far in this frame, before the current node. */
  authSeen: boolean;
}

interface Ctx {
  rel: string;
  sf: ts.SourceFile;
  lines: string[];
  disabled: Set<string>;
  out: Finding[];
  discord: boolean;
  frames: Frame[];
  /** Object literals / classes lexically enclosing the current node (command definitions). */
  containers: ts.Node[];
  containerAuthCache: WeakMap<ts.Node, boolean>;
  /** >0 while visiting a branch that only runs when an authorization condition held. */
  authDepth: number;
}

function loc(ctx: Ctx, node: ts.Node): { line: number; column: number } {
  const pos = ctx.sf.getLineAndCharacterOfPosition(node.getStart(ctx.sf));
  return { line: pos.line + 1, column: pos.character + 1 };
}

function push(
  ctx: Ctx, node: ts.Node, ruleId: string, severity: Severity, confidence: Confidence,
  category: string, title: string, message: string, fix: string, cwe?: string, impact?: string,
): void {
  if (ctx.disabled.has(ruleId)) return;
  const { line, column } = loc(ctx, node);
  ctx.out.push({
    id: "", ruleId, severity, confidence, category, title,
    file: ctx.rel, line, column, message, fix, cwe, impact,
    snippet: redact(ctx.lines[line - 1] ?? ""),
  });
}

// ---------------------------------------------------------------------------
// Scopes
// ---------------------------------------------------------------------------

function newScope(parent: Scope | null, kind: ScopeKind): Scope {
  return { parent, kind, vars: new Map() };
}

function lookup(scope: Scope, name: string): Binding | undefined {
  for (let s: Scope | null = scope; s; s = s.parent) {
    const b = s.vars.get(name);
    if (b) return b;
  }
  return undefined;
}

function declare(scope: Scope, name: string, binding: Binding): void {
  scope.vars.set(name, binding);
}

/** Assign to the scope that declared the name; undeclared names stay in the nearest function/module scope. */
function assignBinding(scope: Scope, name: string, binding: Binding): void {
  for (let s: Scope | null = scope; s; s = s.parent) {
    if (s.vars.has(name)) { s.vars.set(name, binding); return; }
  }
  let target = scope;
  while (target.kind === "block" && target.parent) target = target.parent;
  target.vars.set(name, binding);
}

function cleanBinding(sourceRoot = false, sourceBlocked = false): Binding {
  return { tainted: false, sourceRoot, sourceBlocked };
}

/** Deep-copy a scope chain so a function body cannot mutate its enclosing flow. */
function cloneChain(scope: Scope): Scope {
  const parent = scope.parent ? cloneChain(scope.parent) : null;
  const copy = newScope(parent, scope.kind);
  for (const [name, b] of scope.vars) copy.vars.set(name, { ...b });
  return copy;
}

type Snapshot = Array<{ scope: Scope; vars: Map<string, Binding> }>;

function snapshotChain(scope: Scope): Snapshot {
  const snap: Snapshot = [];
  for (let s: Scope | null = scope; s; s = s.parent) {
    const vars = new Map<string, Binding>();
    for (const [name, b] of s.vars) vars.set(name, { ...b });
    snap.push({ scope: s, vars });
  }
  return snap;
}

function restoreChain(snap: Snapshot): void {
  for (const { scope, vars } of snap) {
    scope.vars.clear();
    for (const [name, b] of vars) scope.vars.set(name, { ...b });
  }
}

/** May-analysis merge: a variable is tainted after a branch if it is tainted on any merged path. */
function mergeChains(snaps: Snapshot[]): void {
  if (snaps.length === 0) return;
  const first = snaps[0]!;
  for (let i = 0; i < first.length; i++) {
    const { scope } = first[i]!;
    const merged = new Map<string, Binding>();
    for (const snap of snaps) {
      for (const [name, b] of snap[i]!.vars) {
        const prev = merged.get(name);
        if (!prev) merged.set(name, { ...b });
        else {
          prev.tainted = prev.tainted || b.tainted;
          prev.sourceRoot = prev.sourceRoot || b.sourceRoot;
          prev.sourceBlocked = prev.sourceBlocked && b.sourceBlocked;
          // Authorization must hold on every merged path to stay trusted.
          prev.auth = (prev.auth ?? false) && (b.auth ?? false);
        }
      }
    }
    scope.vars.clear();
    for (const [name, b] of merged) scope.vars.set(name, b);
  }
}

// ---------------------------------------------------------------------------
// Structural taint sources (never regex over source text, so string literal
// contents and template text parts cannot match)
// ---------------------------------------------------------------------------

const SOURCE_ROOT_NAMES = new Set(["message", "msg", "interaction", "req", "request", "ctx", "event"]);
const SOURCE_PROPS = new Set([
  "content", "body", "query", "params", "headers", "options", "args", "customId", "values", "fields",
]);

function unwrap(node: ts.Node): ts.Node {
  let n = node;
  while (
    ts.isParenthesizedExpression(n) || ts.isAsExpression(n) || ts.isSatisfiesExpression(n) ||
    ts.isNonNullExpression(n) || ts.isTypeAssertionExpression(n)
  ) n = n.expression;
  return n;
}

function nameText(name: ts.Node | undefined): string | undefined {
  if (!name) return undefined;
  if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name) ||
      name.kind === ts.SyntaxKind.PrivateIdentifier) {
    return (name as ts.Identifier).text;
  }
  return undefined;
}

/** Property chain of `a.b["c"].d` -> root `a`, props [b, c, d]; stops at non-literal element access. */
function propertyChain(node: ts.Node): { root: ts.Node; props: string[] } {
  const props: string[] = [];
  let n = unwrap(node);
  for (;;) {
    if (ts.isPropertyAccessExpression(n)) {
      props.unshift(n.name.text);
      n = unwrap(n.expression);
    } else if (ts.isElementAccessExpression(n) && ts.isStringLiteral(n.argumentExpression)) {
      props.unshift(n.argumentExpression.text);
      n = unwrap(n.expression);
    } else break;
  }
  return { root: n, props };
}

function rootSourceBlocked(scope: Scope, root: ts.Node): boolean {
  return ts.isIdentifier(root) && (lookup(scope, root.text)?.sourceBlocked ?? false);
}

function isSourceChain(scope: Scope, node: ts.Node): boolean {
  const { root, props } = propertyChain(node);
  if (props.length === 0 || rootSourceBlocked(scope, root)) return false;
  if (ts.isIdentifier(root)) {
    const binding = lookup(scope, root.text);
    // `message.content`, `req.body`, `interaction.options`, … on a source-named
    // root (parameter, undeclared snippet name, or an alias of one).
    if ((SOURCE_ROOT_NAMES.has(root.text) || binding?.sourceRoot) && SOURCE_PROPS.has(props[0]!)) return true;
    if (root.text === "process" && props[0] === "argv") return true;
  }
  // Nested shapes: `event.message.content`, `ctx.req.body`, `x.process.argv`.
  for (let i = 0; i + 1 < props.length; i++) {
    const a = props[i]!, b = props[i + 1]!;
    if ((a === "message" || a === "msg" || a === "interaction") && b === "content") return true;
    if ((a === "req" || a === "request") && (b === "body" || b === "query" || b === "params" || b === "headers")) return true;
    if (a === "process" && b === "argv") return true;
  }
  return false;
}

/** `interaction.options.getString(...)` and friends. */
function isOptionsGetter(scope: Scope, callee: ts.Node): boolean {
  const c = unwrap(callee);
  if (!ts.isPropertyAccessExpression(c)) return false;
  if (!/^get(String|Integer|Number|Boolean|User|Channel|Role|Mentionable|Attachment|Subcommand|SubcommandGroup)?$/.test(c.name.text)) return false;
  const obj = unwrap(c.expression);
  const objName = ts.isPropertyAccessExpression(obj) ? obj.name.text
    : ts.isElementAccessExpression(obj) && ts.isStringLiteral(obj.argumentExpression) ? obj.argumentExpression.text
    : undefined;
  if (objName !== "options") return false;
  return !rootSourceBlocked(scope, propertyChain(c).root);
}

function isFunctionLikeNode(node: ts.Node): node is
  ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration |
  ts.ConstructorDeclaration | ts.GetAccessorDeclaration | ts.SetAccessorDeclaration {
  return ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) || ts.isConstructorDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) || ts.isSetAccessorDeclaration(node);
}

const ASSIGNMENT_OPS = new Set<ts.SyntaxKind>([
  ts.SyntaxKind.EqualsToken, ts.SyntaxKind.PlusEqualsToken, ts.SyntaxKind.MinusEqualsToken,
  ts.SyntaxKind.AsteriskEqualsToken, ts.SyntaxKind.SlashEqualsToken, ts.SyntaxKind.PercentEqualsToken,
  ts.SyntaxKind.AmpersandEqualsToken, ts.SyntaxKind.BarEqualsToken, ts.SyntaxKind.CaretEqualsToken,
  ts.SyntaxKind.LessThanLessThanEqualsToken, ts.SyntaxKind.GreaterThanGreaterThanEqualsToken,
  ts.SyntaxKind.GreaterThanGreaterThanGreaterThanEqualsToken, ts.SyntaxKind.AsteriskAsteriskEqualsToken,
  ts.SyntaxKind.AmpersandAmpersandEqualsToken, ts.SyntaxKind.BarBarEqualsToken,
  ts.SyntaxKind.QuestionQuestionEqualsToken,
]);

function isTaintedExpr(scope: Scope, node: ts.Node): boolean {
  const n = unwrap(node);
  // Literals are never sources — this is what keeps "message.content" (a
  // string) and the text parts of `message.content ${x}` templates clean.
  if (
    ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n) || ts.isNumericLiteral(n) ||
    ts.isBigIntLiteral(n) || ts.isRegularExpressionLiteral(n) ||
    n.kind === ts.SyntaxKind.TrueKeyword || n.kind === ts.SyntaxKind.FalseKeyword ||
    n.kind === ts.SyntaxKind.NullKeyword || n.kind === ts.SyntaxKind.ThisKeyword ||
    n.kind === ts.SyntaxKind.SuperKeyword || ts.isMetaProperty(n) || ts.isQualifiedName(n) ||
    ts.isTypeNode(n) || ts.isJSDoc(n)
  ) return false;
  if (ts.isIdentifier(n)) return lookup(scope, n.text)?.tainted ?? false;
  if (ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) {
    if (isSourceChain(scope, n)) return true;
    if (isTaintedExpr(scope, n.expression)) return true;
    // `list[message.content]` — a user-chosen index; a literal index is a property name, not data.
    if (ts.isElementAccessExpression(n) && !ts.isStringLiteral(n.argumentExpression) &&
        !ts.isNumericLiteral(n.argumentExpression)) {
      return isTaintedExpr(scope, n.argumentExpression);
    }
    return false;
  }
  if (ts.isCallExpression(n) || ts.isNewExpression(n)) {
    const callee = unwrap(n.expression);
    if (isOptionsGetter(scope, callee)) return true;
    if (isFunctionLikeNode(callee)) {
      // IIFE: taint flows through its return value, with parameters bound to argument taint.
      const fnScope = newScope(scope, "function");
      callee.parameters.forEach((param, i) => {
        const arg = n.arguments?.[i];
        for (const name of bindingNames(param.name)) {
          declare(fnScope, name, cleanBinding(SOURCE_ROOT_NAMES.has(name)));
          if (arg && isTaintedExpr(scope, arg)) fnScope.vars.get(name)!.tainted = true;
        }
      });
      if (callee.body && !ts.isBlock(callee.body)) return isTaintedExpr(fnScope, callee.body);
      if (callee.body) {
        let tainted = false;
        const scan = (s: ts.Node): void => {
          if (tainted || (s !== callee.body && isFunctionLikeNode(s))) return;
          if (ts.isReturnStatement(s) && s.expression && isTaintedExpr(fnScope, s.expression)) tainted = true;
          s.forEachChild(scan);
        };
        scan(callee.body);
        return tainted;
      }
      return false;
    }
    if (isTaintedExpr(scope, callee)) return true;
    return (n.arguments ?? []).some((a) => isTaintedExpr(scope, a));
  }
  if (ts.isTemplateExpression(n)) return n.templateSpans.some((s) => isTaintedExpr(scope, s.expression));
  if (ts.isTaggedTemplateExpression(n)) {
    return isTaintedExpr(scope, n.tag) ||
      (ts.isTemplateExpression(n.template) && n.template.templateSpans.some((s) => isTaintedExpr(scope, s.expression)));
  }
  if (ts.isBinaryExpression(n)) {
    if (ASSIGNMENT_OPS.has(n.operatorToken.kind)) {
      // Value of `x = <rhs>` is the rhs; `x += <rhs>` also carries the old value.
      if (n.operatorToken.kind === ts.SyntaxKind.PlusEqualsToken && ts.isIdentifier(n.left) &&
          (lookup(scope, n.left.text)?.tainted ?? false)) return true;
      return isTaintedExpr(scope, n.right);
    }
    return isTaintedExpr(scope, n.left) || isTaintedExpr(scope, n.right);
  }
  if (ts.isConditionalExpression(n)) {
    return isTaintedExpr(scope, n.condition) || isTaintedExpr(scope, n.whenTrue) || isTaintedExpr(scope, n.whenFalse);
  }
  if (ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) {
    return isTaintedExpr(scope, n.operand);
  }
  if (ts.isAwaitExpression(n) || ts.isYieldExpression(n) || ts.isSpreadElement(n) ||
      ts.isSpreadAssignment(n)) {
    return n.expression ? isTaintedExpr(scope, n.expression) : false;
  }
  if (ts.isArrayLiteralExpression(n)) return n.elements.some((e) => isTaintedExpr(scope, e));
  if (ts.isObjectLiteralExpression(n)) {
    return n.properties.some((p) => {
      if (ts.isPropertyAssignment(p)) {
        return (ts.isComputedPropertyName(p.name) && isTaintedExpr(scope, p.name.expression)) ||
          isTaintedExpr(scope, p.initializer);
      }
      if (ts.isShorthandPropertyAssignment(p)) {
        return (lookup(scope, p.name.text)?.tainted ?? false) ||
          (p.objectAssignmentInitializer ? isTaintedExpr(scope, p.objectAssignmentInitializer) : false);
      }
      if (ts.isSpreadAssignment(p)) return isTaintedExpr(scope, p.expression);
      return false; // methods/accessors are function boundaries
    });
  }
  // A function/class value is not itself tainted data, whatever its body reads.
  if (isFunctionLikeNode(n) || ts.isClassExpression(n) || ts.isClassDeclaration(n)) return false;
  if (ts.isJsxAttribute(n)) return n.initializer ? isTaintedExpr(scope, n.initializer) : false;
  if (ts.isJsxExpression(n)) return n.expression ? isTaintedExpr(scope, n.expression) : false;
  // Generic fallback for remaining expression shapes (JSX children, sequence, …):
  // recurse structurally, still skipping types, JSDoc and nested functions.
  let tainted = false;
  n.forEachChild((child) => {
    if (!tainted && !ts.isTypeNode(child) && !ts.isJSDoc(child) && !isFunctionLikeNode(child)) {
      tainted = isTaintedExpr(scope, child);
    }
  });
  return tainted;
}

function isDynamic(node: ts.Node): boolean {
  return !(
    ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) ||
    ts.isNumericLiteral(node) || node.kind === ts.SyntaxKind.TrueKeyword ||
    node.kind === ts.SyntaxKind.FalseKeyword
  );
}

/** Binding a variable gets from an initializer / assignment right-hand side. */
function bindingForValue(scope: Scope, value: ts.Node | undefined): Binding {
  if (!value) return cleanBinding();
  const v = unwrap(value);
  const tainted = isTaintedExpr(scope, v);
  // Alias of a source root: `const m = message`, `const r = ctx.req`, `const m = event.message`.
  let sourceRoot = false;
  if (ts.isIdentifier(v)) {
    const b = lookup(scope, v.text);
    sourceRoot = b ? b.sourceRoot : SOURCE_ROOT_NAMES.has(v.text);
  } else if (ts.isPropertyAccessExpression(v) || ts.isElementAccessExpression(v)) {
    const { root, props } = propertyChain(v);
    const last = props[props.length - 1];
    sourceRoot = !!last && SOURCE_ROOT_NAMES.has(last) && !rootSourceBlocked(scope, root);
  }
  // Provably local literal/object: `const message = { content: "hi" }` shadows the source shape.
  const sourceBlocked = !tainted && (
    ts.isStringLiteral(v) || ts.isNumericLiteral(v) || ts.isNoSubstitutionTemplateLiteral(v) ||
    ts.isTemplateExpression(v) || ts.isObjectLiteralExpression(v) || ts.isArrayLiteralExpression(v) ||
    isFunctionLikeNode(v) || ts.isClassExpression(v) ||
    v.kind === ts.SyntaxKind.TrueKeyword || v.kind === ts.SyntaxKind.FalseKeyword ||
    v.kind === ts.SyntaxKind.NullKeyword ||
    (ts.isIdentifier(v) && (lookup(scope, v.text)?.sourceBlocked ?? false))
  );
  return {
    tainted, sourceRoot: sourceRoot && !sourceBlocked, sourceBlocked,
    auth: authPolarity(scope, v) === "pos",
  };
}

function bindingNames(name: ts.BindingName): string[] {
  if (ts.isIdentifier(name)) return [name.text];
  const names: string[] = [];
  for (const el of name.elements) {
    if (ts.isBindingElement(el)) names.push(...bindingNames(el.name));
  }
  return names;
}

// ---------------------------------------------------------------------------
// Discord webhook authorization context
// ---------------------------------------------------------------------------

const AUTH_CALL_RE = /^(isAdmin|hasAdmin|checkAdmin|requireAdmin|ensureAdmin|isOwner|checkOwner|requireOwner|hasPermission|hasPermissions|checkPermission|checkPermissions|requirePermission|requirePermissions|ensurePermission|verifyPermission|verifyPermissions|validatePermission|isAuthorized|checkAuthorization|authorize|guard)$/i;
const AUTH_NAME_RE = /(admin|owner|permission|authoriz|whitelist|allowlist|allowed|moderator|hasRole|roles)/i;

function calleeName(node: ts.CallExpression): string | undefined {
  const callee = unwrap(node.expression);
  if (ts.isIdentifier(callee)) return callee.text;
  if (ts.isPropertyAccessExpression(callee)) return callee.name.text;
  return undefined;
}

/** Any identifier/property name matching `re` in a subtree; string contents and nested functions excluded. */
function containsName(node: ts.Node, re: RegExp): boolean {
  let found = false;
  const scan = (n: ts.Node): void => {
    if (found || ts.isTypeNode(n) || ts.isJSDoc(n)) return;
    if (n !== node && (isFunctionLikeNode(n) || ts.isClassDeclaration(n) || ts.isClassExpression(n))) return;
    if (ts.isIdentifier(n) && re.test(n.text)) { found = true; return; }
    if (ts.isPropertyAccessExpression(n) && re.test(n.name.text)) { found = true; return; }
    if ((ts.isPropertyAssignment(n) || ts.isShorthandPropertyAssignment(n)) && re.test(nameText(n.name) ?? "")) {
      found = true; return;
    }
    n.forEachChild(scan);
  };
  scan(node);
  return found;
}

/**
 * Authorization analysis. Merely *reading* `memberPermissions`, `ownerId` or
 * `defaultMemberPermissions`, or calling a check and ignoring its result, is
 * NOT protection. Protection requires an actual authorization condition that
 * gates the webhook call (a branch that only runs when the check passed, an
 * early return/throw when it failed, a short-circuit), a recognized guard
 * call used as a statement (`requireAdmin(…)`), or a Discord-enforced
 * `defaultMemberPermissions` declaration on the enclosing command (see
 * containerHasDefaultMemberPermissions).
 */
type AuthPolarity = "pos" | "neg" | null; // pos: condition true ⇒ authorized; neg: true ⇒ unauthorized

function isOwnerComparison(node: ts.BinaryExpression): AuthPolarity {
  const eq = [ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken].includes(node.operatorToken.kind);
  const ne = [ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken].includes(node.operatorToken.kind);
  if (!eq && !ne) return null;
  const ownerSide = (n: ts.Node) => containsName(n, /owner/i);
  const idSide = (n: ts.Node) => containsName(n, /(^|[^a-z])id([^a-z]|$)|userId|authorId|memberId/i) ||
    (ts.isPropertyAccessExpression(unwrap(n)) && (unwrap(n) as ts.PropertyAccessExpression).name.text === "id");
  if (!((ownerSide(node.left) && idSide(node.right)) || (ownerSide(node.right) && idSide(node.left)))) return null;
  return eq ? "pos" : "neg";
}

/** An expression whose truth value is itself an authorization verdict. */
function isAuthAtom(scope: Scope, node: ts.Node): boolean {
  const n = unwrap(node);
  if (ts.isAwaitExpression(n)) return isAuthAtom(scope, n.expression);
  if (ts.isIdentifier(n)) return lookup(scope, n.text)?.auth ?? false;
  if (ts.isCallExpression(n)) {
    const name = calleeName(n);
    if (name && AUTH_CALL_RE.test(name)) return true;
    if (name === "has") {
      const callee = unwrap(n.expression);
      if (ts.isPropertyAccessExpression(callee)) {
        const { root, props } = propertyChain(callee.expression);
        // member.permissions.has(…), interaction.memberPermissions.has(…), perms.has(…)
        if (props.some((p) => p === "permissions" || p === "memberPermissions")) return true;
        if (ts.isIdentifier(root) && /perm/i.test(root.text)) return true;
        // member.roles.cache.has(ADMIN_ROLE_ID)
        if (props.includes("roles") && n.arguments.some((a) => containsName(a, AUTH_NAME_RE))) return true;
      }
    }
  }
  return false;
}

function authPolarity(scope: Scope, node: ts.Node): AuthPolarity {
  const n = unwrap(node);
  if (ts.isAwaitExpression(n)) return authPolarity(scope, n.expression);
  if (isAuthAtom(scope, n)) return "pos";
  if (ts.isPrefixUnaryExpression(n) && n.operator === ts.SyntaxKind.ExclamationToken) {
    const inner = authPolarity(scope, n.operand);
    return inner === "pos" ? "neg" : inner === "neg" ? "pos" : null;
  }
  if (ts.isBinaryExpression(n)) {
    const op = n.operatorToken.kind;
    if (op === ts.SyntaxKind.AmpersandAmpersandToken) {
      const l = authPolarity(scope, n.left), r = authPolarity(scope, n.right);
      if (l === "pos" || r === "pos") return "pos";
      if (l === "neg" || r === "neg") return "neg";
      return null;
    }
    if (op === ts.SyntaxKind.BarBarToken) {
      const l = authPolarity(scope, n.left), r = authPolarity(scope, n.right);
      if (l === "pos" && r === "pos") return "pos";
      if (l === "neg" && r === "neg") return "neg";
      return null;
    }
    const owner = isOwnerComparison(n);
    if (owner) return owner;
    // `isAdmin() === false`, `ok == true`, …
    const boolLit = (x: ts.Node) => {
      const u = unwrap(x);
      return u.kind === ts.SyntaxKind.TrueKeyword ? true
        : u.kind === ts.SyntaxKind.FalseKeyword ? false : undefined;
    };
    const eq = [ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken].includes(op);
    const ne = [ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken].includes(op);
    if (eq || ne) {
      for (const [side, other] of [[n.left, n.right], [n.right, n.left]] as const) {
        const lit = boolLit(other);
        const pol = authPolarity(scope, side);
        if (lit !== undefined && pol) {
          const truthMeansAuthorized = (pol === "pos") === lit;
          return (eq === truthMeansAuthorized) ? "pos" : "neg";
        }
      }
    }
  }
  return null;
}

const GUARD_CALL_RE = /^(require|ensure|assert|guard|authorize)/i;

/** A guard call used as a statement: `requireAdmin(interaction);` (throws/returns on failure). */
function noteGuardStatement(ctx: Ctx, node: ts.Node): void {
  if (!ts.isExpressionStatement(node)) return;
  let expr: ts.Node = unwrap(node.expression);
  if (ts.isAwaitExpression(expr)) expr = unwrap(expr.expression);
  if (!ts.isCallExpression(expr)) return;
  const name = calleeName(expr);
  if (name && GUARD_CALL_RE.test(name) && (AUTH_CALL_RE.test(name) || AUTH_NAME_RE.test(name) || name.toLowerCase() === "guard")) {
    const frame = ctx.frames[ctx.frames.length - 1];
    if (frame) frame.authSeen = true;
  }
}

function branchTerminates(node: ts.Node): boolean {
  if (ts.isReturnStatement(node) || ts.isThrowStatement(node)) return true;
  if (ts.isBlock(node)) return node.statements.some((s) => branchTerminates(s));
  if (ts.isIfStatement(node)) {
    return !!node.elseStatement && branchTerminates(node.thenStatement) && branchTerminates(node.elseStatement);
  }
  return false;
}

/**
 * `defaultMemberPermissions` / `setDefaultMemberPermissions(…)` declared on an
 * enclosing command object or class (e.g. `{ data: builder.setDefaultMemberPermissions(…),
 * async execute(interaction) { …createWebhook… } }`). Nested method bodies are
 * not searched, and neither is the whole file: an unrelated top-level command
 * definition does not protect a separate helper function.
 */
function containerHasDefaultMemberPermissions(ctx: Ctx, container: ts.Node): boolean {
  const cached = ctx.containerAuthCache.get(container);
  if (cached !== undefined) return cached;
  let found = false;
  const scan = (n: ts.Node): void => {
    if (found || ts.isTypeNode(n) || ts.isJSDoc(n)) return;
    if (n !== container && (isFunctionLikeNode(n) || ts.isClassDeclaration(n) || ts.isClassExpression(n))) return;
    // A declaration only: reading `.defaultMemberPermissions` proves nothing.
    // `null` means everyone may use the command, so it is not a restriction.
    if ((ts.isPropertyAssignment(n) || ts.isPropertyDeclaration(n)) &&
        nameText(n.name) === "defaultMemberPermissions" && n.initializer &&
        unwrap(n.initializer).kind !== ts.SyntaxKind.NullKeyword &&
        !(ts.isIdentifier(unwrap(n.initializer)) && (unwrap(n.initializer) as ts.Identifier).text === "undefined")) {
      found = true; return;
    }
    if (ts.isCallExpression(n) && calleeName(n) === "setDefaultMemberPermissions" &&
        n.arguments.length > 0 &&
        unwrap(n.arguments[0]!).kind !== ts.SyntaxKind.NullKeyword) { found = true; return; }
    n.forEachChild(scan);
  };
  scan(container);
  ctx.containerAuthCache.set(container, found);
  return found;
}

type WebhookContext = "protected" | "unprotected" | "unknown";

function webhookContext(ctx: Ctx): WebhookContext {
  const inFunction = ctx.frames.some((f) => f.isFunction);
  // Authorization evidence counts from any enclosing function (a guard in a
  // handler protects a nested callback). Module-level evidence only counts for
  // top-level code itself, not for functions merely defined after it.
  const guarded = ctx.authDepth > 0 ||
    ctx.frames.some((f) => f.authSeen && (f.isFunction || !inFunction));
  if (guarded) return "protected";
  if (ctx.containers.some((c) => containerHasDefaultMemberPermissions(ctx, c))) return "protected";
  if (ctx.frames.some((f) => f.isHandlerOrCommand)) return "unprotected";
  return "unknown";
}

const HANDLER_EVENTS = new Set(["messageCreate", "interactionCreate", "message"]);
const COMMAND_NAMES = new Set([
  "execute", "runCommand", "handleCommand", "command", "messageCreate", "interactionCreate",
  "onMessageCreate", "onInteractionCreate", "handleMessage", "handleInteraction",
]);

function functionFrame(
  node: ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration |
    ts.ConstructorDeclaration | ts.GetAccessorDeclaration | ts.SetAccessorDeclaration,
): Frame {
  const parent = node.parent;
  let name = nameText(node.name);
  let handler = false;
  if (parent && ts.isCallExpression(parent) && parent.arguments.includes(node as ts.Expression)) {
    const method = calleeName(parent);
    const first = parent.arguments[0];
    if (method && ["on", "once", "addListener", "addEventListener"].includes(method) && first) {
      if (ts.isStringLiteral(first) && HANDLER_EVENTS.has(first.text)) handler = true;
      // client.on(Events.MessageCreate, …)
      if (ts.isPropertyAccessExpression(first) && ["MessageCreate", "InteractionCreate"].includes(first.name.text)) handler = true;
    }
  } else if (parent && (ts.isPropertyAssignment(parent) || ts.isPropertyDeclaration(parent) ||
      ts.isVariableDeclaration(parent))) {
    name = name ?? nameText(parent.name);
  } else if (parent && ts.isBinaryExpression(parent)) {
    name = name ?? (ts.isIdentifier(parent.left) ? parent.left.text
      : ts.isPropertyAccessExpression(parent.left) ? parent.left.name.text : undefined);
  }
  const paramNames = node.parameters.flatMap((p) => bindingNames(p.name));
  const takesEvent = paramNames.some((p) => p === "interaction" || p === "message" || p === "msg");
  const isCommand = handler ||
    (!!name && COMMAND_NAMES.has(name)) ||
    (name === "run" && takesEvent) ||
    // A function handed the interaction/message that manages webhooks is a
    // handler/command in effect, whatever it is called. Constructors and
    // accessors are not.
    (takesEvent && !ts.isConstructorDeclaration(node) &&
      !ts.isGetAccessorDeclaration(node) && !ts.isSetAccessorDeclaration(node));
  return { isFunction: true, isHandlerOrCommand: isCommand, authSeen: false };
}

// ---------------------------------------------------------------------------
// Traversal
// ---------------------------------------------------------------------------

const ADMIN_OK_CONTEXT = /defaultMemberPermissions|userPerms|setDefaultMemberPermissions/;
const PRIVILEGED = ["GuildMembers", "MessageContent", "GuildPresences"];

export function analyzeAst(rel: string, content: string, disabled: Set<string>): Finding[] {
  const kind = rel.endsWith(".tsx") || rel.endsWith(".jsx") ? ts.ScriptKind.TSX
    : rel.endsWith(".ts") || rel.endsWith(".mts") || rel.endsWith(".cts") ? ts.ScriptKind.TS
    : ts.ScriptKind.JS;
  const sf = ts.createSourceFile(rel, content, ts.ScriptTarget.Latest, true, kind);
  const ctx: Ctx = {
    rel, sf, lines: content.split(/\r?\n/), disabled, out: [],
    discord: /discord\.js|GatewayIntentBits|PermissionFlagsBits/.test(content),
    frames: [{ isFunction: false, isHandlerOrCommand: false, authSeen: false }],
    authDepth: 0,
    containers: [],
    containerAuthCache: new WeakMap(),
  };

  const confFor = (scope: Scope, arg: ts.Node | undefined): Confidence =>
    arg && isTaintedExpr(scope, arg) ? "confirmed" : arg && isDynamic(arg) ? "medium" : "low";

  /**
   * Bind a declaration/assignment pattern. `value` is the initializer/RHS node
   * (already visited); `inherited` carries taint from an enclosing pattern.
   * Defaults in the pattern are visited here, in `scope`.
   */
  const bindPattern = (
    pattern: ts.BindingName, scope: Scope, targetScope: Scope, mode: "declare" | "assign",
    value: ts.Node | undefined, inherited: Binding,
  ): void => {
    const put = (name: string, binding: Binding): void => {
      if (mode === "declare") declare(targetScope, name, binding);
      else assignBinding(scope, name, binding);
    };
    if (ts.isIdentifier(pattern)) {
      const binding = value ? bindingForValue(scope, value) : { ...inherited };
      if (inherited.tainted) binding.tainted = true;
      if (inherited.sourceRoot && !binding.sourceBlocked) binding.sourceRoot = true;
      put(pattern.text, binding);
      return;
    }
    const v = value ? unwrap(value) : undefined;
    pattern.elements.forEach((el, index) => {
      if (!ts.isBindingElement(el)) return; // array hole
      const propName = nameText(el.propertyName) ??
        (ts.isIdentifier(el.name) ? el.name.text : undefined);
      const { subValue, childInherited } = patternChild(scope, v, inherited, propName, index);
      if (el.initializer) visit(el.initializer, scope);
      if (el.initializer && isTaintedExpr(scope, el.initializer) && ts.isIdentifier(el.name)) {
        childInherited.tainted = true;
      }
      bindPattern(el.name, scope, targetScope, mode, subValue, childInherited);
    });
  };

  /** Taint carried into one element of a destructuring pattern. */
  const patternChild = (
    scope: Scope, v: ts.Node | undefined, inherited: Binding,
    propName: string | undefined, index: number,
  ): { subValue: ts.Node | undefined; childInherited: Binding } => {
    const valueTainted = inherited.tainted || (v ? isTaintedExpr(scope, v) : false);
    const valueSourceRoot = inherited.sourceRoot ||
      (v ? bindingForValue(scope, v).sourceRoot : false);
    // Matching literal: `const { x } = { x: message.content }`, `const [a] = ["safe"]`.
    let subValue: ts.Node | undefined;
    if (v && ts.isObjectLiteralExpression(v) && propName !== undefined) {
      for (const p of v.properties) {
        if (ts.isPropertyAssignment(p) && nameText(p.name) === propName) subValue = p.initializer;
        if (ts.isShorthandPropertyAssignment(p) && p.name.text === propName) subValue = p.name;
      }
    } else if (v && ts.isArrayLiteralExpression(v)) {
      subValue = v.elements[index];
    }
    // `const { content } = message`, `const { body } = req`, `const { message } = event`.
    const fromSourceProp = valueSourceRoot && propName !== undefined && SOURCE_PROPS.has(propName);
    return {
      subValue,
      childInherited: {
        tainted: valueTainted || fromSourceProp,
        sourceRoot: propName !== undefined && SOURCE_ROOT_NAMES.has(propName) &&
          (valueSourceRoot || (v !== undefined && isSourceChain(scope, v))),
        sourceBlocked: false,
      },
    };
  };

  /** Assignment destructuring target: `({ content } = message)`, `[x, y] = pair`, `for (x of …)`. */
  const bindAssignmentPattern = (
    target: ts.Node, scope: Scope, value: ts.Node | undefined, inherited: Binding,
  ): void => {
    const t = unwrap(target);
    if (ts.isIdentifier(t)) {
      const binding = value ? bindingForValue(scope, value) : { ...inherited };
      if (inherited.tainted) binding.tainted = true;
      if (inherited.sourceRoot && !binding.sourceBlocked) binding.sourceRoot = true;
      assignBinding(scope, t.text, binding);
      return;
    }
    if (ts.isBinaryExpression(t) && t.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      // Default value in a pattern: `[x = message.content] = []`.
      visit(t.right, scope);
      const next = { ...inherited, tainted: inherited.tainted || isTaintedExpr(scope, t.right) };
      bindAssignmentPattern(t.left, scope, value, next);
      return;
    }
    const v = value ? unwrap(value) : undefined;
    if (ts.isObjectLiteralExpression(t)) {
      for (const prop of t.properties) {
        if (ts.isShorthandPropertyAssignment(prop)) {
          const { subValue, childInherited } = patternChild(scope, v, inherited, prop.name.text, 0);
          if (prop.objectAssignmentInitializer) {
            visit(prop.objectAssignmentInitializer, scope);
            if (isTaintedExpr(scope, prop.objectAssignmentInitializer)) childInherited.tainted = true;
          }
          bindAssignmentPattern(prop.name, scope, subValue, childInherited);
        } else if (ts.isPropertyAssignment(prop)) {
          const { subValue, childInherited } = patternChild(scope, v, inherited, nameText(prop.name), 0);
          bindAssignmentPattern(prop.initializer, scope, subValue, childInherited);
        } else if (ts.isSpreadAssignment(prop)) {
          const { childInherited } = patternChild(scope, v, inherited, undefined, 0);
          bindAssignmentPattern(prop.expression, scope, undefined, childInherited);
        }
      }
      return;
    }
    if (ts.isArrayLiteralExpression(t)) {
      t.elements.forEach((el, index) => {
        if (ts.isOmittedExpression(el)) return;
        const { subValue, childInherited } = patternChild(scope, v, inherited, undefined, index);
        if (ts.isSpreadElement(el)) bindAssignmentPattern(el.expression, scope, undefined, childInherited);
        else bindAssignmentPattern(el, scope, subValue, childInherited);
      });
      return;
    }
    // Property/element target: no variable binding, but visit for nested sinks.
    visit(t, scope);
  };

  const visitFunction = (
    node: ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration |
      ts.ConstructorDeclaration | ts.GetAccessorDeclaration | ts.SetAccessorDeclaration,
    enclosing: Scope,
  ): void => {
    for (const dec of ts.canHaveDecorators(node) ? ts.getDecorators(node) ?? [] : []) visit(dec, enclosing);
    // Snapshot enclosing scopes: reads see outer taint, writes stay inside.
    const fnScope = newScope(cloneChain(enclosing), "function");
    if (ts.isFunctionExpression(node) && node.name) {
      declare(fnScope, node.name.text, cleanBinding(false, true));
    }
    ctx.frames.push(functionFrame(node));
    try {
      for (const param of node.parameters) {
        for (const dec of ts.canHaveDecorators(param) ? ts.getDecorators(param) ?? [] : []) visit(dec, fnScope);
        // Provisional clean bindings shadow outer names inside defaults/body.
        for (const name of bindingNames(param.name)) {
          declare(fnScope, name, cleanBinding(SOURCE_ROOT_NAMES.has(name)));
        }
        if (param.initializer) visit(param.initializer, fnScope);
        const inherited: Binding = {
          tainted: param.initializer ? isTaintedExpr(fnScope, param.initializer) : false,
          sourceRoot: false,
          sourceBlocked: false,
        };
        bindPattern(param.name, fnScope, fnScope, "declare", param.initializer, inherited);
        // A parameter named message/interaction/req is a source root even with a clean default.
        if (ts.isIdentifier(param.name) && SOURCE_ROOT_NAMES.has(param.name.text)) {
          const b = fnScope.vars.get(param.name.text);
          if (b) { b.sourceRoot = true; b.sourceBlocked = false; }
        }
      }
      if (node.body) visit(node.body, fnScope);
    } finally {
      ctx.frames.pop();
    }
  };

  const visitVariableDeclarationList = (list: ts.VariableDeclarationList, scope: Scope): void => {
    const isVar = !(list.flags & ts.NodeFlags.Let) && !(list.flags & ts.NodeFlags.Const);
    let target = scope;
    if (isVar) while (target.kind === "block" && target.parent) target = target.parent;
    for (const decl of list.declarations) {
      const names = bindingNames(decl.name);
      // Provisional bindings shadow outer names for the initializer/closure;
      // a bare `var x;` redeclaration keeps the existing binding.
      for (const name of names) {
        if (!isVar || decl.initializer || !target.vars.has(name)) {
          declare(target, name, cleanBinding());
        }
      }
      if (decl.initializer) visit(decl.initializer, scope);
      if (decl.initializer || !isVar) {
        bindPattern(decl.name, scope, target, "declare", decl.initializer, cleanBinding());
      }
    }
  };

  const checkCall = (node: ts.CallExpression, scope: Scope): void => {
    const exprText = node.expression.getText(sf);
    const arg0 = node.arguments[0];
    const conf = confFor(scope, arg0);

    if (exprText === "eval" || /(^|\.)runIn(New)?Context$/.test(exprText)) {
      if (arg0 && isDynamic(arg0)) {
        push(ctx, node, "dynamic-code-eval", "high", conf, "injection",
          "تنفيذ كود ديناميكي (eval)",
          conf === "confirmed"
            ? "eval بيتنفذ على مدخل مستخدم مباشرة — تنفيذ كود عن بُعد مؤكد."
            : "eval بيتنفذ على قيمة متغيرة؛ لو وصلها مدخل مستخدم فده تنفيذ كود عن بُعد.",
          "شيل eval واكتب منطق صريح أو JSON.parse للبيانات.", "CWE-95",
          "المهاجم يقدر ينفذ أي كود على السيرفر بصلاحيات البوت.");
      }
    } else if (/(^|\.)(exec|execSync)$/.test(exprText) && !/\.exec$/.test(exprText.replace(/^(child_process|childProcess|cp)\./, "")) || /^(child_process|childProcess|cp)\.(exec|execSync)$/.test(exprText) || exprText === "exec" || exprText === "execSync") {
      if (arg0 && isDynamic(arg0)) {
        push(ctx, node, "child-process-input", "high", conf, "injection",
          "أمر نظام بمدخلات متغيرة",
          conf === "confirmed" ? "أمر shell بيتبني من مدخل مستخدم — حقن أوامر مؤكد." : "أمر shell بيتبني من قيمة متغيرة (shell بيفسر ; و && و $()).",
          "استخدم execFile بوسائط منفصلة من غير shell، وقائمة مسموحة للمدخلات.", "CWE-78");
      }
    } else if (/(^|\.)(spawn|spawnSync|execFile|execFileSync)$/.test(exprText)) {
      const optsText = node.arguments.map((a) => a.getText(sf)).join(" ");
      if (/shell\s*:\s*true/.test(optsText) && arg0 && isDynamic(arg0)) {
        push(ctx, node, "child-process-input", "high", conf, "injection",
          "spawn/execFile مع shell: true ومدخلات متغيرة",
          "تفعيل shell مع أمر متغير بيرجع خطر حقن الأوامر حتى مع execFile.",
          "شيل shell: true ومرر الوسائط كمصفوفة منفصلة.", "CWE-78");
      }
    } else if (/(^|\.)(query|execute|raw)$/.test(exprText)) {
      if (arg0 && isDynamic(arg0) && /SELECT|INSERT|UPDATE|DELETE|WHERE/i.test(arg0.getText(sf))) {
        push(ctx, node, "sql-string-concat", "high", conf, "injection",
          "استعلام SQL مبني بجمع نصوص",
          conf === "confirmed" ? "مدخل مستخدم بيتركب جوه SQL مباشرة — حقن SQL مؤكد." : "SQL بيتركب من قيم متغيرة بدل معاملات مجهزة.",
          "استخدم parameterized queries (placeholders) أو ORM.", "CWE-89");
      }
    } else if (/^(fetch|axios(\.(get|post|put|delete|request))?|got|request)$/.test(exprText) || /\.(get|post)$/.test(exprText) && /axios|http/.test(exprText)) {
      if (arg0 && isTaintedExpr(scope, arg0)) {
        push(ctx, node, "ssrf-user-url", "high", "confirmed", "injection",
          "طلب شبكة لرابط من مدخل مستخدم (SSRF)",
          "رابط الطلب جاي من المستخدم من غير تحقق؛ ممكن يوصل لخدمات داخلية أو metadata السحابة.",
          "تحقق من الرابط بقائمة نطاقات مسموحة، وامنع عناوين IP الخاصة/الداخلية.", "CWE-918");
      }
    } else if (/\.(redirect)$/.test(exprText)) {
      if (arg0 && isTaintedExpr(scope, arg0)) {
        push(ctx, node, "open-redirect", "medium", "confirmed", "injection",
          "إعادة توجيه لرابط من مدخل مستخدم",
          "وجهة إعادة التوجيه من المستخدم؛ بتتستخدم في تصيّد موثوق الشكل.",
          "اسمح بمسارات داخلية بس أو قائمة نطاقات موثوقة.", "CWE-601");
      }
    } else if (/(^|\.)(readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync|sendFile)$/.test(exprText)) {
      if (arg0 && isTaintedExpr(scope, arg0)) {
        push(ctx, node, "path-traversal", "high", "confirmed", "injection",
          "وصول لملفات بمسار من مدخل مستخدم",
          "مسار الملف جاي من المستخدم؛ ../ ممكن تطلع بره المجلد المقصود وتقرأ .env مثلًا.",
          "ابنِ المسار جوه مجلد أساسي ثابت وتحقق إن الناتج لسه جواه (path.resolve + startsWith).", "CWE-22");
      }
    } else if (/(unserialize|deserialize)$/.test(exprText) || /yaml\.load$/.test(exprText) || /load\(.*Loader/.test(exprText)) {
      if (arg0 && isDynamic(arg0)) {
        push(ctx, node, "unsafe-deserialization", "high", conf, "injection",
          "فك تسلسل غير آمن",
          "فك تسلسل بيانات متغيرة بمكتبة ممكن تنفذ كود (node-serialize / yaml.load من غير schema آمن).",
          "استخدم JSON.parse أو yaml.load بـ CORE_SCHEMA، وما تفكش تسلسل مدخل مستخدم أبدًا.", "CWE-502");
      }
    } else if (node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      if (arg0 && isDynamic(arg0)) {
        push(ctx, node, "dynamic-import-input", "medium", conf, "injection",
          "استيراد ديناميكي بمدخل متغير",
          "import() بمسار متغير؛ لو المسار من مستخدم ممكن يحمّل وحدات غير مقصودة.",
          "استخدم قائمة وحدات مسموحة ثابتة.", "CWE-470");
      }
    } else if (/\.login$/.test(exprText)) {
      if (arg0 && ts.isStringLiteral(arg0) && arg0.text.length >= 10 && !/your|example|placeholder/i.test(arg0.text)) {
        push(ctx, node, "discord-login-literal", "high", "confirmed", "discord",
          "تسجيل دخول البوت بتوكن ثابت",
          "client.login() واخدة نص ثابت — التوكن موجود في الكود.",
          "استخدم client.login(process.env.DISCORD_TOKEN).", "CWE-798");
      }
    } else if (/\.(createWebhook|fetchWebhooks|deleteWebhook)$/.test(exprText) || /webhooks\.create$/.test(exprText)) {
      const context = webhookContext(ctx);
      if (context === "unprotected") {
        push(ctx, node, "discord-webhook-management", "medium", "medium", "discord",
          "إنشاء/إدارة Webhooks من البوت",
          "البوت بينشئ أو يدير webhooks جوه handler/أمر من غير فحص صلاحية واضح في الدالة المحيطة (no authorization check in the enclosing function)؛ أي عضو ممكن يستغلها للسبام/الانتحال.",
          "قيّد الأمر بصلاحية ManageWebhooks أو Administrator، وسجّل كل عملية.", "CWE-862");
      } else if (context === "unknown") {
        push(ctx, node, "discord-webhook-management", "low", "low", "discord",
          "إنشاء/إدارة Webhooks من البوت",
          "البوت بينشئ أو يدير webhooks، وسياق التفويض غير معروف (authorization context unknown): مفيش handler أو فحص صلاحية واضح حوالين الاستدعاء، فراجع بنفسك إن الوصول مقيّد.",
          "قيّد الأمر بصلاحية ManageWebhooks أو Administrator، وسجّل كل عملية.", "CWE-862");
      }
      // protected: authorization evidence in the enclosing function/command — no finding.
    } else if (/\.(send|reply|edit)$/.test(exprText)) {
      const text = node.getText(sf);
      if (/@(everyone|here)\b/.test(text)) {
        push(ctx, node, "discord-everyone-abuse", "medium", "high", "discord",
          "منشن @everyone / @here في رسائل البوت",
          "البوت بيبعت منشن جماعي؛ إساءة استخدامه بتزعج الأعضاء وممكن تعرض البوت لقيود.",
          "قيّده بأمر صريح وصلاحية إدارية، واضبط allowedMentions.", "CWE-400");
      }
    }
  };

  function visit(node: ts.Node, scope: Scope): void {
    noteGuardStatement(ctx, node);
    if (ts.isTypeNode(node) || ts.isJSDoc(node) || ts.isInterfaceDeclaration(node) ||
        ts.isTypeAliasDeclaration(node)) return;

    if (ts.isSourceFile(node)) {
      for (const stmt of node.statements) visit(stmt, scope);
      return;
    }
    if (isFunctionLikeNode(node)) {
      // A function declaration's name is bound in the enclosing scope.
      if (ts.isFunctionDeclaration(node) && node.name) {
        declare(scope, node.name.text, cleanBinding(false, true));
      }
      visitFunction(node, scope);
      return;
    }
    if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) {
      if (node.name) declare(scope, node.name.text, cleanBinding(false, true));
      for (const dec of ts.canHaveDecorators(node) ? ts.getDecorators(node) ?? [] : []) visit(dec, scope);
      for (const heritage of node.heritageClauses ?? []) {
        for (const type of heritage.types) visit(type.expression, scope);
      }
      ctx.containers.push(node);
      try {
        for (const member of node.members) visit(member, scope);
      } finally {
        ctx.containers.pop();
      }
      return;
    }
    if (ts.isClassStaticBlockDeclaration(node)) {
      ctx.frames.push({ isFunction: true, isHandlerOrCommand: false, authSeen: false });
      try {
        visit(node.body, newScope(cloneChain(scope), "function"));
      } finally {
        ctx.frames.pop();
      }
      return;
    }
    if (ts.isPropertyDeclaration(node)) {
      if (node.initializer) {
        // Field initializers run per instance, like a function body.
        ctx.frames.push({ isFunction: true, isHandlerOrCommand: false, authSeen: false });
        try {
          visit(node.initializer, cloneChain(scope));
        } finally {
          ctx.frames.pop();
        }
      }
      return;
    }
    if (ts.isBlock(node) || ts.isModuleBlock(node) || ts.isCaseBlock(node)) {
      const blockScope = newScope(scope, "block");
      const statements = ts.isCaseBlock(node) ? node.clauses : node.statements;
      for (const stmt of statements) visit(stmt, blockScope);
      return;
    }
    if (ts.isModuleDeclaration(node)) {
      if (node.name && ts.isIdentifier(node.name)) declare(scope, node.name.text, cleanBinding(false, true));
      if (node.body) visit(node.body, scope);
      return;
    }
    if (ts.isVariableStatement(node)) {
      visitVariableDeclarationList(node.declarationList, scope);
      return;
    }
    if (ts.isImportDeclaration(node)) {
      const clause = node.importClause;
      if (clause?.name) declare(scope, clause.name.text, cleanBinding());
      const bindings = clause?.namedBindings;
      if (bindings && ts.isNamespaceImport(bindings)) declare(scope, bindings.name.text, cleanBinding());
      if (bindings && ts.isNamedImports(bindings)) {
        for (const el of bindings.elements) declare(scope, el.name.text, cleanBinding());
      }
      return;
    }
    if (ts.isImportEqualsDeclaration(node)) {
      declare(scope, node.name.text, cleanBinding());
      return;
    }
    if (ts.isEnumDeclaration(node)) {
      declare(scope, node.name.text, cleanBinding(false, true));
      for (const member of node.members) if (member.initializer) visit(member.initializer, scope);
      return;
    }
    if (ts.isIfStatement(node)) {
      visit(node.expression, scope);
      const polarity = authPolarity(scope, node.expression);
      const pre = snapshotChain(scope);
      if (polarity === "pos") ctx.authDepth++;
      try { visit(node.thenStatement, scope); } finally { if (polarity === "pos") ctx.authDepth--; }
      const thenState = snapshotChain(scope);
      restoreChain(pre);
      let elseState = pre;
      if (node.elseStatement) {
        if (polarity === "neg") ctx.authDepth++;
        try { visit(node.elseStatement, scope); } finally { if (polarity === "neg") ctx.authDepth--; }
        elseState = snapshotChain(scope);
      }
      const states: Snapshot[] = [];
      if (!branchTerminates(node.thenStatement)) states.push(thenState);
      if (!node.elseStatement || !branchTerminates(node.elseStatement)) states.push(elseState);
      mergeChains(states.length > 0 ? states : [pre]);
      // Early-return/throw guard: `if (!isAdmin(member)) return;` (or the
      // mirror `if (isAdmin(member)) {…} else return;`) protects what follows.
      // Merely mentioning permissions/owner in the condition does not.
      if ((branchTerminates(node.thenStatement) && polarity === "neg") ||
          (!!node.elseStatement && branchTerminates(node.elseStatement) && polarity === "pos")) {
        const frame = ctx.frames[ctx.frames.length - 1];
        if (frame) frame.authSeen = true;
      }
      return;
    }
    if (ts.isConditionalExpression(node)) {
      visit(node.condition, scope);
      const polarity = authPolarity(scope, node.condition);
      const pre = snapshotChain(scope);
      if (polarity === "pos") ctx.authDepth++;
      try { visit(node.whenTrue, scope); } finally { if (polarity === "pos") ctx.authDepth--; }
      const trueState = snapshotChain(scope);
      restoreChain(pre);
      if (polarity === "neg") ctx.authDepth++;
      try { visit(node.whenFalse, scope); } finally { if (polarity === "neg") ctx.authDepth--; }
      mergeChains([trueState, snapshotChain(scope)]);
      return;
    }
    if (ts.isWhileStatement(node)) {
      visit(node.expression, scope);
      const pre = snapshotChain(scope);
      if (authPolarity(scope, node.expression) === "pos") ctx.authDepth++;
      try { visit(node.statement, scope); } finally {
        if (authPolarity(scope, node.expression) === "pos") ctx.authDepth--;
      }
      mergeChains([pre, snapshotChain(scope)]); // body may run zero times
      return;
    }
    if (ts.isDoStatement(node)) {
      visit(node.statement, scope);
      visit(node.expression, scope);
      return;
    }
    if (ts.isForStatement(node)) {
      const loopScope = newScope(scope, "block");
      if (node.initializer) {
        if (ts.isVariableDeclarationList(node.initializer)) visitVariableDeclarationList(node.initializer, loopScope);
        else visit(node.initializer, loopScope);
      }
      if (node.condition) visit(node.condition, loopScope);
      const pre = snapshotChain(loopScope);
      visit(node.statement, loopScope);
      if (node.incrementor) visit(node.incrementor, loopScope);
      mergeChains([pre, snapshotChain(loopScope)]);
      return;
    }
    if (ts.isForInStatement(node) || ts.isForOfStatement(node)) {
      const loopScope = newScope(scope, "block");
      visit(node.expression, loopScope);
      const inherited: Binding = {
        tainted: isTaintedExpr(loopScope, node.expression),
        sourceRoot: false,
        sourceBlocked: false,
      };
      if (ts.isVariableDeclarationList(node.initializer)) {
        for (const decl of node.initializer.declarations) {
          for (const name of bindingNames(decl.name)) {
            declare(loopScope, name, cleanBinding(SOURCE_ROOT_NAMES.has(name)));
          }
          bindPattern(decl.name, loopScope, loopScope, "declare", undefined, inherited);
        }
      } else if (ts.isIdentifier(node.initializer) || ts.isObjectLiteralExpression(node.initializer) ||
          ts.isArrayLiteralExpression(node.initializer)) {
        bindAssignmentPattern(node.initializer, loopScope, undefined, inherited);
      } else {
        visit(node.initializer, loopScope);
      }
      const pre = snapshotChain(loopScope);
      visit(node.statement, loopScope);
      mergeChains([pre, snapshotChain(loopScope)]);
      return;
    }
    if (ts.isTryStatement(node)) {
      const pre = snapshotChain(scope);
      visit(node.tryBlock, scope);
      const tryState = snapshotChain(scope);
      restoreChain(pre);
      if (node.catchClause) {
        visit(node.catchClause, scope);
        mergeChains([pre, tryState, snapshotChain(scope)]);
      } else {
        mergeChains([pre, tryState]);
      }
      if (node.finallyBlock) visit(node.finallyBlock, scope);
      return;
    }
    if (ts.isCatchClause(node)) {
      const catchScope = newScope(scope, "block");
      if (node.variableDeclaration) {
        for (const name of bindingNames(node.variableDeclaration.name)) {
          declare(catchScope, name, cleanBinding(false, true));
        }
      }
      visit(node.block, catchScope);
      return;
    }
    if (ts.isSwitchStatement(node)) {
      visit(node.expression, scope);
      const pre = snapshotChain(scope);
      visit(node.caseBlock, scope);
      mergeChains([pre, snapshotChain(scope)]); // no case may match
      return;
    }
    if (ts.isBinaryExpression(node) && ASSIGNMENT_OPS.has(node.operatorToken.kind)) {
      const op = node.operatorToken.kind;
      // innerHTML / outerHTML assignment (checked against pre-assignment taint).
      if (op === ts.SyntaxKind.EqualsToken) {
        const left = node.left.getText(sf);
        if (/\.(innerHTML|outerHTML)$/.test(left) && isDynamic(node.right)) {
          push(ctx, node, "xss-innerhtml", "medium", confFor(scope, node.right), "injection",
            "حقن HTML مباشر (innerHTML)",
            "innerHTML بقيمة متغيرة ممكن ينفذ سكربتات لو فيها محتوى مستخدم (XSS).",
            "استخدم textContent أو عقّم HTML قبل الإدخال.", "CWE-79");
        }
      }
      // Visit a property/element target's object/index for nested sinks; an
      // identifier or destructuring target is a binding, not a reference.
      if (ts.isPropertyAccessExpression(node.left)) visit(node.left.expression, scope);
      else if (ts.isElementAccessExpression(node.left)) {
        visit(node.left.expression, scope);
        visit(node.left.argumentExpression, scope);
      }
      visit(node.right, scope);
      if (ts.isIdentifier(node.left)) {
        const name = node.left.text;
        if (op === ts.SyntaxKind.EqualsToken) {
          // Reassignment to a clean value clears taint; to a tainted value sets it.
          assignBinding(scope, name, bindingForValue(scope, node.right));
        } else if (op === ts.SyntaxKind.PlusEqualsToken ||
            op === ts.SyntaxKind.BarBarEqualsToken || op === ts.SyntaxKind.QuestionQuestionEqualsToken ||
            op === ts.SyntaxKind.AmpersandAmpersandEqualsToken) {
          const prev = lookup(scope, name);
          const next = bindingForValue(scope, node.right);
          assignBinding(scope, name, {
            tainted: (prev?.tainted ?? false) || next.tainted,
            sourceRoot: prev?.sourceRoot ?? false,
            sourceBlocked: (prev?.sourceBlocked ?? false) && next.sourceBlocked,
          });
        }
        // Other compound assignments (-=, *=, …) produce numbers; taint is left as-is.
      } else if (op === ts.SyntaxKind.EqualsToken &&
          (ts.isObjectLiteralExpression(node.left) || ts.isArrayLiteralExpression(node.left))) {
        bindAssignmentPattern(node.left, scope, node.right, cleanBinding());
      }
      return;
    }
    if (ts.isBinaryExpression(node) &&
        (node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken ||
         node.operatorToken.kind === ts.SyntaxKind.BarBarToken ||
         node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)) {
      visit(node.left, scope);
      const pre = snapshotChain(scope);
      // `isAdmin() && channel.createWebhook(…)` / `!isAdmin() || channel.createWebhook(…)`
      const leftPolarity = authPolarity(scope, node.left);
      const rightGuarded =
        (node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken && leftPolarity === "pos") ||
        (node.operatorToken.kind === ts.SyntaxKind.BarBarToken && leftPolarity === "neg");
      if (rightGuarded) ctx.authDepth++;
      try { visit(node.right, scope); } finally { if (rightGuarded) ctx.authDepth--; }
      mergeChains([pre, snapshotChain(scope)]); // right side may not run
      return;
    }
    if (ts.isCallExpression(node)) {
      checkCall(node, scope);
      visit(node.expression, scope);
      for (const arg of node.arguments) visit(arg, scope);
      return;
    }
    if (ts.isNewExpression(node)) {
      if (node.expression.getText(sf) === "Function") {
        const arg = node.arguments?.[node.arguments.length - 1];
        if (arg && isDynamic(arg)) {
          push(ctx, node, "dynamic-code-eval", "high", confFor(scope, arg), "injection",
            "تنفيذ كود ديناميكي (new Function)",
            "new Function بينفذ نص ككود؛ خطر لو النص متأثر بمدخل مستخدم.",
            "شيله واكتب منطق صريح.", "CWE-95");
        }
      }
      visit(node.expression, scope);
      for (const arg of node.arguments ?? []) visit(arg, scope);
      return;
    }
    if (ts.isObjectLiteralExpression(node)) {
      ctx.containers.push(node);
      try {
        for (const prop of node.properties) visit(prop, scope);
      } finally {
        ctx.containers.pop();
      }
      return;
    }
    if (ts.isPropertyAssignment(node)) {
      if (ts.isComputedPropertyName(node.name)) visit(node.name.expression, scope);
      visit(node.initializer, scope);
      return;
    }
    if (ts.isShorthandPropertyAssignment(node)) {
      if (node.objectAssignmentInitializer) visit(node.objectAssignmentInitializer, scope);
      return;
    }
    if (ts.isPropertyAccessExpression(node)) {
      // Discord: privileged intents + Administrator request (not command requirement)
      if (ctx.discord) {
        const name = node.name.text;
        if (PRIVILEGED.includes(name) && /GatewayIntentBits|IntentsBitField\.Flags|Intents\.FLAGS/.test(node.expression.getText(sf))) {
          push(ctx, node, "discord-privileged-intents", "info", "confirmed", "discord",
            `Intent مميز: ${name}`,
            `البوت طالب ${name} — intent مميز محتاج تفعيل ومراجعة من Discord عند النمو، وبيجمع بيانات حساسة.`,
            "اطلبه بس لو الميزة محتاجاه فعلًا، واشرح للمستخدمين سبب جمعه.", "CWE-359");
        }
        if (name === "Administrator" && /PermissionFlagsBits|PermissionsBitField\.Flags/.test(node.expression.getText(sf))) {
          const lineText = ctx.lines[loc(ctx, node).line - 1] ?? "";
          const parentText = node.parent ? node.parent.getText(sf) : "";
          if (!ADMIN_OK_CONTEXT.test(lineText) && !/\.has\(|permissions\.has/.test(parentText)) {
            push(ctx, node, "discord-administrator-permission", "info", "high", "discord",
              "طلب صلاحية Administrator",
              "البوت بيطلب Administrator الكاملة؛ تسرب التوكن = سيطرة على السيرفر كله. (اشتراطها لتشغيل أمر إداري مش متعلم هنا.)",
              "اطلب أقل صلاحيات لازمة بس، خصوصًا في رابط الدعوة.", "CWE-250");
          }
        }
      }
      visit(node.expression, scope);
      return;
    }
    if (ts.isTemplateExpression(node)) {
      for (const span of node.templateSpans) visit(span.expression, scope);
      return;
    }
    if (ts.isTaggedTemplateExpression(node)) {
      visit(node.tag, scope);
      visit(node.template, scope);
      return;
    }
    // Generic traversal, in source order. Property names, type nodes and
    // literal contents are not references and produce no findings.
    node.forEachChild((child) => visit(child, scope));
  }

  visit(sf, newScope(null, "module"));

  // Discord: sensitive command handlers without any permission check in file (heuristic, low confidence)
  if (ctx.discord && /(ban|kick|purge|nuke|eval|restart|shutdown)/i.test(content) &&
      /(messageCreate|interactionCreate|commands?\.(set|get)|case\s+['"])/.test(content) &&
      !/permissions\.has|memberPermissions\.has|defaultMemberPermissions|setDefaultMemberPermissions|hasPermission|isAdmin|requireAdmin|ensureAdmin/.test(content)) {
    push(ctx, sf, "discord-missing-authorization", "medium", "low", "discord",
      "أوامر حساسة من غير فحص صلاحية واضح",
      "الملف فيه أوامر حساسة (ban/kick/purge/eval...) ومفيش فحص صلاحية واضح في نفس الملف. ممكن يكون الفحص في ملف تاني — راجع بنفسك.",
      "اتأكد إن كل أمر حساس بيتحقق من صلاحية العضو قبل التنفيذ.", "CWE-862");
    const f = ctx.out[ctx.out.length - 1];
    if (f) { f.line = 1; f.column = 1; f.snippet = undefined; }
  }
  return ctx.out;
}
