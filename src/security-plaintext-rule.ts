// `security.plaintext-transport-literal` reports remote HTTP URLs in supported requests and client configuration.
//
// It follows literal URL text through supported arguments, named values, URL and Request wrappers, and client options.
// For example, a fixed remote host in a URL template can report even when the path is supplied at runtime.
//
// Loopback, unspecified, link-local and known metadata hosts stay quiet. A host that cannot be traced to literal text also stays quiet.
import { isIP } from "node:net";
import type { SourceFile } from "./discovery.ts";
import { makeFinding } from "./findings.ts";
import { findingLocation, MAX_NAME_HOPS, ScopeReader, scopeRoots, syntax, unwrap, walkScope } from "./security-rubric-scopes.ts";
import type { TsNode, TsSourceFile } from "./security-rubric-scopes.ts";
import type { Finding } from "./types.ts";

const typescriptSyntax = syntax();

const SCHEME = "http://";
// HTTP verbs the client libraries expose as methods that take the URL first.
const VERBS = ["delete", "get", "head", "options", "patch", "post", "put"];
// Calls that take the URL, or an options object holding it, as their first argument.
const URL_FIRST_CALLS = new Set([
  "axios",
  "fetch",
  "globalThis.fetch",
  "got",
  "http.get",
  "http.request",
  "ky",
  "node-fetch",
  "self.fetch",
  "undici.fetch",
  "undici.request",
  "undici.stream",
  "window.fetch",
  "axios.request",
  ...["axios", "got", "ky", "superagent"].flatMap((library) => VERBS.map((verb) => `${library}.${verb}`)),
]);
// Calls that build a client from options whose base URL every request the client sends starts with.
const CLIENT_CONSTRUCTORS = new Set(["axios.create", "got.extend", "ky.create", "ky.extend"]);
// Option names that hold a request URL or the base URL a client adds to each request.
const URL_OPTIONS = new Set(["baseURL", "prefixUrl", "url"]);
// Constructors whose first argument becomes the URL they describe.
const URL_WRAPPERS = new Set(["Request", "URL"]);
// Characters that show a host built from a template or format placeholder rather than written out.
const PLACEHOLDER_CHARACTERS = new Set("%{}$<> ");
// Hosts that stay on the machine or reach the cloud metadata service on its local link.
const LOCAL_HOSTS = new Set(["0.0.0.0", "localhost", "metadata", "metadata.google.internal"]);
const LOCAL_HOST_PREFIXES = ["127.", "169.254."];
// What the finding tells the user to do instead.
const REMEDIATION =
  "Use https:// for remote endpoints; keep http:// for loopback and metadata addresses, or for a network path you have confirmed is private and trusted.";

/**
 * Report each HTTP request in a file whose URL is `http://` text naming a remote host.
 * Invariant: the caller supplies a clean parse and owns recovery when a rule traversal fails.
 *
 * @param file - discovered file whose display path the findings carry
 * @param sourceFile - the run's shared parse of the file
 * @param findings - accumulator that receives one finding per reported request
 * @returns Nothing. A file with no `http://` text adds no findings.
 */
export function analysePlaintextTransport(file: SourceFile, sourceFile: TsSourceFile, findings: Finding[]): void {
  if (!sourceFile.text.toLowerCase().includes(SCHEME)) {
    return;
  }
  const reader = new UrlReader(new ScopeReader(sourceFile));
  for (const scope of scopeRoots(sourceFile)) {
    walkScope(scope, (node) => {
      const request = typescriptSyntax.isCallExpression(node) ? reader.request(node) : undefined;
      const host = request ? reader.remoteHost(request.url) : undefined;
      if (request && host !== undefined) {
        findings.push(plaintextFinding(file, findingLocation(sourceFile, node), request.sink, host));
      }
    });
  }
}

/**
 * Recognizes request APIs and configured clients using the file's import aliases and local bindings.
 * Resolves only enough URL text to name a host for the finding, without copying credentials or path details into the report.
 */
class UrlReader {
  /**
   * Prepare to read one file's requests.
   *
   * @param scopes - name reader for the file
   */
  public constructor(private readonly scopes: ScopeReader) {}

  /**
   * Select the URL input of a supported request API or client constructor.
   *
   * @param call - any call expression
   * @returns The sink's name and URL or options argument, or undefined when the call has no supported URL input.
   */
  public request(call: import("typescript").CallExpression): { sink: string; url: TsNode } | undefined {
    const [first] = call.arguments;
    if (!first) {
      return undefined;
    }
    const sink = this.scopes.qualifiedName(call.expression);
    if (sink !== undefined && (URL_FIRST_CALLS.has(sink) || CLIENT_CONSTRUCTORS.has(sink))) {
      return { sink, url: first };
    }
    return this.isClientCall(call.expression) ? { sink: sink ?? "client", url: first } : undefined;
  }

  /**
   * Name the remote host a URL argument's literal text names over plain HTTP.
   *
   * @param url - a URL, a `URL` or `Request` object, or an options object holding `url`, `baseURL` or `prefixUrl`
   * @returns The lower-case host; undefined for another scheme, a host the literal text does not hold, or a local host.
   */
  public remoteHost(url: TsNode): string | undefined {
    for (const candidate of this.urlValues(url, MAX_NAME_HOPS)) {
      const text = this.leadingText(candidate, MAX_NAME_HOPS);
      const host = text === undefined ? undefined : httpLiteralHost(text);
      if (host !== undefined && !isLocalOnlyHost(host)) {
        return host;
      }
    }
    return undefined;
  }

  /**
   * Say whether a callee calls a client one of `CLIENT_CONSTRUCTORS` built, or one of its verbs.
   *
   * @param callee - the called expression
   * @returns True for `client(...)` and `client.get(...)` style calls on such a client.
   */
  private isClientCall(callee: TsNode): boolean {
    const node = unwrap(callee);
    if (typescriptSyntax.isPropertyAccessExpression(node) && VERBS.includes(node.name.text)) {
      return this.isClient(node.expression, MAX_NAME_HOPS);
    }
    return this.isClient(node, MAX_NAME_HOPS);
  }

  /**
   * Say whether an expression is a client a client constructor returned.
   *
   * @param expr - a callee or receiver
   * @param hops - how many more names may be followed
   * @returns True for a client constructor call, or a name given one.
   */
  private isClient(expr: TsNode, hops: number): boolean {
    const node = unwrap(expr);
    if (typescriptSyntax.isCallExpression(node)) {
      return CLIENT_CONSTRUCTORS.has(this.scopes.qualifiedName(node.expression) ?? "");
    }
    const assigned = typescriptSyntax.isIdentifier(node) && hops > 0 ? this.scopes.valueOf(node.text, node) : undefined;
    return assigned !== undefined && this.isClient(assigned, hops - 1);
  }

  /**
   * List the values that may hold a request's URL: the argument itself, or each URL option of an options object.
   *
   * @param url - the URL or options argument
   * @param hops - how many more names may be followed
   * @returns The URL option values of an object literal, or the argument itself for anything else.
   */
  private urlValues(url: TsNode, hops: number): TsNode[] {
    const node = unwrap(url);
    if (typescriptSyntax.isIdentifier(node) && hops > 0) {
      const assigned = this.scopes.valueOf(node.text, node);
      if (assigned && typescriptSyntax.isObjectLiteralExpression(unwrap(assigned))) {
        return this.urlValues(assigned, hops - 1);
      }
    }
    if (!typescriptSyntax.isObjectLiteralExpression(node)) {
      return [node];
    }
    return node.properties.flatMap((property) => {
      const name = property.name && typescriptSyntax.isIdentifier(property.name) ? property.name.text : "";
      if (!URL_OPTIONS.has(name)) {
        return [];
      }
      return typescriptSyntax.isPropertyAssignment(property) ? [property.initializer] : typescriptSyntax.isShorthandPropertyAssignment(property) ? [property.name] : [];
    });
  }

  /**
   * Give the literal text an expression starts with.
   *
   * @param expr - URL expression or part of one
   * @param hops - how many more names may be followed
   * @returns The text of a string literal, of a template's literal head, of the left side of `+`, of a `URL` or
   * `Request` built from one, of `.toString()` or `.href` on one, or of the one value a name is given; undefined when
   * the start is not literal text. Text a template or `+` continues ends in a placeholder brace, so a host cut short
   * there never reads as complete.
   */
  private leadingText(expr: TsNode, hops: number): string | undefined {
    const node = unwrap(expr);
    if (typescriptSyntax.isStringLiteralLike(node)) {
      return node.text;
    }
    if (typescriptSyntax.isTemplateExpression(node)) {
      return `${node.head.text}{`;
    }
    if (typescriptSyntax.isBinaryExpression(node) && node.operatorToken.kind === typescriptSyntax.SyntaxKind.PlusToken) {
      const left = this.leadingText(node.left, hops);
      return left === undefined ? undefined : `${left}{`;
    }
    if (typescriptSyntax.isIdentifier(node)) {
      const assigned = hops > 0 ? this.scopes.valueOf(node.text, node) : undefined;
      return assigned ? this.leadingText(assigned, hops - 1) : undefined;
    }
    return this.wrappedText(node, hops);
  }

  /**
   * Give the literal text a URL object or its spelling as a string starts with.
   *
   * @param node - an expression with wrappers removed
   * @param hops - how many more names may be followed
   * @returns The text of a `new URL()` or `new Request()` call, or of `.href` or `.toString()` on a URL expression;
   * undefined for anything else.
   */
  private wrappedText(node: TsNode, hops: number): string | undefined {
    if (typescriptSyntax.isNewExpression(node)) {
      return this.constructedText(node, hops);
    }
    if (typescriptSyntax.isPropertyAccessExpression(node) && node.name.text === "href") {
      return this.leadingText(node.expression, hops);
    }
    const callee = typescriptSyntax.isCallExpression(node) ? unwrap(node.expression) : undefined;
    if (callee && typescriptSyntax.isPropertyAccessExpression(callee) && callee.name.text === "toString") {
      return this.leadingText(callee.expression, hops);
    }
    return undefined;
  }

  /**
   * Give the literal text a `new URL()` or `new Request()` call's URL starts with.
   *
   * @param construction - a `new` expression
   * @param hops - how many more names may be followed
   * @returns The first argument’s text for an absolute URL or the resolved destination for a relative URL; undefined for another
   * constructor or a URL with no literal start.
   */
  private constructedText(construction: import("typescript").NewExpression, hops: number): string | undefined {
    const wrapper = this.scopes.qualifiedName(construction.expression) ?? "";
    if (!URL_WRAPPERS.has(wrapper)) {
      return undefined;
    }
    const [input, base] = construction.arguments ?? [];
    const text = input ? this.leadingText(input, hops) : undefined;
    if (text !== undefined && /^[a-z][a-z0-9+.-]*:/i.test(text)) {
      return text;
    }
    // Request's second argument supplies options. Only URL resolves relative inputs against a base.
    if (wrapper !== "URL" || !base || text === undefined || text.startsWith("{")) return text;
    const origin = this.leadingText(base, hops);
    if (origin === undefined) return undefined;
    try {
      return new URL(text, origin).href;
    } catch {
      return undefined;
    }
  }
}

/**
 * Give the host written in `http://` URL text, without user information or port.
 *
 * @param text - literal text the URL starts with
 * @returns The lower-case host; undefined for another scheme, an empty host, or a host built from a placeholder.
 */
function httpLiteralHost(text: string): string | undefined {
  if (text.slice(0, SCHEME.length).toLowerCase() !== SCHEME) {
    return undefined;
  }
  let authority = text.slice(SCHEME.length);
  for (const separator of "/?#") {
    authority = authority.split(separator, 1)[0] ?? "";
  }
  let host = authority.slice(authority.lastIndexOf("@") + 1);
  if (host.startsWith("[")) {
    host = host.includes("]") ? host.slice(1, host.indexOf("]")) : host;
  } else if (host.includes(":")) {
    host = host.slice(0, host.lastIndexOf(":"));
  }
  if (host === "" || [...host].some((character) => PLACEHOLDER_CHARACTERS.has(character))) {
    return undefined;
  }
  return host.toLowerCase();
}

/**
 * Say whether a request to a host stays on the machine or its local link.
 *
 * @param host - lower-case host
 * @returns True for loopback, unspecified or link-local addresses, localhost names and known cloud metadata names.
 */
function isLocalOnlyHost(host: string): boolean {
  const version = isIP(host);
  if (version === 6) {
    // Expanded spellings of loopback or the unspecified address must receive the same exemption as their compressed forms.
    const normalized = new URL(`http://[${host}]/`).hostname;
    return normalized === "[::]" || normalized === "[::1]" || /^\[fe[89ab][\da-f]:/.test(normalized);
  }
  return LOCAL_HOSTS.has(host) || host.endsWith(".localhost")
    || (version === 4 && LOCAL_HOST_PREFIXES.some((prefix) => host.startsWith(prefix)));
}

/**
 * Build the finding for one request sent over plain HTTP to a remote host.
 * The fingerprint identifies the line, while the column preserves separate requests on that line.
 *
 * @param file - discovered file whose display path the finding carries
 * @param location - one-based line and column where the request call starts
 * @param sink - the request call's name
 * @param host - the remote host the URL names
 * @returns The `security.plaintext-transport-literal` finding with the host and sink in its metadata.
 */
function plaintextFinding(file: SourceFile, location: { line: number; column: number }, sink: string, host: string): Finding {
  return makeFinding({
    ruleId: "security.plaintext-transport-literal",
    message: `\`${sink}(...)\` sends a request to http://${host} without TLS, so anyone on the network path can read or change it.`,
    filePath: file.displayPath,
    ...location,
    severity: "warning",
    pillar: "security",
    confidence: "medium",
    remediation: REMEDIATION,
    metadata: { host, sink },
  });
}
