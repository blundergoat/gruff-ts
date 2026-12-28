// Context-doc rules: emit findings when a function or interface comment exists but does not
// describe the WHY (complex control flow), side effects, error behavior, or public-contract
// invariants the implementation carries. Each rule reports a stable, deterministic finding.
import { type FunctionBlock } from "./blocks.ts";
import { type CommentRecord } from "./comment-scanner.ts";
import { baseComplexityMetrics } from "./complexity-metrics.ts";
import { threshold } from "./config.ts";
import { type SourceFile } from "./discovery.ts";
import { makeFinding } from "./findings.ts";
import { bodyCallsAndAssignments, bodyUsesField, callableHasOwnThrow, returnsSortedList } from "./parsed-script.ts";
import type { Config, Finding } from "./types.ts";

// Generic declaration shape used by both function and interface comment-quality rules so they can
// share `pushStaleDeclarationCommentFinding` and `pushRestatingSignatureCommentFinding` logic.
export interface CommentedDeclaration {
  kind: "function" | "interface";
  name: string;
  line: number;
  isPublic: boolean;
}

type ContextDocFindingDetails = {
  symbol: string;
  ruleId: string;
  message: string;
  remediation: string;
  metadata: Record<string, string>;
};

type ContextDocFindingInput = ContextDocFindingDetails & {
  file: SourceFile;
  comment: CommentRecord;
};

/**
 * Evaluates `block` against rationale, side-effect, error, and invariant documentation checks and records any gaps.
 *
 * @param file - Source file whose display path anchors each emitted finding.
 * @param block - Parsed function block whose body, name, and metrics are inspected.
 * @param comment - Leading comment record providing the review text and finding line number.
 * @param config - Active analyzer configuration supplying complexity thresholds.
 * @param findings - Mutable report list where stable context-doc findings are appended.
 * @returns Nothing. Appends stable findings for each missing context class to `findings`.
 */
export function pushFunctionContextFindings(file: SourceFile, block: FunctionBlock, comment: CommentRecord, config: Config, findings: Finding[]): void {
  for (const detail of functionContextDocFindings(block, comment.text, config)) {
    findings.push(contextDocFinding({ file, comment, ...detail }));
  }
}

/**
 * Records an invariant-doc finding when an interface declaration signals a public contract that `comment` leaves unmarked.
 * Other declaration kinds are ignored, and the caller skips signature-restatement comments to avoid duplicate findings.
 *
 * @param file - Source file whose display path anchors the finding.
 * @param codeLines - File lines with comments and strings masked, used to read the interface's members.
 * @param declaration - Commented declaration metadata checked for interface kind and contract signals.
 * @param comment - Leading comment record supplying the review text and finding line.
 * @param findings - Mutable report list receiving any `docs.missing-invariant-doc` finding.
 * @returns Nothing. Appends an invariant-doc finding to `findings` only when an interface signals an undocumented contract.
 */
export function pushDeclarationContextFindings(file: SourceFile, codeLines: string[], declaration: CommentedDeclaration, comment: CommentRecord, findings: Finding[]): void {
  if (declaration.kind !== "interface") {
    return;
  }
  if (!hasInvariantInterfaceSignal(codeLines, declaration) || hasInvariantMarker(comment.text)) {
    return;
  }
  findings.push(
    contextDocFinding({
      file,
      comment,
      ...contextDocDetails(declaration.name, "docs.missing-invariant-doc", `Interface \`${declaration.name}\` defines a public contract that its comment does not describe.`, "Document the schema, fingerprint, baseline, report, or determinism invariant.", "invariant"),
    }),
  );
}

/**
 * Collects context-doc finding details for `block` by checking `commentText` against complexity, side-effect, error, and invariant rules.
 *
 * @param block - Parsed function block whose name, body, and complexity metrics are inspected.
 * @param commentText - Raw comment text evaluated for rationale, side-effect, `@throws`, and invariant markers.
 * @param config - Active analyzer configuration providing configurable complexity thresholds.
 * @returns Finding detail entries for each detected documentation gap, or an empty array when none apply.
 */
function functionContextDocFindings(block: FunctionBlock, commentText: string, config: Config): ContextDocFindingDetails[] {
  const details: ContextDocFindingDetails[] = [];
  const complex = complexFunctionContextDocFinding(block, commentText, config);
  const sideEffect = sideEffectContextDocFinding(block, commentText);
  const errorBehavior = errorBehaviorContextDocFinding(block, commentText);
  const invariant = invariantContextDocFinding(block, commentText);
  if (complex) {
    details.push(complex);
  }
  if (sideEffect) {
    details.push(sideEffect);
  }
  if (errorBehavior) {
    details.push(errorBehavior);
  }
  if (invariant) {
    details.push(invariant);
  }
  return details;
}

/**
 * Evaluates `block` against configurable length and cyclomatic limits plus fixed cognitive and nesting limits for missing rationale docs.
 * Skips test-case callbacks because test files already use `docs.fixture-purpose-missing` for setup rationale.
 *
 * @param block - Function block checked for test status, complexity eligibility, and symbol name.
 * @param commentText - Leading comment text inspected for accepted rationale markers.
 * @param config - Active analyzer configuration supplying length and cyclomatic thresholds.
 * @returns Missing-why finding details when `commentText` lacks a rationale marker for a complex block, or `undefined` otherwise.
 */
function complexFunctionContextDocFinding(block: FunctionBlock, commentText: string, config: Config): ContextDocFindingDetails | undefined {
  if (block.isTest || !isComplexContextCandidate(block, config) || hasComplexWhyMarker(commentText, block.name)) {
    return undefined;
  }
  return contextDocDetails(block.name, "docs.missing-why-for-complex-code", `Complex function \`${block.name}\` has a comment, but it does not explain why the control flow exists.`, "Gruff checks only the leading comment. If a branch already explains the decision, keep that explanation there. Otherwise, describe the constraint or tradeoff behind the branch.", "complex-code");
}

/**
 * Checks whether a function makes an outside change that its comment never mentions.
 *
 * @param block - Function block supplying the symbol name and the syntax node searched for file, process, environment, or server calls.
 * @param commentText - Leading comment text checked for wording that names one of those changes.
 * @returns Missing-side-effect finding details when no change the function makes is named, or `undefined` otherwise.
 */
function sideEffectContextDocFinding(block: FunctionBlock, commentText: string): ContextDocFindingDetails | undefined {
  const actions = bodyCallsAndAssignments(block.callableNode);
  const kinds = SIDE_EFFECT_KINDS.filter((kind) => actions.some((action) => kind.calls.test(action)));
  if (kinds.length === 0 || hasSideEffectMarker(commentText, kinds)) {
    return undefined;
  }
  return contextDocDetails(block.name, "docs.missing-side-effect-doc", `Function \`${block.name}\` performs side effects that its comment does not describe.`, "Name the observable side effect such as filesystem, process, environment, or network mutation.", "side-effect");
}

/**
 * Asks for `@throws` when an explicit throw can reach the caller.
 * Locally handled failures and throws inside nested callbacks do not create a requirement on this function.
 * Tests are skipped because only the runner calls them, so no caller would read the tag.
 *
 * @param block - Function block supplying the symbol name for findings, plus the syntax node and body searched for its own throw.
 * @param commentText - Leading comment text inspected for an `@throws` marker.
 * @returns Missing-error-behavior finding details for an undocumented throw, or `undefined` otherwise.
 */
function errorBehaviorContextDocFinding(block: FunctionBlock, commentText: string): ContextDocFindingDetails | undefined {
  if (block.isTest || /@throws\b/.test(commentText) || !callableHasOwnThrow(block.callableNode, block.codeBody)) {
    return undefined;
  }
  return contextDocDetails(block.name, "docs.missing-error-behavior-doc", `Function \`${block.name}\` throws, but its comment has no @throws tag.`, "Add an @throws tag that names each error the function throws and when.", "error-behavior");
}

/**
 * Checks whether a function's caller depends on a field or an order that its comment never mentions.
 *
 * @param block - Function block whose syntax node is checked for contract fields and a sorted result.
 * @param commentText - Leading comment text checked for contract words and, for a sorted result, for words about order.
 * @returns Missing-invariant finding details when such a promise goes unmentioned, or `undefined` otherwise.
 */
function invariantContextDocFinding(block: FunctionBlock, commentText: string): ContextDocFindingDetails | undefined {
  const hasSilentOrder = !ORDER_WORDING.test(commentText) && returnsSortedList(block.callableNode);
  if (hasInvariantMarker(commentText) || !hasSilentOrder && !bodyUsesField(block.callableNode, CONTRACT_FIELD_NAMES)) {
    return undefined;
  }
  return contextDocDetails(block.name, "docs.missing-invariant-doc", `Function \`${block.name}\` maintains a public contract that its comment does not describe.`, "Document the schema, fingerprint, baseline, sorting, or determinism invariant.", "invariant");
}

/**
 * Builds the rule-specific detail payload shared by all context-doc findings.
 *
 * @param symbol - Declaration name attached to the finding.
 * @param ruleId - Context-doc rule identifier selected for the gap.
 * @param message - Human-readable summary explaining the missing documentation.
 * @param remediation - Actionable repair advice shown to the developer.
 * @param contextClass - Missing-context discriminator stored in `metadata.contextClass`.
 * @returns Structured finding details containing the supplied fields and `contextClass` metadata.
 */
function contextDocDetails(symbol: string, ruleId: string, message: string, remediation: string, contextClass: string): ContextDocFindingDetails {
  return {
    symbol,
    ruleId,
    message,
    remediation,
    metadata: { contextClass },
  };
}

/**
 * Materializes a stable advisory documentation finding anchored at the reviewed comment's line.
 *
 * @param input - Bundle containing the source file, comment record, symbol, rule ID, message, remediation, and metadata.
 * @returns Stable `Finding` record in the documentation pillar with advisory severity and medium confidence.
 */
function contextDocFinding(input: ContextDocFindingInput): Finding {
  const { file, comment, symbol, ruleId, message, remediation, metadata } = input;
  return makeFinding({
    ruleId,
    message,
    filePath: file.displayPath,
    line: comment.line,
    severity: "advisory",
    pillar: "documentation",
    confidence: "medium",
    symbol,
    remediation,
    metadata,
  });
}

// The cognitive-complexity limit that marks a callable complex enough to need a "why" comment. 15 is the retired
// `complexity.cognitive` rule's default, so default scans keep the same gate; no profile or config value moves it.
const COMPLEX_CONTEXT_COGNITIVE_LIMIT = 15;

/**
 * Determines whether `block` crosses any complexity threshold that requires a rationale comment.
 *
 * @param block - Function block providing line count and optional complexity metrics (falling back to baseline metrics if absent).
 * @param config - Active analyzer configuration supplying `size.function-length` and `complexity.cyclomatic` limits.
 * @returns `true` if `block` exceeds a configured length or cyclomatic limit, the fixed cognitive limit, or nesting depth 3.
 */
function isComplexContextCandidate(block: FunctionBlock, config: Config): boolean {
  // A legacy span-only caller cannot reparse here, so it receives the same neutral fallback as block rules.
  const sharedComplexityMetrics = block.complexityMetrics ?? baseComplexityMetrics();
  return (
    block.codeLineCount > threshold(config, "size.function-length", 200) ||
    sharedComplexityMetrics.cyclomatic > threshold(config, "complexity.cyclomatic", 15) ||
    sharedComplexityMetrics.cognitive > COMPLEX_CONTEXT_COGNITIVE_LIMIT ||
    sharedComplexityMetrics.maximumControlFlowNesting > 3
  );
}

/**
 * Checks whether `text` contains an accepted rationale marker for the callable named `functionName`.
 * Direct markers pass alone; constraint markers also require at least four word occurrences absent from `functionName`.
 *
 * @param text - Comment text evaluated for direct or constraint-based rationale phrasing.
 * @param functionName - Callable name whose words are excluded when counting extra words for constraint markers.
 * @returns `true` when `text` matches a direct rationale marker or a constraint marker with enough extra prose words.
 */
function hasComplexWhyMarker(text: string, functionName: string): boolean {
  if (/\b(?:because|why|intentional|trade-?off|compat(?:ibility|ible)?|avoid|preserve)\b|\b(?:due to|so that|in order to|required by)\b/i.test(text)) {
    return true;
  }
  return /\b(?:must|never|always|only|otherwise|instead|unless|since|cannot|to avoid|to keep|needs to)\b/i.test(text) && saysMoreThanTheName(text, functionName);
}

// Threshold of extra words, beyond the function name's own, before a constraint word counts as rationale: four,
// because a one-line paraphrase of a function name rarely adds that many.
const RATIONALE_MINIMUM_EXTRA_WORDS = 4;

/**
 * Checks whether comment prose (excluding tag lines such as `@param`) adds enough vocabulary beyond `functionName`.
 * Serves as a prerequisite for accepting constraint words as rationale instead of a bare name paraphrase.
 *
 * @param text - Raw comment text whose non-tag lines are tokenized into lowercase words.
 * @param functionName - CamelCase or delimited callable name split into words excluded from the extra-word count.
 * @returns `true` when the prose contains at least `RATIONALE_MINIMUM_EXTRA_WORDS` words absent from `functionName`.
 */
function saysMoreThanTheName(text: string, functionName: string): boolean {
  const nameWords = new Set(functionName.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean));
  const prose = text.split("\n").filter((line) => !/^\s*(?:\*\s*)?@/.test(line)).join(" ");
  const extraWords = (prose.toLowerCase().match(/[a-z][a-z'-]*/g) ?? []).filter((word) => !nameWords.has(word));
  return extraWords.length >= RATIONALE_MINIMUM_EXTRA_WORDS;
}

// One kind of outside change: the calls that make it, and the wording that tells a reader about it.
interface SideEffectKind {
  calls: RegExp;
  // Verbs that name the change on their own, as in "Saves the report".
  verbs: RegExp;
  // Wording that names the change only beside the place it lands: "Creates the report on disk", but not "Creates the report".
  placed?: RegExp;
}

const SIDE_EFFECT_KINDS: readonly SideEffectKind[] = [
  {
    calls: /\b(?:(?:writeFile|appendFile|mkdir|rm|rename)(?:Sync)?|createWriteStream)\($/,
    verbs: verbPattern("write save store persist delete remove rename move copy replace restore append prepend overwrite extract stage put"),
    placed: /\b(?:add|build|creat|emit|generat|updat|writ)(?:e|e?s|ing)?\b(?:[^.]|\.\S)*\b(?:disk|files?|folders?|director(?:y|ies)|repositor(?:y|ies))\b/i,
  },
  {
    // A member call such as `/re/.exec(line)` runs no process unless it is made on the child-process module.
    calls: /(?:\b(?:child_process|childProcess|cp)\.|(?<![.\w]))(?:exec|execFile|spawn)(?:Sync)?\($/,
    verbs: verbPattern("run execute spawn launch start invoke send build publish install push fetch"),
  },
  {
    calls: /^process\.(?:chdir\(|env\.\w+ =)$/,
    verbs: verbPattern("set change override point clear restore"),
  },
  {
    // Angular's `renderer.listen` attaches a page event handler, so it opens no server.
    calls: /\b(?:response|res)\.(?:write|end|setHeader|writeHead)\($|\bcreateServer\($|(?<!renderer2?)\.listen\($/i,
    verbs: verbPattern("respond send serve start listen pipe stream"),
    placed: /\breturn(?:s|ing)?\b(?:[^.]|\.\S)*\b(?:response|reply)\b/i,
  },
];

/**
 * Builds the wording check for verbs that name a side effect.
 * "Writes" and "writing" count anywhere. The plain verb counts only where it opens a sentence or clause, so "asked to replace it" stays silent.
 *
 * @param verbs - Space-separated plain verbs.
 * @returns Case-insensitive pattern for the accepted forms of every verb.
 */
function verbPattern(verbs: string): RegExp {
  const plain = verbs.split(" ");
  // The optional repeated letter covers "running" and "putting".
  const inflected = plain.map((verb) => (verb.endsWith("y") ? `${verb.slice(0, -1)}(?:ies|ying)` : `${verb.replace(/e$/, "")}(?:e?s|${verb.slice(-1)}?ing)`));
  return new RegExp(`\\b(?:${inflected.join("|")})\\b|(?:^|[.:;,!?-]\\s+|\\b(?:and|then)\\s+)(?:${plain.join("|")})\\b`, "i");
}

/**
 * Checks whether a comment names one of the outside changes its function makes.
 * General words such as "filesystem" count wherever they appear; other wording must fit the change and sit above the tag lines.
 *
 * @param text - Leading comment text, including any tag lines.
 * @param kinds - Changes found in the function's body.
 * @returns `true` when the comment tells a reader about at least one of `kinds`.
 */
function hasSideEffectMarker(text: string, kinds: readonly SideEffectKind[]): boolean {
  if (/\b(?:writes|reads|persists|mutates|starts|spawns|network|filesystem|environment)\b/i.test(text)) {
    return true;
  }
  const prose = text.replace(/@(?:param|returns?|throws)\b[\s\S]*/, "").trim();
  // "No side effects" above a function that makes one is the comment most worth reporting.
  return /\bfile[ -]system\b|(?<!\b(?:no|without|any)\s+)\bside[ -]effects?\b/i.test(prose) || kinds.some((kind) => kind.verbs.test(prose) || kind.placed?.test(prose));
}

/**
 * Checks whether the supplied comment text contains a word that counts as a public contract marker.
 *
 * @param text - Comment text tested case-insensitively for contract and invariant vocabulary.
 * @returns `true` when `text` includes an accepted invariant, contract, schema, fingerprint, or determinism marker.
 */
function hasInvariantMarker(text: string): boolean {
  return /\b(?:invariant|contract|must|stable|deterministic|schema|fingerprint)\b/i.test(text);
}

// Fields that other programs read back or compare, so their meaning has to hold from one release to the next.
const CONTRACT_FIELD_NAMES: ReadonlySet<string> = new Set(["schemaVersion", "fingerprint"]);

// Words that tell a reader the result comes in an order. "In order to" says nothing about one.
const ORDER_WORDING = /\b(?:sort(?:s|ed|ing)?|order(?:s|ed|ing)?(?!\s+to\b)|alphabetical(?:ly)?|latest|newest|oldest|first)\b/i;

/**
 * Checks whether an interface declares a contract field. Its name and its comments do not count.
 *
 * @param codeLines - File lines with comments and strings masked.
 * @param declaration - Interface declaration metadata providing the starting line number.
 * @returns `true` when a member is named `schemaVersion` or `fingerprint`.
 */
function hasInvariantInterfaceSignal(codeLines: string[], declaration: CommentedDeclaration): boolean {
  // Method parameters are written like members, so drop them first.
  const members = declarationBlockText(codeLines, declaration.line).replace(/\([^()]*\)/g, "()").matchAll(/(?:^|[{;,])\s*(?:readonly\s+)?(\w+)\??\s*:/gm);
  return [...members].some((member) => CONTRACT_FIELD_NAMES.has(member[1] ?? ""));
}

/**
 * Collects the lines of the interface that starts at `line`.
 *
 * @param codeLines - File lines with comments and strings masked, so a brace in either cannot end the interface.
 * @param line - One-based line number where the declaration starts.
 * @returns Lines from `line` to the first that holds only a closing brace or balances the braces, whichever comes first.
 */
function declarationBlockText(codeLines: string[], line: number): string {
  const collected: string[] = [];
  let openBraces = 0;
  for (let index = Math.max(0, line - 1); index < codeLines.length; index += 1) {
    const current = codeLines[index] ?? "";
    collected.push(current);
    openBraces += current.split("{").length - current.split("}").length;
    // The balance check stops a one-line interface before the next declaration.
    if (current.trim() === "}" || current.includes("}") && openBraces <= 0) {
      break;
    }
  }
  return collected.join("\n");
}
