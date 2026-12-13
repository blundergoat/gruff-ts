/**
 * Defines the error that stops a CLI command when its config file or flag combination cannot be used.
 *
 * Config loading and flag validation throw it before analysis starts; command handlers catch it and exit 2.
 *
 * - `suggestion` prints actionable guidance for a broken `.gruff-ts.yaml` or an invalid selector instead of a Node stack trace.
 * - `isConfigLoadFailure` tells a config that failed to load apart from a CLI flag refusal.
 * - Under `--format json` or `--format sarif`, a config that failed to load also produces a failed-run report with a `config-error` diagnostic.
 */
export class ConfigLoadError extends Error {
  readonly suggestion: string;

  // Text for the analysis `config-error` diagnostic, which has a message field but no separate remediation field.
  // It is `message`, or `message` plus `suggestion` when the error was built with `includeSuggestionInDiagnostic`.
  readonly diagnosticMessage: string;

  /*
   * True when the configuration itself could not be loaded, which is what a machine caller reads as a
   * `config-error` diagnostic.
   *
   * False marks a refusal the caller asked for by combining flags. Nothing failed to load there, so there is no
   * run-invalidating diagnostic to publish, and a report the run did produce must not be replaced by an empty one.
   */
  readonly isConfigLoadFailure: boolean;

  /**
   * Creates the CLI error from the display message and suggested next step.
   *
   * @param message - What went wrong; also the diagnostic message unless the suggestion is included.
   * @param suggestion - Suggested next step, such as a key to edit or a command to run.
   * @param isConfigLoadFailure - Defaults to true. Pass false for a flag-related refusal that should omit the config-error diagnostic.
   * @param options - Set `includeSuggestionInDiagnostic` to append the suggestion to the analysis diagnostic message.
   */
  constructor(message: string, suggestion: string, isConfigLoadFailure = true, options?: { includeSuggestionInDiagnostic: boolean }) {
    super(message);
    this.name = "ConfigLoadError";
    this.suggestion = suggestion;
    this.diagnosticMessage = options?.includeSuggestionInDiagnostic ? `${message} ${suggestion}` : message;
    this.isConfigLoadFailure = isConfigLoadFailure;
  }
}
