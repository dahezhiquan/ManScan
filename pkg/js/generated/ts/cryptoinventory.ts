/** Bounded, unauthenticated cryptographic inventory for the current target only.
 * optionsJSON: protocol, max_attempts, timeout_seconds, budget_seconds, alpn.
 * Legacy discover_names/max_names are accepted but ignored; server_names can
 * only repeat the input hostname. SANs never add targets or appear in output.
 * Returns observed, endpoint, attempts, truncated, limitations and compact evidence.
 * Certificates/host keys are deduplicated and exchanges reference their IDs.
 * See pkg/cryptoinventory/README.md for the summary schema.
 */
export function Probe(host: string, port: number, optionsJSON: string): string { return ""; }
