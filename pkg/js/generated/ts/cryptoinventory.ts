/** Bounded, unauthenticated cryptographic inventory for one endpoint.
 * optionsJSON: protocol, server_names, discover_names, max_names,
 * max_attempts, timeout_seconds, budget_seconds, alpn.
 * Returns a JSON report with observed, attempts, truncated, limitations and evidence.
 * See docs/CRYPTO_INVENTORY.md for protocol coverage and evidence semantics.
 */
export function Probe(host: string, port: number, optionsJSON: string): string { return ""; }
