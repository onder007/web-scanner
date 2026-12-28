// src/security/jsEndpointMiner.js
// Deep scans the inline and external JavaScript loaded on the page
// to discover hidden API routes, Swagger/OpenAPI schemas, internal endpoints and GraphQL paths.

import { createFinding } from './findingsModel.js';
import { limitText } from './htmlScan.js';

// Hidden and internal route patterns to catch
// Quantifiers are bounded (paths over 120 characters are dropped anyway): no backtracking on attacker input
const ENDPOINT_PATTERNS = [
  /(?:["'`])(\/(?:api|v[0-9]|internal|admin|private|graphql|auth|oauth|user|users|webhook|dashboard|management|swagger|openapi)[a-zA-Z0-9_\-\/\.\?\=\&\%]{1,150})(?:["'`])/gi,
  /(?:["'`])(https?:\/\/[a-zA-Z0-9_\-\.]{1,253}\/(?:api|v[0-9]|internal|graphql|admin)[a-zA-Z0-9_\-\/\.\?\=\&\%]{1,150})(?:["'`])/gi
];

// Swagger / OpenAPI specific indicators
const SWAGGER_PATTERNS = [
  /\/swagger(?:-ui)?\.(?:json|html|yaml)/i,
  /\/api-docs(?:\.json)?/i,
  /\/v[0-9]\/api-docs/i,
  /\/openapi\.(?:json|yaml)/i
];

/**
 * Extracts hidden endpoints and API routes from script contents.
 * @param {string[]} scriptContents - Inline or fetched script texts on the page
 * @param {string} pageUrl - Target URL
 * @returns {Object[]} findings
 */
export function mineEndpointsFromScripts(scriptContents, pageUrl) {
  const findings = [];
  if (!scriptContents || scriptContents.length === 0) return findings;

  const discoveredEndpoints = new Set();
  const swaggerEndpoints = new Set();
  const graphqlEndpoints = new Set();
  const adminEndpoints = new Set();

  for (const raw of scriptContents) {
    const code = limitText(raw);
    if (!code) continue;

    // 1. Standard route scan
    for (const regex of ENDPOINT_PATTERNS) {
      let match;
      const re = new RegExp(regex.source, regex.flags);
      while ((match = re.exec(code)) !== null) {
        const ep = match[1];
        // Drop static files such as images, styles and fonts
        if (/\.(png|jpg|jpeg|gif|svg|webp|css|woff2?|ttf|eot)$/i.test(ep)) continue;
        // Drop very short or noisy paths
        if (ep.length < 5 || ep.length > 120) continue;

        discoveredEndpoints.add(ep);

        if (SWAGGER_PATTERNS.some(p => p.test(ep))) {
          swaggerEndpoints.add(ep);
        } else if (/graphql/i.test(ep)) {
          graphqlEndpoints.add(ep);
        } else if (/\/(admin|management|internal|private)\b/i.test(ep)) {
          adminEndpoints.add(ep);
        }
      }
    }
  }

  // Swagger / OpenAPI path: only a reference, not verified as accessible
  if (swaggerEndpoints.size > 0) {
    findings.push(createFinding({
      category: 'sensitive-resource',
      title: 'OpenAPI / Swagger Documentation Endpoint Disclosed in JS',
      severity: 'low',
      confidence: 'low',
      url: pageUrl,
      evidence: `Page scripts reference API documentation paths (not checked for public access):\n${Array.from(swaggerEndpoints).slice(0, 5).map(e => `  • ${e}`).join('\n')}`,
      recommendation: 'Check whether these documentation paths are publicly reachable. If the API is not meant to be public, restrict them to authorized developers.'
    }));
  }

  // Internal or admin routes: a reference in client code is not a vulnerability by itself
  if (adminEndpoints.size > 0) {
    findings.push(createFinding({
      category: 'sensitive-resource',
      title: 'Internal / Administrative Endpoints Disclosed in Client JS',
      severity: 'low',
      confidence: 'low',
      url: pageUrl,
      evidence: `Client-side scripts contain references to restricted routes:\n${Array.from(adminEndpoints).slice(0, 8).map(e => `  • ${e}`).join('\n')}`,
      recommendation: 'Verify that all administrative endpoints enforce robust server-side authentication and role-based access control (RBAC).'
    }));
  }

  // GraphQL endpoint detection (INFO)
  if (graphqlEndpoints.size > 0) {
    findings.push(createFinding({
      category: 'configuration',
      title: 'GraphQL API Endpoint Disclosed',
      severity: 'info',
      confidence: 'high',
      url: pageUrl,
      evidence: `GraphQL endpoints referenced in scripts:\n${Array.from(graphqlEndpoints).slice(0, 3).map(e => `  • ${e}`).join('\n')}`,
      recommendation: 'Ensure GraphQL Introspection is disabled in production to prevent complete schema extraction.'
    }));
  }

  // General API surface summary (INFO / discovery)
  if (discoveredEndpoints.size > 0) {
    const epList = Array.from(discoveredEndpoints).slice(0, 15);
    findings.push(createFinding({
      category: 'configuration',
      title: `API Endpoints Referenced in Page Scripts (${discoveredEndpoints.size})`,
      severity: 'info',
      confidence: 'high',
      url: pageUrl,
      evidence: `Page scripts reference ${discoveredEndpoints.size} API-like paths. Sample:\n${epList.map(e => `  • ${e}`).join('\n')}`,
      recommendation: 'Make sure every listed endpoint enforces authentication and authorization on the server.'
    }));
  }

  return findings;
}
