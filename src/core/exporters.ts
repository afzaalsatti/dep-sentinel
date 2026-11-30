import { promises as fs } from 'fs';
import { EPSS_LIKELY, exploitNote, pct } from './exploit';
import { Priority, priorityOf, PRIORITY_LABEL } from './priority';
import { hex, PdfDocument, RGB, Run } from './pdf';
import * as path from 'path';
import { locatePackage } from './locate';
import { FileResult, PackageFinding, SEVERITY_RANK, Severity } from './types';
import { describeFixText } from './versions';
import { safeExternalUrl } from './http';

export const TOOL_VERSION = '1.1.2';

/** Effective severity of a finding: malicious = critical, suspicious ≥ high. */
export function findingSeverity(f: PackageFinding): Severity {
  if (f.vulns.some((v) => v.isMalicious)) return 'critical';
  if (!f.vulns.length && !f.suspicious) return 'low';
  let s: Severity = f.vulns.reduce<Severity>((m, v) => (SEVERITY_RANK[v.severity] > SEVERITY_RANK[m] ? v.severity : m), 'low');
  if (f.suspicious && SEVERITY_RANK.high > SEVERITY_RANK[s]) s = 'high';
  return s;
}

const nameOfKey = (key: string) => {
  const at = key.lastIndexOf('@');
  return at > 0 ? key.slice(0, at) : key;
};

function origin(f: PackageFinding, sep = ' › '): string {
  if (f.direct) return 'direct';
  return f.via.length ? `via ${f.via.join(sep)}` : 'transitive';
}

/** SARIF 2.1.0 – one rule per advisory (and one for suspicious packages), results located on the manifest line. */
export async function toSarif(results: FileResult[], root: string): Promise<object> {
  const rules = new Map<string, object>();
  const sarifResults: object[] = [];
  const level = (s: Severity) => (s === 'critical' || s === 'high' ? 'error' : s === 'low' ? 'note' : 'warning');
  const texts = new Map<string, string | undefined>();
  const lineIn = async (file: string, name: string) => {
    if (!texts.has(file)) texts.set(file, await fs.readFile(file, 'utf8').catch(() => undefined));
    const t = texts.get(file);
    return t ? (locatePackage(t, file, name) ?? 0) + 1 : 1;
  };

  for (const r of results) {
    const file = r.manifestFile ?? r.file;
    const uri = path.relative(root, file).replace(/\\/g, '/');
    for (const f of r.findings) {
      const line = await lineIn(file, f.direct ? f.name : f.introducedBy ? nameOfKey(f.introducedBy) : f.name);
      const location = [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: line } } }];
      const from = f.direct ? 'direct dependency' : `transitive via ${f.via.join(' > ') || 'unknown path'}`;
      for (const v of f.vulns) {
        if (!rules.has(v.id)) {
          rules.set(v.id, {
            id: v.id,
            name: v.id,
            shortDescription: { text: v.summary.slice(0, 200) },
            helpUri: safeExternalUrl(v.url),
            help: { text: `${v.summary}\n\nAliases: ${v.aliases.join(', ') || '-'}\nFixed in: ${v.fixedVersions.join(', ') || 'no fix yet'}` },
            properties: {
              tags: ['security', 'dependency', ...(v.isMalicious ? ['malicious'] : []), ...(v.kev ? ['known-exploited'] : [])],
              ...(v.cvssScore !== undefined ? { 'security-severity': String(v.cvssScore) } : {}),
              ...(v.kev ? { kev: v.kev } : {}),
              ...(v.epss ? { epss: v.epss } : {}),
            },
          });
        }
        sarifResults.push({
          ruleId: v.id,
          level: v.isMalicious ? 'error' : level(v.severity),
          message: { text: `${f.name}@${f.version} (${from}): ${v.summary}.${exploitNote(v) ? ` ${exploitNote(v)}.` : ''} ${describeFixText(f)}` },
          locations: location,
          partialFingerprints: { dependency: `${f.key}|${v.id}` },
        });
      }
      if (f.suspicious && !f.vulns.some((v) => v.isMalicious)) {
        const id = 'DEPSENTINEL-SUSPICIOUS';
        if (!rules.has(id)) rules.set(id, { id, name: 'SuspiciousDependency', shortDescription: { text: 'Dependency shows supply-chain attack indicators' }, properties: { tags: ['security', 'supply-chain'], 'security-severity': '7.5' } });
        sarifResults.push({
          ruleId: id,
          level: 'error',
          message: { text: `${f.name}@${f.version} (${from}) is suspicious (risk ${f.riskScore}): ${f.signals.map((s) => s.message).join(' | ')}` },
          locations: location,
          partialFingerprints: { dependency: `${f.key}|suspicious` },
        });
      }
    }
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'DepSentinel', version: TOOL_VERSION, informationUri: 'https://osv.dev', rules: [...rules.values()] } }, results: sarifResults }],
  };
}

/** Escape text for a Markdown table cell; neutralise raw HTML (advisory text and package names are untrusted). */
const md = (s: string) => s.replace(/</g, '&lt;').replace(/\|/g, '\\|').replace(/`/g, "'").replace(/\r?\n/g, ' ');

/** Markdown link to an advisory, or plain text if the URL is not a vetted http(s) link. */
const link = (text: string, url: string) => {
  const safe = safeExternalUrl(url);
  return safe ? `[${md(text).replace(/[[\]]/g, '')}](${safe.replace(/\(/g, '%28').replace(/\)/g, '%29')})` : md(text);
};

/** Markdown report – suited for sharing in a PR, ticket or chat. */
export function toMarkdown(results: FileResult[], root: string, scannedAt = new Date()): string {
  const findings = results.flatMap((r) => r.findings.map((f) => ({ r, f })));
  const vulnCount = (s: Severity) => findings.reduce((n, { f }) => n + f.vulns.filter((v) => v.severity === s && !v.isMalicious).length, 0);
  const malicious = findings.filter(({ f }) => f.vulns.some((v) => v.isMalicious));
  const suspicious = findings.filter(({ f }) => f.suspicious && !f.vulns.some((v) => v.isMalicious));
  const packages = results.reduce((n, r) => n + r.packageCount, 0);
  const out: string[] = [];
  out.push('# Dependency security report', '');
  out.push(`Scanned ${scannedAt.toISOString().replace('T', ' ').slice(0, 16)} UTC · ${results.length} manifest(s) · ${packages} packages (including transitive)`, '');
  out.push('| Malicious | Critical | High | Medium | Low | Suspicious |', '|---|---|---|---|---|---|');
  out.push(`| ${malicious.length} | ${vulnCount('critical')} | ${vulnCount('high')} | ${vulnCount('medium') + vulnCount('unknown')} | ${vulnCount('low')} | ${suspicious.length} |`, '');

  if (malicious.length) {
    out.push('## ☠ Malicious packages – remove immediately', '');
    for (const { r, f } of malicious) out.push(`- **${f.name}@${f.version}** (${origin(f)}) in \`${path.relative(root, r.file).replace(/\\/g, '/')}\` – ${f.vulns.filter((v) => v.isMalicious).map((v) => link(v.id, v.url)).join(', ')}`);
    out.push('', 'Rotate any credentials, tokens and keys on machines where these were installed.', '');
  }

  const exploited = findings.filter(({ f }) => f.vulns.some((v) => v.kev && !v.isMalicious));
  if (exploited.length) {
    out.push('## 🔥 Exploited in the wild – fix first', '');
    for (const { r, f } of exploited) {
      const kev = f.vulns.filter((v) => v.kev);
      const cves = kev.map((v) => link(v.aliases.find((a) => a.startsWith('CVE-')) ?? v.id, v.url)).join(', ');
      out.push(`- **${f.name}@${f.version}** (${origin(f)}) in \`${path.relative(root, r.file).replace(/\\/g, '/')}\` – ${cves}${kev.some((v) => v.kev?.ransomware) ? ' (used by ransomware)' : ''}. ${md(describeFixText(f))}`);
    }
    out.push('', "These CVEs are in CISA's Known Exploited Vulnerabilities catalog: attackers are using them now.", '');
  }

  for (const r of results) {
    const list = r.findings
      .filter((f) => !f.vulns.some((v) => v.isMalicious))
      .map((f) => ({ f, p: priorityOf(f) }))
      .sort((a, b) => b.p.score - a.p.score);
    if (!list.length) continue;
    out.push(`## \`${path.relative(root, r.file).replace(/\\/g, '/')}\` (${r.ecosystem})`, '');
    out.push('| Priority | Severity | Package | Origin | Advisories | Recommended fix |', '|---|---|---|---|---|---|');
    for (const { f, p } of list) {
      const sev = findingSeverity(f);
      const adv = f.vulns.slice(0, 4).map((v) => link(v.aliases.find((a) => a.startsWith('CVE-')) ?? v.id, v.url) + (v.kev ? ' 🔥' : v.epss && v.epss.score >= EPSS_LIKELY ? ` (EPSS ${pct(v.epss.score)})` : '')).join(', ') + (f.vulns.length > 4 ? ` +${f.vulns.length - 4}` : '');
      const fix = f.vulns.length ? describeFixText(f) : f.suspicious ? `⚠ Suspicious: ${f.signals.filter((s) => s.score >= 3).map((s) => s.code).join(', ')}` : '';
      out.push(`| ${PRIORITY_LABEL[p.priority]} | ${sev.toUpperCase()} | \`${md(f.name)}@${md(f.version)}\`${f.suspicious ? ' ⚠' : ''} | ${md(origin(f, ' → '))}${f.dev ? ' (dev)' : ''} | ${adv || '–'} | ${md(fix)} |`);
    }
    out.push('');
  }
  if (!findings.length) out.push('✅ No known vulnerabilities or suspicious packages found.', '');
  const notes = results.filter((r) => r.error || r.warnings.length);
  if (notes.length) {
    out.push('<details><summary>Notes</summary>', '');
    for (const r of notes) out.push(`- \`${path.relative(root, r.file).replace(/\\/g, '/')}\`: ${md([r.error, ...r.warnings].filter(Boolean).join(' · '))}`);
    out.push('', '</details>', '');
  }
  out.push('_Generated by DepSentinel · sources: OSV.dev, deps.dev, npm registry_');
  return out.join('\n');
}

const SEV_COLOR: Record<Severity | 'malicious' | 'suspicious', RGB> = {
  malicious: hex('#7f0000'),
  critical: hex('#c62828'),
  high: hex('#e65100'),
  medium: hex('#a86b00'),
  unknown: hex('#a86b00'),
  low: hex('#1565c0'),
  suspicious: hex('#6a1b9a'),
};
const PRIORITY_COLOR: Record<Priority, RGB> = { now: hex('#c62828'), soon: hex('#e65100'), plan: hex('#a86b00'), later: hex('#616161') };
const GRAY = hex('#666666');
const LINK = hex('#1a5fb4');
const tint = (c: RGB, k = 0.9): RGB => c.map((v) => v + (1 - v) * k) as unknown as RGB;

/** PDF report – a printable, shareable version of the Markdown report with clickable advisory links. */
export function toPdf(results: FileResult[], root: string, scannedAt = new Date()): Buffer {
  const rel = (file: string) => path.relative(root, file).replace(/\\/g, '/') || path.basename(file);
  const findings = results.flatMap((r) => r.findings.map((f) => ({ r, f })));
  const vulnCount = (s: Severity) => findings.reduce((n, { f }) => n + f.vulns.filter((v) => v.severity === s && !v.isMalicious).length, 0);
  const malicious = findings.filter(({ f }) => f.vulns.some((v) => v.isMalicious));
  const suspicious = findings.filter(({ f }) => f.suspicious && !f.vulns.some((v) => v.isMalicious));
  const exploited = findings.filter(({ f }) => f.vulns.some((v) => v.kev && !v.isMalicious));
  const packages = results.reduce((n, r) => n + r.packageCount, 0);
  const when = `${scannedAt.toISOString().replace('T', ' ').slice(0, 16)} UTC`;
  const advLink = (v: PackageFinding['vulns'][number]): Run => ({ text: v.aliases.find((a) => a.startsWith('CVE-')) ?? v.id, color: LINK, url: safeExternalUrl(v.url) });

  const doc = new PdfDocument({ title: 'Dependency security report', footer: `DepSentinel ${TOOL_VERSION} · scanned ${when}`, created: scannedAt });
  const heading = (text: string, color: RGB = hex('#212121')) => {
    doc.ensure(48);
    doc.space(10);
    doc.text([{ text, font: 'B', color }], { size: 13 });
    doc.space(4);
  };

  doc.text('Dependency security report', { size: 20, font: 'B' });
  doc.space(2);
  doc.text(`Scanned ${when} · ${results.length} manifest(s) · ${packages} packages (including transitive)`, { size: 9, color: GRAY });
  doc.space(8);

  const verdict: Run =
    malicious.length ? { text: `${malicious.length} malicious package(s) found: remove them now and rotate credentials.`, color: SEV_COLOR.malicious }
    : exploited.length ? { text: `${exploited.length} package(s) have vulnerabilities that are being exploited in the wild: fix these first.`, color: SEV_COLOR.critical }
    : findings.length ? { text: `${findings.length} package(s) need attention.`, color: hex('#212121') }
    : { text: 'No known vulnerabilities or suspicious packages found.', color: hex('#2e7d32') };
  doc.text([{ ...verdict, font: 'B' }], { size: 11 });
  doc.space(10);

  // Summary tiles.
  const tiles: [string, number, RGB][] = [
    ['Malicious', malicious.length, SEV_COLOR.malicious],
    ['Critical', vulnCount('critical'), SEV_COLOR.critical],
    ['High', vulnCount('high'), SEV_COLOR.high],
    ['Medium', vulnCount('medium') + vulnCount('unknown'), SEV_COLOR.medium],
    ['Low', vulnCount('low'), SEV_COLOR.low],
    ['Suspicious', suspicious.length, SEV_COLOR.suspicious],
  ];
  const gap = 8;
  const tileW = (doc.contentWidth - gap * (tiles.length - 1)) / tiles.length;
  const tileH = 46;
  tiles.forEach(([label, count, color], i) => {
    const x = doc.margin + i * (tileW + gap);
    doc.rect(x, doc.y, tileW, tileH, count ? tint(color) : hex('#f5f5f5'));
    doc.rect(x, doc.y, 3, tileH, count ? color : hex('#bdbdbd'));
    doc.textAt([{ text: String(count), font: 'B', color: count ? color : GRAY }], x + 10, doc.y + 7, { size: 18 });
    doc.textAt([{ text: label, color: GRAY }], x + 10, doc.y + 30, { size: 8 });
  });
  doc.space(tileH + 6);

  if (malicious.length) {
    heading('Malicious packages: remove immediately', SEV_COLOR.malicious);
    for (const { r, f } of malicious) {
      doc.text(
        [
          { text: '• ' },
          { text: `${f.name}@${f.version}`, font: 'MB' },
          { text: ` (${origin(f)}) in ${rel(r.file)}: `, color: GRAY },
          ...f.vulns.filter((v) => v.isMalicious).flatMap((v, i) => [...(i ? [{ text: ', ' }] : []), { text: v.id, color: LINK, url: safeExternalUrl(v.url) }]),
        ],
        { size: 10 },
      );
    }
    doc.space(4);
    doc.text('Rotate any credentials, tokens and keys on machines where these were installed.', { size: 9, color: GRAY });
  }

  if (exploited.length) {
    heading('Exploited in the wild: fix first', SEV_COLOR.critical);
    for (const { r, f } of exploited) {
      const kev = f.vulns.filter((v) => v.kev);
      doc.text(
        [
          { text: '• ' },
          { text: `${f.name}@${f.version}`, font: 'MB' },
          { text: ` (${origin(f)}) in ${rel(r.file)}: `, color: GRAY },
          ...kev.flatMap((v, i) => [...(i ? [{ text: ', ' }] : []), advLink(v)]),
          { text: `${kev.some((v) => v.kev?.ransomware) ? ' (used by ransomware)' : ''}. ${describeFixText(f)}` },
        ],
        { size: 10 },
      );
    }
    doc.space(4);
    doc.text("These CVEs are in CISA's Known Exploited Vulnerabilities catalog: attackers are using them now.", { size: 9, color: GRAY });
  }

  for (const r of results) {
    const list = r.findings
      .filter((f) => !f.vulns.some((v) => v.isMalicious))
      .map((f) => ({ f, p: priorityOf(f) }))
      .sort((a, b) => b.p.score - a.p.score);
    if (!list.length) continue;
    heading(`${rel(r.file)} (${r.ecosystem})`);
    doc.rule();
    for (const { f, p } of list) {
      doc.ensure(52);
      doc.space(6);
      const sev = findingSeverity(f);
      doc.text(
        [
          { text: PRIORITY_LABEL[p.priority].toUpperCase(), font: 'B', color: PRIORITY_COLOR[p.priority] },
          { text: ' · ', color: GRAY },
          { text: sev.toUpperCase(), font: 'B', color: SEV_COLOR[sev] },
          { text: ' · ', color: GRAY },
          { text: `${f.name}@${f.version}`, font: 'MB' },
          { text: `  ${origin(f, ' -> ')}${f.dev ? ' (dev)' : ''}`, color: GRAY },
          ...(f.suspicious ? [{ text: '  SUSPICIOUS', font: 'B' as const, color: SEV_COLOR.suspicious }] : []),
        ],
        { size: 10 },
      );
      const fix = f.vulns.length ? describeFixText(f) : '';
      if (fix) doc.text([{ text: 'Fix: ', font: 'B' }, { text: fix }], { size: 9.5, indent: 10 });
      if (f.suspicious || f.signals.length) {
        const strong = f.signals.filter((s) => s.score >= 3);
        const sig = f.suspicious && strong.length ? strong : f.signals;
        doc.text([{ text: 'Supply-chain signals: ', font: 'B' }, { text: sig.map((s) => s.message).join(' · ') || `risk score ${f.riskScore}` }], { size: 9.5, indent: 10 });
      }
      for (const v of f.vulns.slice(0, 5)) {
        const tag = v.kev ? '  EXPLOITED' : v.epss && v.epss.score >= EPSS_LIKELY ? `  EPSS ${pct(v.epss.score)}` : '';
        const summary = v.summary.length > 160 ? `${v.summary.slice(0, 157)}...` : v.summary;
        doc.text(
          [advLink(v), { text: ` · ${v.severity.toUpperCase()}${v.cvssScore !== undefined ? ` ${v.cvssScore}` : ''}`, color: GRAY }, ...(tag ? [{ text: tag, font: 'B' as const, color: SEV_COLOR.critical }] : []), { text: ` · ${summary}` }],
          { size: 9, indent: 10 },
        );
      }
      if (f.vulns.length > 5) doc.text(`+${f.vulns.length - 5} more advisories`, { size: 9, indent: 10, color: GRAY });
      doc.space(5);
      doc.rule();
    }
  }

  const notes = results.filter((r) => r.error || r.warnings.length);
  if (notes.length) {
    heading('Notes');
    for (const r of notes) doc.text([{ text: `${rel(r.file)}: `, font: 'B' }, { text: [r.error, ...r.warnings].filter(Boolean).join(' · ') }], { size: 9 });
  }
  doc.space(14);
  doc.text('Generated by DepSentinel · sources: OSV.dev, deps.dev, npm registry, CISA KEV, FIRST EPSS', { size: 8, color: GRAY });
  return doc.toBuffer();
}
