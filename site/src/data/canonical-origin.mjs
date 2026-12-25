// When the documentation site is built under a non-root base path (such as /fireemu for the
// legacy project Pages site at https://fireemu.github.io/fireemu/), point canonical, hreflang,
// and og:url metadata to the corresponding root URL on https://fireemu.github.io/ so search
// engines consolidate indexing on the primary root domain.

import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

function escapeRegExp(str) {
	return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function htmlFiles(dir, out = []) {
	for (const name of readdirSync(dir)) {
		if (name === '_astro' || name === 'pagefind') continue;
		const path = join(dir, name);
		if (statSync(path).isDirectory()) htmlFiles(path, out);
		else if (name.endsWith('.html')) out.push(path);
	}
	return out;
}

/**
 * Rewrites canonical, hreflang alternate, and og:url tags in a single HTML string so URLs under
 * `${site}${basePrefix}/` point to `${site}/`. Returns `{ html, count }`.
 */
export function rewriteCanonicalMetadataHtml(html, site, base) {
	const siteOrigin = site.replace(/\/+$/, '');
	const basePrefix = base === '/' ? '' : base.replace(/\/+$/, '');
	if (!basePrefix) return { html, count: 0 };

	const prefixed = `${siteOrigin}${basePrefix}/`;
	const target = `${siteOrigin}/`;
	const prefixRe = new RegExp(`^${escapeRegExp(prefixed)}`);
	let count = 0;

	const rewriteUrl = (url) => {
		if (!prefixRe.test(url)) return url;
		count += 1;
		return url.replace(prefixRe, target);
	};

	const out = html
		.replace(/(<link\b[^>]*\brel="(?:canonical|alternate)"[^>]*\bhref=")([^"]+)(")/g, (m, open, href, close) => {
			return `${open}${rewriteUrl(href)}${close}`;
		})
		.replace(/(<meta\b[^>]*\bproperty="og:url"[^>]*\bcontent=")([^"]+)(")/g, (m, open, content, close) => {
			return `${open}${rewriteUrl(content)}${close}`;
		});

	return { html: out, count };
}

/** Rewrites canonical metadata in all built HTML files under `distDir`. */
export function rewriteCanonicalMetadata(distDir, site, base) {
	const basePrefix = base === '/' ? '' : base.replace(/\/+$/, '');
	if (!basePrefix) return 0;

	let rewritten = 0;
	for (const file of htmlFiles(distDir)) {
		const html = readFileSync(file, 'utf8');
		const result = rewriteCanonicalMetadataHtml(html, site, base);
		if (result.count > 0) {
			writeFileSync(file, result.html);
			rewritten += result.count;
		}
	}
	return rewritten;
}

/** Astro integration: points legacy subpath builds' canonical/hreflang/og:url to the root site. */
export function canonicalOrigin(site, base) {
	return {
		name: 'fireemu-canonical-origin',
		hooks: {
			'astro:build:done': ({ dir, logger }) => {
				const count = rewriteCanonicalMetadata(fileURLToPath(dir), site, base);
				if (count > 0) {
					logger.info(`${count} canonical/hreflang/og:url tags now point to ${site.replace(/\/+$/, '')}/`);
				}
			},
		},
	};
}
