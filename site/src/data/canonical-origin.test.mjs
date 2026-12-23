import test from 'node:test';
import assert from 'node:assert/strict';
import { rewriteCanonicalMetadataHtml } from './canonical-origin.mjs';

test('rewrites canonical, hreflang, and og:url from /fireemu/ to root origin', () => {
	const input = [
		'<link rel="canonical" href="https://fireemu.github.io/fireemu/ja/guides/test-worlds/"/>',
		'<link rel="alternate" hreflang="en" href="https://fireemu.github.io/fireemu/guides/test-worlds/"/>',
		'<link rel="alternate" hreflang="ja" href="https://fireemu.github.io/fireemu/ja/guides/test-worlds/"/>',
		'<meta property="og:url" content="https://fireemu.github.io/fireemu/ja/guides/test-worlds/"/>',
		'<a href="/fireemu/ja/guides/time/">Time</a>',
	].join('\n');

	const { html, count } = rewriteCanonicalMetadataHtml(input, 'https://fireemu.github.io', '/fireemu');

	assert.equal(count, 4);
	assert.match(html, /<link rel="canonical" href="https:\/\/fireemu\.github\.io\/ja\/guides\/test-worlds\/"\/>/);
	assert.match(html, /<link rel="alternate" hreflang="en" href="https:\/\/fireemu\.github\.io\/guides\/test-worlds\/"\/>/);
	assert.match(html, /<link rel="alternate" hreflang="ja" href="https:\/\/fireemu\.github\.io\/ja\/guides\/test-worlds\/"\/>/);
	assert.match(html, /<meta property="og:url" content="https:\/\/fireemu\.github\.io\/ja\/guides\/test-worlds\/"\/>/);
	// Internal navigation links stay under /fireemu/
	assert.match(html, /<a href="\/fireemu\/ja\/guides\/time\/">Time<\/a>/);
});

test('is a no-op when base is root /', () => {
	const input = '<link rel="canonical" href="https://fireemu.github.io/ja/guides/test-worlds/"/>';
	const { html, count } = rewriteCanonicalMetadataHtml(input, 'https://fireemu.github.io', '/');
	assert.equal(count, 0);
	assert.equal(html, input);
});
