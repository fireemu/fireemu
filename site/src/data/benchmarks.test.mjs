import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
	BAR_MIN_PERCENT,
	barWidths,
	formatMetricValue,
	formatRatioBadge,
	formatReductionPercent,
	loadLatestBenchmark,
} from './benchmarks.mjs';

test('barWidths gives the larger median the full width and scales the smaller one', () => {
	assert.deepEqual(barWidths({ officialMedian: 2000, fireemuMedian: 500 }), { official: 100, fireemu: 25 });
	assert.deepEqual(barWidths({ officialMedian: 400, fireemuMedian: 1000 }), { official: 40, fireemu: 100 });
	assert.deepEqual(barWidths({ officialMedian: 250, fireemuMedian: 250 }), { official: 100, fireemu: 100 });
});

test('barWidths rounds to two decimals', () => {
	assert.deepEqual(barWidths({ officialMedian: 2263.96, fireemuMedian: 103.11 }), {
		official: 100,
		fireemu: 4.55,
	});
});

test('barWidths keeps a tiny value visible with the minimum width', () => {
	assert.equal(BAR_MIN_PERCENT, 2);
	assert.deepEqual(barWidths({ officialMedian: 10_000, fireemuMedian: 1 }), {
		official: 100,
		fireemu: BAR_MIN_PERCENT,
	});
	assert.deepEqual(barWidths({ officialMedian: 1, fireemuMedian: 10_000 }), {
		official: BAR_MIN_PERCENT,
		fireemu: 100,
	});
	// Exactly at the floor is not raised; just above it is kept as measured.
	assert.deepEqual(barWidths({ officialMedian: 100, fireemuMedian: 2 }), { official: 100, fireemu: 2 });
	assert.deepEqual(barWidths({ officialMedian: 100, fireemuMedian: 2.5 }), { official: 100, fireemu: 2.5 });
});

test('barWidths rejects medians that cannot be drawn', () => {
	for (const metric of [
		null,
		{},
		{ officialMedian: 0, fireemuMedian: 1 },
		{ officialMedian: 1, fireemuMedian: 0 },
		{ officialMedian: -5, fireemuMedian: 1 },
		{ officialMedian: Number.NaN, fireemuMedian: 1 },
		{ officialMedian: 1, fireemuMedian: Number.POSITIVE_INFINITY },
		{ officialMedian: '100', fireemuMedian: 1 },
	]) {
		assert.throws(() => barWidths(metric), RangeError, JSON.stringify(metric));
	}
});

test('barWidths stays within [minimum, 100] and preserves order for many inputs', () => {
	let seed = 0x2f6b_1d3;
	const next = () => {
		seed = (Math.imul(seed, 1_103_515_245) + 12_345) >>> 0;
		return seed / 2 ** 32;
	};
	for (let i = 0; i < 2_000; i += 1) {
		const officialMedian = 10 ** (next() * 6 - 2);
		const fireemuMedian = 10 ** (next() * 6 - 2);
		const widths = barWidths({ officialMedian, fireemuMedian });
		for (const w of [widths.official, widths.fireemu]) {
			assert.ok(w >= BAR_MIN_PERCENT && w <= 100, `${w} out of range`);
		}
		assert.equal(Math.max(widths.official, widths.fireemu), 100);
		if (officialMedian > fireemuMedian) {
			assert.ok(widths.official >= widths.fireemu);
		} else if (fireemuMedian > officialMedian) {
			assert.ok(widths.fireemu >= widths.official);
		}
	}
});

test('barWidths draws the committed headline with the official emulator as the full-width baseline', () => {
	const data = loadLatestBenchmark();
	for (const key of ['startupMs', 'idleMemoryMiB', 'peakMemoryMiB']) {
		const m = data.headline[key];
		const widths = barWidths(m);
		const larger = Math.max(m.officialMedian, m.fireemuMedian);
		assert.equal(widths[m.officialMedian >= m.fireemuMedian ? 'official' : 'fireemu'], 100, key);
		const smaller = Math.min(m.officialMedian, m.fireemuMedian);
		const expected = Math.max(BAR_MIN_PERCENT, Math.round((smaller / larger) * 10_000) / 100);
		assert.equal(Math.min(widths.official, widths.fireemu), expected, key);
	}
});

test('loadLatestBenchmark reads and validates the committed snapshot', () => {
	const data = loadLatestBenchmark();
	assert.equal(data.schemaVersion, 1);
	assert.ok(['strict', 'emulator'].includes(data.fireemu.profile));
	assert.equal(data.fireemu.defaultProfile, 'strict');
	assert.ok(data.headline.startupMs.officialMedian > 0);
	assert.ok(data.headline.idleMemoryMiB.fireemuMedian > 0);
	assert.ok(data.headline.peakMemoryMiB.fireemuMedian > 0);
});

test('formatRatioBadge suppresses advantage labels when advantageClaimAllowed is false', () => {
	assert.equal(
		formatRatioBadge({ ratioMedian: 21.6, advantageClaimAllowed: true }, 'faster'),
		'21.6×',
	);
	assert.equal(
		formatRatioBadge({ ratioMedian: 10.7, advantageClaimAllowed: true }, 'less'),
		'1/10.7',
	);
	assert.equal(
		formatRatioBadge({ ratioMedian: 1.2, advantageClaimAllowed: false }, 'faster'),
		null,
	);
	assert.equal(
		formatRatioBadge({ ratioMedian: 0.9, advantageClaimAllowed: true }, 'faster'),
		null,
	);
});

test('formatMetricValue formats ms and MiB readably', () => {
	assert.equal(formatMetricValue(3043, 'ms'), '3,043 ms');
	assert.equal(formatMetricValue(11, 'MiB'), '11 MiB');
});

test('formatReductionPercent formats memory savings and respects advantageClaimAllowed', () => {
	assert.equal(
		formatReductionPercent({ officialMedian: 388.2, fireemuMedian: 15.4, advantageClaimAllowed: true }),
		'−96%',
	);
	assert.equal(
		formatReductionPercent({ officialMedian: 826.9, fireemuMedian: 67.1, advantageClaimAllowed: true }),
		'−92%',
	);
	assert.equal(
		formatReductionPercent({ officialMedian: 388.2, fireemuMedian: 15.4, advantageClaimAllowed: false }),
		null,
	);
	assert.equal(
		formatReductionPercent({ officialMedian: 100, fireemuMedian: 120, advantageClaimAllowed: true }),
		null,
	);
});

test('performance.md latest comparison stays synchronized with latest.json', () => {
	const data = loadLatestBenchmark();
	const perfPath = fileURLToPath(new URL('../content/docs/compatibility/performance.md', import.meta.url));
	const doc = readFileSync(perfPath, 'utf8');
	assert.ok(doc.includes(data.fireemu.version), 'missing fireemu version');
	assert.ok(doc.includes(data.fireemu.profile), 'missing fireemu profile');
	assert.ok(doc.includes(data.official.firebaseToolsVersion), 'missing official version');
	assert.ok(doc.includes(data.environment.workflowRunUrl), 'missing workflowRunUrl');
	assert.ok(doc.includes(String(data.headline.startupMs.fireemuMedian)), 'missing startup fireemuMedian');
	assert.ok(doc.includes(String(data.headline.idleMemoryMiB.fireemuMedian)), 'missing idleMemory fireemuMedian');
});

test('binary size is optional and must be positive when supplied', () => {
	const data = structuredClone(loadLatestBenchmark());
	data.headline.binarySizeMiB = 1.5;
	assert.equal(loadLatestBenchmark(data).headline.binarySizeMiB, 1.5);
	for (const invalid of [0, -1, Infinity, '1', null]) {
		data.headline.binarySizeMiB = invalid;
		assert.throws(() => loadLatestBenchmark(data), /binarySizeMiB/);
	}
});
