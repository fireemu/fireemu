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
	compareTestWorlds,
	loadLatestBenchmark,
	loadTestWorldsBenchmark,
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

test('loadTestWorldsBenchmark returns the committed parallel scaling measurements unchanged', () => {
	const data = loadTestWorldsBenchmark();
	assert.deepEqual(data.suite, {
		name: 'Auth + Firestore + Security Rules',
		version: '1.10.0',
		testFiles: 16,
		tests: 80,
		services: ['auth', 'firestore'],
	});
	assert.equal(data.official.firebaseToolsVersion, '15.23.0');
	assert.equal(data.fireemu.version, '1.10.0');
	assert.equal(data.fireemu.profile, 'strict');
	assert.deepEqual(
		data.scenarios.map((s) => [s.emulator, s.mode, s.workers, s.instances, s.wallClockSeconds, s.peakPssMiB]),
		[
			['official', 'shared', 1, 1, 7.99, 772.0],
			['fireemu', 'shared', 1, 1, 3.17, 5.0],
			['fireemu', 'worlds', 4, 4, 1.57, 23.8],
			['fireemu', 'worlds', 16, 16, 0.66, 96.8],
		],
	);
});

test('loadTestWorldsBenchmark rejects snapshots the page could not draw honestly', () => {
	const broken = (change) => {
		const data = structuredClone(loadTestWorldsBenchmark());
		change(data);
		return data;
	};
	const cases = [
		[(d) => (d.schemaVersion = 2), /schema/],
		[(d) => (d.scenarios = []), /schema/],
		[(d) => (d.suite.name = '<b>x</b>'), /label/],
		[(d) => (d.official.firebaseToolsVersion = '<b>'), /label/],
		[(d) => (d.fireemu.profile = ''), /label/],
		[(d) => (d.suite.tests = 0), /suite/],
		[(d) => (d.suite.services = []), /suite/],
		[(d) => (d.scenarios[1].emulator = 'other'), /scenario/],
		[(d) => (d.scenarios[1].mode = 'other'), /scenario/],
		[(d) => (d.scenarios[1].wallClockSeconds = 0), /scenario/],
		[(d) => (d.scenarios[1].peakPssMiB = '5.0'), /scenario/],
		[(d) => (d.scenarios[1].workers = 1.5), /scenario/],
		[(d) => (d.scenarios[1].instances = 2), /scenario/],
		[(d) => (d.scenarios[2].instances = 3), /scenario/],
		[(d) => (d.scenarios[2].id = d.scenarios[1].id), /scenario/],
		[(d) => d.scenarios.shift(), /official/],
	];
	for (const [change, message] of cases) {
		assert.throws(() => loadTestWorldsBenchmark(broken(change)), message, change.toString());
	}
});

test('compareTestWorlds derives the badges from the official baseline run', () => {
	const { groups, baseline } = compareTestWorlds();
	assert.equal(baseline.id, 'official-serial');
	assert.deepEqual(
		groups.flatMap((g) => g.rows).map((r) => [r.isBaseline, r.speedup, r.memoryChange]),
		[
			[true, null, null],
			[false, '2.5×', '−99%'],
			[false, '5.1×', '−97%'],
			[false, '12.1×', '−87%'],
		],
	);
});

test('compareTestWorlds draws every row of a metric on one scale', () => {
	const rows = compareTestWorlds().groups.flatMap((g) => g.rows);
	assert.equal(rows[0].timeBar, 100);
	assert.equal(rows[0].memoryBar, 100);
	assert.ok(rows[3].timeBar < 10);
	assert.ok(rows[3].memoryBar < 15);
});

test('compareTestWorlds does not call a slower or heavier run an advantage', () => {
	const data = structuredClone(loadTestWorldsBenchmark());
	data.scenarios[3].wallClockSeconds = 15.98;
	data.scenarios[3].peakPssMiB = 1544.0;
	const comparison = compareTestWorlds(data);
	const row = comparison.groups[0].rows[3];
	assert.equal(row.speedup, null);
	assert.equal(row.memoryChange, '+100%');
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
