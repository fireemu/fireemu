import assert from 'node:assert/strict';
import test from 'node:test';

import { formatMetricValue, formatRatioBadge, loadLatestBenchmark } from './benchmarks.mjs';

test('loadLatestBenchmark reads and validates the committed snapshot', () => {
	const data = loadLatestBenchmark();
	assert.equal(data.schemaVersion, 1);
	assert.equal(data.fireemu.profile, 'emulator');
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
