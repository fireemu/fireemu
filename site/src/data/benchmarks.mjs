import latestBenchmark from './benchmarks/latest.json' with { type: 'json' };
import testWorldsBenchmark from './benchmarks/test-worlds.json' with { type: 'json' };

const SAFE_LABEL_RE = /^[A-Za-z0-9._+-]+$/;
// Repository names and platforms also use a slash or a space. Captions are rendered as HTML, so no
// label may carry markup.
const SAFE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ._/+-]*$/;

/**
 * Validates and returns the published latest benchmark snapshot.
 * @param {any} [data]
 */
export function loadLatestBenchmark(data = latestBenchmark) {
	if (data?.schemaVersion !== 1 || !data.headline) {
		throw new Error('Invalid benchmark snapshot schema');
	}
	if (!SAFE_LABEL_RE.test(String(data.environment?.runner ?? ''))) {
		throw new Error('Invalid benchmark runner label');
	}
	if (!SAFE_LABEL_RE.test(String(data.official?.firebaseToolsVersion ?? ''))) {
		throw new Error('Invalid benchmark official firebaseToolsVersion');
	}
	for (const key of ['startupMs', 'idleMemoryMiB', 'peakMemoryMiB']) {
		const m = data.headline[key];
		if (
			!m ||
			!Number.isFinite(m.officialMedian) ||
			!Number.isFinite(m.fireemuMedian) ||
			!Number.isFinite(m.ratioMedian) ||
			m.officialMedian <= 0 ||
			m.fireemuMedian <= 0 ||
			m.ratioMedian <= 0
		) {
			throw new Error(`Invalid benchmark headline metric: ${key}`);
		}
	}
	for (const key of ['binarySizeMiB', 'officialBinarySizeMiB']) {
		if (key in data.headline) {
			const size = data.headline[key];
			if (!Number.isFinite(size) || size <= 0) throw new Error(`Invalid ${key}`);
		}
	}
	return data;
}

/**
 * Formats a metric value with its display unit.
 * @param {number} value
 * @param {string} unit
 */
export function formatMetricValue(value, unit) {
	const rounded = value >= 100 ? Math.round(value).toLocaleString('en-US') : Number(value.toFixed(1)).toString();
	return `${rounded} ${unit}`;
}

/** Smallest bar width, in percent, so a much shorter bar still shows up next to the longer one. */
export const BAR_MIN_PERCENT = 2;

/**
 * Bar widths, in percent of the track, for the horizontal comparison chart. The larger median
 * fills the track and the smaller one is drawn to scale, rounded to two decimals and never
 * narrower than BAR_MIN_PERCENT.
 * @param {{ officialMedian: number, fireemuMedian: number }} metric
 * @returns {{ official: number, fireemu: number }}
 */
export function barWidths(metric) {
	const official = metric?.officialMedian;
	const fireemu = metric?.fireemuMedian;
	if (
		typeof official !== 'number' ||
		typeof fireemu !== 'number' ||
		!Number.isFinite(official) ||
		!Number.isFinite(fireemu) ||
		official <= 0 ||
		fireemu <= 0
	) {
		throw new RangeError('Bar widths need two finite, positive medians');
	}
	const larger = Math.max(official, fireemu);
	return { official: barPercent(official, larger), fireemu: barPercent(fireemu, larger) };
}

/** Width of one bar, in percent of a track that `largest` fills. */
function barPercent(value, largest) {
	return Math.max(BAR_MIN_PERCENT, Math.round((value / largest) * 10_000) / 100);
}

/**
 * Formats a paired ratio badge, returning null when an advantage claim is not permitted.
 * @param {{ ratioMedian: number, ratioRange?: [number, number], advantageClaimAllowed?: boolean }} metric
 * @param {'faster' | 'less'} kind
 */
export function formatRatioBadge(metric, kind) {
	if (!metric?.advantageClaimAllowed || !Number.isFinite(metric.ratioMedian) || metric.ratioMedian <= 1) {
		return null;
	}
	const ratio = Number(metric.ratioMedian.toFixed(1));
	if (kind === 'faster') {
		return `${ratio}×`;
	}
	return `1/${ratio}`;
}

/**
 * Formats a paired reduction percentage (e.g. "−96%"), returning null when an advantage claim is not permitted.
 * @param {{ officialMedian: number, fireemuMedian: number, advantageClaimAllowed?: boolean }} metric
 */
export function formatReductionPercent(metric) {
	if (
		!metric?.advantageClaimAllowed ||
		!Number.isFinite(metric.officialMedian) ||
		!Number.isFinite(metric.fireemuMedian) ||
		metric.officialMedian <= 0 ||
		metric.fireemuMedian <= 0 ||
		metric.fireemuMedian >= metric.officialMedian
	) {
		return null;
	}
	const pct = Math.round((1 - metric.fireemuMedian / metric.officialMedian) * 100);
	if (pct <= 0) {
		return null;
	}
	return `−${pct}%`;
}

const isPositive = (value) => Number.isFinite(value) && value > 0;
const isPositiveInteger = (value) => Number.isInteger(value) && value > 0;

/** A shared run has one instance for every worker; a Test Worlds run has one world per worker. */
function isValidScenario(s) {
	const shared = s?.mode === 'shared' && s.instances === 1;
	const worlds = s?.mode === 'worlds' && s.emulator === 'fireemu' && s.instances === s.workers;
	return (
		(s?.emulator === 'official' || s?.emulator === 'fireemu') &&
		(shared || worlds) &&
		SAFE_LABEL_RE.test(String(s.id ?? '')) &&
		isPositiveInteger(s.vcpu) &&
		isPositiveInteger(s.workers) &&
		isPositive(s.wallClockSeconds) &&
		isPositive(s.peakPssMiB)
	);
}

/**
 * Validates and returns the published parallel Test Worlds measurements. The first scenario is the
 * official emulator run every badge compares with, and each CPU cap has an official run of its own,
 * so the page always shows a like-for-like figure next to the scaled-up ones.
 * @param {any} [data]
 */
export function loadTestWorldsBenchmark(data = testWorldsBenchmark) {
	if (data?.schemaVersion !== 1 || !Array.isArray(data.scenarios) || data.scenarios.length === 0) {
		throw new Error('Invalid Test Worlds snapshot schema');
	}
	const labels = {
		'suite.name': data.suite?.name,
		'suite.version': data.suite?.version,
		'environment.platform': data.environment?.platform,
		'environment.isolation': data.environment?.isolation,
		'fireemu.version': data.fireemu?.version,
		'fireemu.profile': data.fireemu?.profile,
		'official.firebaseToolsVersion': data.official?.firebaseToolsVersion,
	};
	for (const [name, label] of Object.entries(labels)) {
		if (!SAFE_NAME_RE.test(String(label ?? ''))) throw new Error(`Invalid Test Worlds label: ${name}`);
	}
	const { testFiles, tests, services } = data.suite;
	if (!isPositiveInteger(testFiles) || !isPositiveInteger(tests) || !Array.isArray(services) || services.length === 0) {
		throw new Error('Invalid Test Worlds suite');
	}
	const ids = new Set();
	for (const scenario of data.scenarios) {
		if (!isValidScenario(scenario) || ids.has(scenario.id)) {
			throw new Error(`Invalid Test Worlds scenario: ${scenario?.id}`);
		}
		ids.add(scenario.id);
	}
	if (data.scenarios[0].emulator !== 'official') {
		throw new Error('The first Test Worlds run must be the official emulator');
	}
	for (const { vcpu } of data.scenarios) {
		if (!data.scenarios.some((s) => s.emulator === 'official' && s.vcpu === vcpu)) {
			throw new Error(`No official emulator run at ${vcpu} vCPU`);
		}
	}
	return data;
}

/** Speedup over `base` with one decimal (e.g. "3.0×"), or null when `row` is not faster. */
function speedupOver(base, row) {
	const ratio = (base.wallClockSeconds / row.wallClockSeconds).toFixed(1);
	return Number(ratio) > 1 ? `${ratio}×` : null;
}

/** Whole-percent memory difference from `base`; negative when `row` uses less. */
function memoryChangePercent(base, row) {
	return Math.round((row.peakPssMiB / base.peakPssMiB - 1) * 100);
}

/**
 * Derives the rows, badges and bar widths of the parallel scaling panel. All bars of one metric
 * share one scale, and every badge compares with the first official run. `sameCpu` compares the run
 * with the most worlds against the official emulator at the same CPU cap.
 * @param {any} [data]
 */
export function compareTestWorlds(data = loadTestWorldsBenchmark()) {
	const { scenarios } = data;
	const baseline = scenarios[0];
	const slowest = Math.max(...scenarios.map((s) => s.wallClockSeconds));
	const heaviest = Math.max(...scenarios.map((s) => s.peakPssMiB));
	const rows = scenarios.map((scenario) => {
		const isBaseline = scenario === baseline;
		const change = memoryChangePercent(baseline, scenario);
		return {
			...scenario,
			isBaseline,
			timeBar: barPercent(scenario.wallClockSeconds, slowest),
			memoryBar: barPercent(scenario.peakPssMiB, heaviest),
			speedup: speedupOver(baseline, scenario),
			memoryChange: change === 0 ? null : `${change < 0 ? '−' : '+'}${Math.abs(change)}%`,
		};
	});
	const groups = [...new Set(rows.map((row) => row.vcpu))].map((vcpu) => ({
		vcpu,
		rows: rows.filter((row) => row.vcpu === vcpu),
	}));
	const most = rows.reduce((best, row) => (row.instances > best.instances ? row : best));
	const official = rows.find((row) => row.emulator === 'official' && row.vcpu === most.vcpu);
	const saving = -memoryChangePercent(official, most);
	return {
		groups,
		baseline,
		largest: { ...most, shareOfBaselineMemory: barPercent(most.peakPssMiB, baseline.peakPssMiB) },
		sameCpu: {
			official,
			speedup: speedupOver(official, most),
			memorySaving: saving > 0 ? `${saving}%` : null,
		},
	};
}
