import latestBenchmark from './benchmarks/latest.json' with { type: 'json' };

const SAFE_LABEL_RE = /^[A-Za-z0-9._+-]+$/;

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
	const scale = (value) => Math.max(BAR_MIN_PERCENT, Math.round((value / larger) * 10_000) / 100);
	return { official: scale(official), fireemu: scale(fireemu) };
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
