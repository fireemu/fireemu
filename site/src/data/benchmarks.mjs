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
