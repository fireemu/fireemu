import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import {
	AREAS,
	archivedEvidence,
	productSurfaceRows,
	productionAreaRows,
	verifiedAreaCount,
	capabilityRows,
	loadRepositoryData,
} from './compat.mjs';

const surface = (overrides) => ({
	id: 'firestore',
	title: 'Cloud Firestore',
	scope: 'active',
	state: 'claimed',
	official: true,
	officialDefaultPort: 8080,
	...overrides,
});

test('product rows describe each scope and state in user terms', () => {
	const rows = productSurfaceRows({
		surfaces: [
			surface({}),
			surface({ id: 'appcheck', title: 'Firebase App Check', state: 'addition', official: false, officialDefaultPort: undefined }),
			surface({ id: 'database', title: 'Firebase Realtime Database', scope: 'deferred', state: 'none', officialDefaultPort: 9000 }),
			surface({ id: 'extensions', title: 'Firebase Extensions', scope: 'not-planned', state: 'none' }),
		],
	});
	assert.deepEqual(
		rows.map((r) => [r.id, r.status, r.port]),
		[
			['firestore', 'Supported', 8080],
			['appcheck', 'Supported (Fireemu addition)', null],
			['database', 'Not yet supported', 9000],
			['extensions', 'Not planned', 8080],
		],
	);
});

test('an active surface without a claim is reported as a gap, never as supported', () => {
	const [row] = productSurfaceRows({ surfaces: [surface({ state: 'gap' })] });
	assert.equal(row.status, 'Partially supported');
});

test('an unknown scope or state fails the build instead of being shown as supported', () => {
	assert.throws(() => productSurfaceRows({ surfaces: [surface({ state: 'mystery' })] }), /mystery/);
	assert.throws(() => productSurfaceRows({ surfaces: [surface({ scope: 'mystery' })] }), /mystery/);
});

const closure = (parent, statuses, extra = {}) => ({
	parent,
	parentStatus: 'COMPAT_VERIFIED',
	conditions: statuses.map((status, i) => ({ conditionId: `${parent}/c${i}`, status })),
	...extra,
});

test('production area rows count verified conditions and approved differences', () => {
	const rows = productionAreaRows([
		closure('FS-DATA-WRITE', ['VERIFIED', 'VERIFIED', 'KNOWN_DIFFERENCE_APPROVED'], {
			approvedKnownDifferences: [{ conditionId: 'FS-DATA-WRITE/c2', reason: 'Estimated bound.' }],
		}),
		closure('PUBSUB', ['VERIFIED'], {
			knownDifferences: { cache: { statement: 'Negative cache is not emulated.' } },
		}),
	]);
	const fs = rows.find((r) => r.parent === 'FS-DATA-WRITE');
	assert.equal(fs.verified, 2);
	assert.equal(fs.total, 3);
	assert.equal(fs.status, 'Verified against production');
	assert.deepEqual(fs.knownDifferences, ['Estimated bound.']);
	assert.equal(fs.product, AREAS['FS-DATA-WRITE'].product);
	const pubsub = rows.find((r) => r.parent === 'PUBSUB');
	assert.deepEqual(pubsub.knownDifferences, ['Negative cache is not emulated.']);
});

test('rows are ordered by product and then by area', () => {
	const rows = productionAreaRows([
		closure('PUBSUB', ['VERIFIED']),
		closure('FS-RULES', ['VERIFIED']),
		closure('AUTH-MFA', ['VERIFIED']),
		closure('FS-DATA-WRITE', ['VERIFIED']),
	]);
	assert.deepEqual(
		rows.map((r) => r.parent),
		['FS-DATA-WRITE', 'FS-RULES', 'AUTH-MFA', 'PUBSUB'],
	);
});

test('an area that is not verified is never labelled verified', () => {
	const [row] = productionAreaRows([{ ...closure('FS-RULES', ['VERIFIED']), parentStatus: 'IN_PROGRESS' }]);
	assert.equal(row.status, 'In progress');
});

test('a reopened parent remains in progress while retaining verified leaf counts', () => {
	const [row] = productionAreaRows([{ ...closure('FS-PIPELINE', ['VERIFIED']), parentStatus: 'IMPLEMENTING' }]);
	assert.equal(row.status, 'In progress');
	assert.equal(row.verified, 1);
});

test('an unmapped production area fails the build so it gets a description', () => {
	assert.throws(() => productionAreaRows([closure('NEW-AREA', ['VERIFIED'])]), /NEW-AREA/);
});

test('an unknown condition status fails the build', () => {
	assert.throws(() => productionAreaRows([closure('FS-RULES', ['MAYBE'])]), /MAYBE/);
});

test('capability rows group by product and keep the manifest status', () => {
	const rows = capabilityRows({
		'FS-QRY-1': { status: 'implemented' },
		'APPCHECK-REPLAY-1': { status: 'unsupported', notes: ['no replay'] },
		'ST-OBJ-1': { status: 'partial', implemented: ['a'], unimplemented: ['b'] },
	});
	assert.deepEqual(
		rows.map((r) => [r.id, r.product, r.status]),
		[
			['FS-QRY-1', 'Cloud Firestore', 'Implemented'],
			['ST-OBJ-1', 'Cloud Storage', 'Partial'],
			['APPCHECK-REPLAY-1', 'App Check', 'Not supported'],
		],
	);
	assert.deepEqual(rows[1].unimplemented, ['b']);
});

test('an unknown capability prefix fails the build', () => {
	assert.throws(() => capabilityRows({ 'ZZZ-1': { status: 'implemented' } }), /ZZZ-1/);
});

test('the repository data maps completely', async () => {
	const data = await loadRepositoryData();
	assert.ok(productSurfaceRows(data.contract).length > 0);
	const areas = productionAreaRows(data.closures);
	assert.equal(areas.length, data.closures.length);
	assert.ok(capabilityRows(data.capabilities).length > 0);
});

test('Remote Config is registered as a production compatibility area', async () => {
	const { closures } = await loadRepositoryData();
	const record = closures.find((entry) => entry.parent === 'REMOTE-CONFIG');
	assert.ok(record, 'missing Remote Config parent');
	const [row] = productionAreaRows([record]);
	assert.equal(row.product, 'Firebase Remote Config');
	assert.ok(row.total > 0);
	assert.ok(record.conditions.every((condition) =>
		condition.conditionId.startsWith('REMOTE-CONFIG/')));
	assert.equal(new Set(row.conditions.map((condition) => condition.id)).size, row.total);
	assert.equal(row.conditions.find((condition) => condition.id === 'client-fetch-and-activate')?.status, 'VERIFIED');
	assert.equal(row.conditions.find((condition) => condition.id === 'realtime-updates')?.status, 'VERIFIED');
	assert.match(row.covers, /Web SDK fetch-and-activate and real-time updates are verified for the recorded cases in both profiles/);
	assert.match(row.covers, /Android and Apple SDK fetch-and-activate and real-time updates are verified for the recorded cases in both profiles/);
	assert.equal(record.parentStatus, "COMPAT_VERIFIED");
	assert.ok(row.knownDifferences.some((reason) => reason.includes("scoped Installations fixture")));
	const trigger = record.conditions.find((condition) => condition.conditionId === 'REMOTE-CONFIG/publish-trigger');
	assert.ok(trigger?.localEvidence?.includes('crates/fireemu/tests/functions_remote_config.rs'));
	assert.ok(row.archivedEvidence.some(({ href }) =>
		href === 'https://github.com/fireemu/fireemu/blob/legacy/rust-v0/crates/fireemu/tests/functions_remote_config.rs'));
});

test('archived Rust evidence links to the archive branch, and nothing else does', () => {
	const base = 'https://github.com/fireemu/fireemu/blob/legacy/rust-v0/';
	for (const [text, path] of [
		['crates/a/tests/b.rs', 'crates/a/tests/b.rs'],
		['crates/a/tests/b.rs#some_test', 'crates/a/tests/b.rs'],
		['crates/a/tests/b.rs:some_test', 'crates/a/tests/b.rs'],
		['crates/a/tests/b.rs: 3 passed', 'crates/a/tests/b.rs'],
		['verification/quint/Model.qnt', 'verification/quint/Model.qnt'],
		['verification/kani/proof.rs', 'verification/kani/proof.rs'],
		['legacy/rust-v0:tools/old/check.rs#check', 'tools/old/check.rs'],
	]) {
		assert.deepEqual(archivedEvidence(text), { path, href: base + path }, text);
	}
	for (const text of [
		'verification/tla/Model.tla',
		'verification/requirements/requirements.json',
		'tools/old/check.rs',
		'see crates/a/tests/b.rs',
		'legacy/rust-v0:',
		'legacy/rust-v0:/etc/passwd',
	]) {
		assert.equal(archivedEvidence(text), null, text);
	}
});

test('an area lists each archived file it cites once', () => {
	const [row] = productionAreaRows([
		closure('RTDB', ['VERIFIED'], { tests: ['crates/b.rs#x', 'crates/a.rs', { also: 'crates/b.rs#y' }, 'docs/a.md'] }),
	]);
	assert.deepEqual(row.archivedEvidence.map(({ path }) => path), ['crates/a.rs', 'crates/b.rs']);
});

test('the site links exactly the archived files the closure lock pins', async () => {
	const { findRepoRoot } = await import('./compat.mjs');
	const lock = JSON.parse(await readFile(`${findRepoRoot()}/spec/compatibility/closure/record-digests.json`, 'utf8'));
	const rows = productionAreaRows((await loadRepositoryData()).closures);
	const linked = new Set(rows.flatMap((row) => row.archivedEvidence.map(({ path }) => path)));
	assert.deepEqual([...linked].sort(), Object.keys(lock.legacyRust.records).sort());
	assert.equal(lock.legacyRust.ref, 'legacy/rust-v0');
});

test('the repository root is found from a nested directory and refused outside a checkout', async () => {
	const { findRepoRoot } = await import('./compat.mjs');
	const root = findRepoRoot();
	assert.equal(findRepoRoot(`${root}/site/src/data`), root);
	assert.throws(() => findRepoRoot('/'), /no repository checkout/);
});

test('capability text never publishes a private docs.local path', () => {
	const [row] = capabilityRows({
		'PUBSUB-WIRE-1': {
			status: 'implemented',
			notes: ['push is unchecked (docs.local/issues/open/push-gap.md); see the matrix'],
			implemented: ['see docs.local/notes.md'],
		},
	});
	assert.deepEqual(row.notes, ['push is unchecked; see the matrix']);
	assert.deepEqual(row.implemented, ['see (private note)']);
});

test('the suite column says what a non-emulator surface is', () => {
	const rows = productSurfaceRows({
		surfaces: [
			surface({ id: 'appcheck', state: 'addition', official: false }),
			surface({ id: 'cli', state: 'claimed', official: false }),
			surface({ id: 'firestore' }),
		],
	});
	assert.deepEqual(rows.map((r) => r.inSuite), ['No (Fireemu addition)', '—', 'Yes']);
});

test('the home page counts the areas whose parent is verified against production', async () => {
	const record = (parent, parentStatus) => ({ parent, parentStatus, conditions: [] });
	assert.equal(
		verifiedAreaCount([
			record('FS-DATA-WRITE', 'COMPAT_VERIFIED'),
			record('FS-PIPELINE', 'COMPAT_VERIFIED'),
			record('RTDB', 'IMPLEMENTING'),
		]),
		2,
	);
	assert.equal(verifiedAreaCount([]), 0);
	// The count on the page is the number of verified rows of the production table.
	const closures = (await loadRepositoryData()).closures;
	assert.equal(
		verifiedAreaCount(closures),
		productionAreaRows(closures).filter((row) => row.status === 'Verified against production').length,
	);
});

test('the Python parent is verified for the six recorded event families and lists its declared differences', async () => {
	const data = await loadRepositoryData();
	const python = data.closures.find((record) => record.parent === 'FUNCTIONS-PYTHON');
	assert.ok(python);
	const [row] = productionAreaRows([python]);
	assert.equal(row.product, 'Cloud Functions');
	assert.equal(row.title, 'Python functions');
	assert.equal(row.status, 'Verified against production');
	assert.equal(row.verified, 6);
	assert.equal(row.total, 6, 'Auth blocking and deployment are excluded from the parent');
	assert.equal(verifiedAreaCount([python]), 1);
	assert.deepEqual(new Set(row.conditions.map((condition) => condition.status)), new Set(['VERIFIED']));
	assert.deepEqual(row.knownDifferences, python.declaredDifferences.map((entry) => entry.reason));
	assert.equal(row.knownDifferences.length, 4);
});

for (const status of ['PRODUCTION_RECORDED', 'OPEN', 'NOT_COMPARED']) {
	test(`${status} is retained without increasing the verified count`, () => {
		const [row] = productionAreaRows([closure('FUNCTIONS-HTTP', [status, 'VERIFIED'], { parentStatus: 'IMPLEMENTING' })]);
		assert.equal(row.status, 'In progress');
		assert.equal(row.verified, 1);
		assert.equal(row.total, 2);
		assert.equal(row.conditions[0].status, status);
	});
}
test('Hosting implementation conditions remain unverified in production', () => {
	const record = closure('HOSTING', ['UNVERIFIED'], { parentStatus: 'IMPLEMENTING' });
	const [row] = productionAreaRows([record]);
	assert.equal(row.product, 'Firebase Hosting');
	assert.equal(row.status, 'In progress');
	assert.equal(row.verified, 0);
	assert.equal(verifiedAreaCount([record]), 0);
});

test('the task queue area is listed, at either status, with PLANNED and NOT_COMPARED conditions allowed', () => {
	for (const parentStatus of ['IMPLEMENTING', 'COMPAT_VERIFIED']) {
		const [row] = productionAreaRows([
			{
				parent: 'TASK-QUEUE-FUNCTIONS',
				parentStatus,
				conditions: [
					{ conditionId: 'TASK-QUEUE-FUNCTIONS/create-answer-shape', status: 'VERIFIED' },
					{ conditionId: 'TASK-QUEUE-FUNCTIONS/dedup-window-expiry', status: 'NOT_COMPARED' },
					{ conditionId: 'TASK-QUEUE-FUNCTIONS/closure-review', status: 'PLANNED' },
				],
			},
		]);
		assert.equal(row.product, 'Cloud Functions');
		assert.equal(row.title, 'Task queue functions');
		assert.equal(row.total, 3);
		assert.equal(row.verified, 1);
		assert.deepEqual(row.conditions.map((c) => c.status), ['VERIFIED', 'NOT_COMPARED', 'PLANNED']);
	}
	assert.equal(verifiedAreaCount([{ parent: 'TASK-QUEUE-FUNCTIONS', parentStatus: 'IMPLEMENTING', conditions: [] }]), 0);
	assert.equal(verifiedAreaCount([{ parent: 'TASK-QUEUE-FUNCTIONS', parentStatus: 'COMPAT_VERIFIED', conditions: [] }]), 1);
});
