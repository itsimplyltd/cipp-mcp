// IT Simply Ltd: spec source 4, the nearest earlier patch release when the running CIPP version is not published.

import fixture from './fixtures/openapi-fixture.json';
import { CATALOGUE_TTL_MS, CatalogueStore, EARLIER_PATCH_TTL_MS, defaultSpecFetchers, isEarlierPatch, searchEntries } from '../src/itsl/catalogue.js';
import { runMetaTool } from '../src/itsl/meta-tools.js';

const REPO = 'KelvinTegelaar/CIPP-API';
const RAW = `https://raw.githubusercontent.com/${REPO}`;
const API = (branch: string) =>
  `https://api.github.com/repos/${REPO}/commits?path=version_latest.txt&sha=${branch}&per_page=30`;
const spec = (ref: string) => `${RAW}/${ref}/Config/openapi.json`;
const versionAt = (ref: string) => `${RAW}/${ref}/version_latest.txt`;
const commits = (...shas: string[]) => shas.map((sha) => ({ sha }));

type Routes = Record<string, string | object>;

function setup(initial: Routes, reported = '11.6.1') {
  const state = { routes: initial, reported, now: 1_000_000 };
  const calls: string[] = [];
  const fetchImpl = jest.fn(async (url: string) => {
    calls.push(url);
    const r = state.routes[url];
    if (r === undefined) return { ok: false, status: 404, text: async () => 'nope' } as unknown as Response;
    return { ok: true, status: 200, text: async () => (typeof r === 'string' ? r : JSON.stringify(r)) } as unknown as Response;
  });
  const api = { callEndpoint: jest.fn(async () => ({ LocalCIPPAPIVersion: state.reported })) };
  const logs = { info: jest.fn(), warn: jest.fn(), debug: jest.fn(), error: jest.fn() };
  const store = new CatalogueStore(CATALOGUE_TTL_MS, () => state.now);
  const fetchers = () => defaultSpecFetchers(api as never, fetchImpl as unknown as typeof fetch);
  const specCalls = () => calls.filter((u) => u.endsWith('/Config/openapi.json'));
  return { state, calls, specCalls, logs, store, api, fetchers, get: () => store.get(fetchers(), logs) };
}

/** The live case of December 2026: CIPP runs 11.6.1, the repo stops at 11.6.0 and has no 11.6.0 tag. */
const LIVE: Routes = {
  [versionAt('master')]: '11.6.0\n',
  [versionAt('dev')]: '11.6.0\n',
  [API('master')]: commits('aaaaaaa1', 'bbbbbbb2'),
  [API('dev')]: commits('aaaaaaa1'),
  [versionAt('aaaaaaa1')]: '11.6.0',
  [versionAt('bbbbbbb2')]: '11.5.0',
  [spec('master')]: fixture,
  [spec('dev')]: fixture,
  [spec('aaaaaaa1')]: fixture,
  [spec('bbbbbbb2')]: fixture,
};

describe('isEarlierPatch', () => {
  it.each([
    ['11.6.0', '11.6.1', true],
    ['11.6.9', '11.6.10', true],
    ['11.6.1', '11.6.1', false],
    ['11.6.2', '11.6.1', false],
    ['11.5.9', '11.6.1', false],
    ['10.6.0', '11.6.1', false],
    ['11.6', '11.6.1', false],
    [undefined, '11.6.1', false],
  ])('%p before %p: %p', (a, b, want) => {
    expect(isEarlierPatch(a, b)).toBe(want);
  });
});

describe('github-earlier-patch', () => {
  beforeEach(() => {
    delete process.env.ITSL_SPEC_BRANCHES;
  });

  it('loads 11.6.0 for a CIPP on 11.6.1, from the release commit rather than a branch head, and warns', async () => {
    const t = setup(LIVE);
    const cat = await t.get();
    expect(cat).toMatchObject({ source: 'github-earlier-patch', version: '11.6.0', runningVersion: '11.6.1' });
    expect(t.specCalls()).toEqual([spec('11.6.1'), spec('11.6.0'), spec('aaaaaaa1')]);
    expect(t.logs.warn).toHaveBeenCalledWith('CIPP catalogue is for an earlier patch release', { running: '11.6.1', using: '11.6.0' });
  });

  it('prefers the release tag, and the nearest patch', async () => {
    const t = setup({ [spec('11.6.0')]: fixture, [spec('11.6.2')]: fixture }, '11.6.3');
    expect(await t.get()).toMatchObject({ version: '11.6.2', runningVersion: '11.6.3' });
    expect(t.specCalls()).toEqual([spec('11.6.3'), spec('11.6.2')]);
  });

  it('is not used when the exact version is published', async () => {
    const t = setup({ ...LIVE, [versionAt('dev')]: '11.6.1' });
    const cat = await t.get();
    expect(cat).toMatchObject({ source: 'github-branch-matching-version', version: '11.6.1' });
    expect(cat.runningVersion).toBeUndefined();
    expect(searchEntries(cat, {}, () => true)).not.toHaveProperty('catalogueNote');
  });

  it.each([
    ['a newer patch', '11.6.2'],
    ['an earlier minor', '11.5.9'],
    ['a newer minor', '11.7.0'],
    ['another major', '10.6.0'],
  ])('refuses %s (%s)', async (_what, published) => {
    const t = setup({ [versionAt('master')]: published, [spec('master')]: fixture, [spec(published)]: fixture });
    await expect(t.get()).rejects.toThrow(/github-earlier-patch: no earlier 11\.6 patch release is published/);
    expect(t.specCalls()).toEqual([spec('11.6.1'), spec('11.6.0')]);
  });

  it('a .0 release has nothing earlier to fall back to', async () => {
    const t = setup(LIVE, '11.7.0');
    await expect(t.get()).rejects.toThrow(/no earlier 11\.7 patch/);
    expect(t.specCalls()).toEqual([spec('11.7.0')]);
  });

  it('a GitHub fault does not replace a loaded exact catalogue with an earlier one', async () => {
    const t = setup({ [spec('11.6.1')]: fixture });
    const exact = await t.get();
    t.state.routes = { [spec('11.6.0')]: fixture };
    t.state.now += CATALOGUE_TTL_MS + 1;
    expect(await t.get()).toBe(exact);
    expect(t.logs.warn).toHaveBeenCalledWith('CIPP spec refresh failed; serving the last good catalogue', expect.anything());
  });

  it('looks for the exact version again after an hour, not six', async () => {
    const t = setup(LIVE);
    const first = await t.get();
    t.state.routes = { ...LIVE, [spec('11.6.1')]: fixture };
    t.state.now += EARLIER_PATCH_TTL_MS - 1;
    expect(await t.get()).toBe(first);
    t.state.now += 2;
    const cat = await t.get();
    expect(cat).toMatchObject({ source: 'github-tag-file', version: '11.6.1' });
    expect(cat.runningVersion).toBeUndefined();
  });

  it('gives every endpoint the same tier as an exact match on the same spec', async () => {
    const tiers = (c: { entries: Map<string, { tier: string }> }) => [...c.entries].map(([k, e]) => [k, e.tier]);
    const exact = await setup({ [spec('11.6.0')]: fixture }, '11.6.0').get();
    expect(tiers(await setup(LIVE).get())).toEqual(tiers(exact));
  });

  it('cipp_search_tools tells the caller which version the list is for', async () => {
    const t = setup(LIVE);
    const res = await runMetaTool('cipp_search_tools', {}, {
      service: t.api as never,
      logger: t.logs,
      ctx: { tier: 'read', user: 'user@example.com' } as never,
      store: t.store,
      fetchers: t.fetchers(),
    });
    expect(res.isError).toBeUndefined();
    expect(JSON.parse(res.content[0].text).catalogueNote).toMatch(/CIPP is running 11\.6\.1.*could not be found.*This list is for 11\.6\.0/);
  });
});
