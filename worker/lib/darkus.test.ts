import { describe, it, expect } from 'vitest';
import {
  md5Hex,
  isBanned,
  parseAhmia,
  parseTorch,
  parseNotevil,
  parseEngineResults,
  searchUrlFor,
  renderReport,
  parseCommand,
  darkusStats,
  DARKUS_ENGINES,
  type DarkusResult,
} from './darkus';

describe('Darkus MD5 + blacklist', () => {
  it('matches standard MD5 test vectors', () => {
    expect(md5Hex('')).toBe('d41d8cd98f00b204e9800998ecf8427e');
    expect(md5Hex('abc')).toBe('900150983cd24fb0d6963f7d28e17f72');
    expect(md5Hex('message digest')).toBe('f96b697d7cb7938d525a2f31aaf161d0');
    expect(md5Hex('http://example.onion/')).toBe(md5Hex('http://example.onion/'));
  });

  it('checks banned hashes case-insensitively and validates shape', () => {
    const hash = md5Hex('http://bad.onion/');
    expect(isBanned(`banned:\n${hash}\n`, hash)).toBe(true);
    expect(isBanned(`banned:\n${hash.toUpperCase()}\n`, hash)).toBe(true); // case-insensitive match
    expect(isBanned('empty', 'abc')).toBe(false);
  });
});

describe('Darkus result parsers', () => {
  const ahmiaHtml = `
    <ul>
      <li class="result"><h4>Example Onion</h4><a href="/redirect?redirect_url=http%3A%2F%2Fabc.onion%2F">link</a><p>A description</p><span class="lastSeen" data-timestamp="2026-12-01"></span></li>
      <li class="result"><h4>Second</h4><a href="https://ahmia.fi/redirect_url=http://def.onion">link</a><p>Other</p></li>
    </ul>`;

  it('parses Ahmia rows, unwrapping redirect_url and keeping MD5', () => {
    const rows = parseAhmia(ahmiaHtml);
    expect(rows).toHaveLength(2);
    expect(rows[0]?.url).toBe('http://abc.onion/');
    expect(rows[0]?.title).toBe('Example Onion');
    expect(rows[0]?.description).toBe('A description');
    expect(rows[0]?.timestamp).toBe('2026-12-01');
    expect(rows[0]?.md5).toBe(md5Hex('http://abc.onion/'));
    expect(rows[1]?.url).toBe('http://def.onion');
  });

  it('parses Torch and notevil rows with their upstream selectors', () => {
    const torch = '<div class="result mb-3"><h5>Torch Site</h5><a href="http://torch1.onion">x</a><p>desc</p></div>';
    const torchRows = parseTorch(torch);
    expect(torchRows[0]).toMatchObject({ title: 'Torch Site', url: 'http://torch1.onion', description: 'desc' });
    const notevil =
      '<div class="row"><a href="/one">1</a><a href="/two">2</a><a href="http://nev.onion">Nevil</a><span>summary</span></div>';
    const nevRows = parseNotevil(notevil);
    expect(nevRows[0]).toMatchObject({ title: 'Nevil', url: 'http://nev.onion', description: 'summary' });
  });

  it('routes by engine id and returns nothing for unknown engines', () => {
    expect(parseEngineResults('ahmia', ahmiaHtml)).toHaveLength(2);
    expect(parseEngineResults('ahmia-onion', ahmiaHtml)).toHaveLength(2);
    expect(parseEngineResults('unknown', ahmiaHtml)).toEqual([]);
  });
});

describe('Darkus runtime boundary + exports', () => {
  it('only proxies the clear-web engine; onion engines are live-only', () => {
    expect(searchUrlFor('ahmia', 'test query', '7')).toContain('ahmia.fi/search/?q=test%20query&d=7');
    expect(searchUrlFor('ahmia-onion', 'x')).toBeNull();
    expect(searchUrlFor('torch', 'x')).toBeNull();
    expect(searchUrlFor('notevil', 'x')).toBeNull();
    expect(DARKUS_ENGINES.filter((e) => e.requiresTor)).toHaveLength(3);
    expect(darkusStats()).toMatchObject({ engines: 4, live: 1, torOnly: 3 });
  });

  it('serialises txt/md/html/dk reports without upstream calls', () => {
    const rows: DarkusResult[] = [
      { title: 'A', url: 'http://a.onion', description: 'd', timestamp: null, md5: md5Hex('http://a.onion') },
    ];
    expect(renderReport('Ahmia', rows, 'txt')).toContain('MD5-Url:');
    expect(renderReport('Ahmia', rows, 'md')).toContain('## A');
    expect(renderReport('Ahmia', rows, 'html')).toContain('<a href="http://a.onion"');
    const dk = renderReport('Ahmia', rows, 'dk');
    expect(atob(dk)).toContain('Title: A');
  });

  it('parses the documented command set', () => {
    expect(parseCommand('Help')).toMatchObject({ kind: 'help' });
    expect(parseCommand('darkus-exit')).toMatchObject({ kind: 'exit' });
    expect(parseCommand('DB-S')).toMatchObject({ kind: 'db', value: 'db-s' });
    expect(parseCommand('--Check http://a.onion')).toMatchObject({ kind: 'check', value: 'http://a.onion' });
    expect(parseCommand('ransomware')).toMatchObject({ kind: 'search', value: 'ransomware' });
  });
});
