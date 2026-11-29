const { test, describe } = require('node:test');
const assert = require('node:assert/strict');

async function parser() {
  return import('../src/lib/bulk-ioc.mjs');
}

describe('bulk IOC preview parser', () => {
  test('preserves original input while normalizing defanged IOCs', async () => {
    const { parseBulkIocs } = await parser();
    const [row] = parseBulkIocs('hxxps://Evil[.]Example/path');
    assert.equal(row.original, 'hxxps://Evil[.]Example/path');
    assert.equal(row.normalized, 'evil.example');
    assert.equal(row.type, 'url');
    assert.equal(row.valid, true);
  });

  test('classifies URLs separately while scanning normalized hostname', async () => {
    const { parseBulkIocs } = await parser();
    const [row] = parseBulkIocs('https://example.com/login');
    assert.equal(row.type, 'url');
    assert.equal(row.normalized, 'example.com');
  });

  test('marks repeated normalized IOCs as duplicates', async () => {
    const { parseBulkIocs } = await parser();
    const rows = parseBulkIocs('EXAMPLE.COM\nexample[.]com');
    assert.equal(rows[0].duplicate, false);
    assert.equal(rows[1].duplicate, true);
    assert.equal(rows[1].selected, false);
  });

  test('keeps invalid rows with a useful reason', async () => {
    const { parseBulkIocs } = await parser();
    const [row] = parseBulkIocs('not an indicator');
    assert.equal(row.valid, false);
    assert.equal(row.selected, false);
    assert.match(row.invalidReason, /Unsupported or invalid IOC/);
  });

  test('extracts scalar values from JSON input', async () => {
    const { parseBulkIocs } = await parser();
    const rows = parseBulkIocs(JSON.stringify({ src: '192.0.2.10', nested: ['example.com'] }), 'json');
    assert.deepEqual(rows.map(row => row.normalized), ['192.0.2.10', 'example.com']);
  });

  test('keeps malformed JSON visible as an error row', async () => {
    const { parseBulkIocs } = await parser();
    const [row] = parseBulkIocs('{"ioc":', 'json');
    assert.equal(row.invalidReason, 'Malformed JSON');
    assert.equal(row.selected, false);
  });

  test('parses quoted CSV cells without splitting embedded commas', async () => {
    const { parseBulkIocs } = await parser();
    const rows = parseBulkIocs('"https://evil.example/path?a=1,b=2",owner', 'csv');
    assert.equal(rows[0].normalized, 'evil.example');
  });

  test('reads a pasted Kibana table row as its IOC-shaped tokens', async () => {
    const { parseBulkIocs } = await parser();
    const rows = parseBulkIocs('106.219.88.71\t1\n109.105.210.59  1\nd41d8cd98f00b204e9800998ecf8427e\tmalware.exe');
    assert.deepEqual(rows.map(r => r.normalized), ['106.219.88.71', '109.105.210.59', 'd41d8cd98f00b204e9800998ecf8427e']);
    assert.deepEqual(rows.map(r => r.type), ['ip', 'ip', 'hash']);
    assert.deepEqual(rows.map(r => r.valid), [true, true, true]);
    assert.equal(rows[0].original, '106.219.88.71\t1');
  });

  test('drops a filename next to a hash instead of reading it as a domain', async () => {
    const { parseBulkIocs } = await parser();
    const rows = parseBulkIocs('d41d8cd98f00b204e9800998ecf8427e  report.pdf');
    assert.deepEqual(rows.map(r => [r.normalized, r.type]), [['d41d8cd98f00b204e9800998ecf8427e', 'hash']]);
  });

  test('keeps every indicator on a row that carries more than one', async () => {
    const { parseBulkIocs } = await parser();
    // Real paste: the count column was overwritten by a second IP.
    const rows = parseBulkIocs('128.11.13.50  1.1.1.1\n140.213.15.227  1');
    assert.deepEqual(rows.map(r => r.normalized), ['128.11.13.50', '1.1.1.1', '140.213.15.227']);
    assert.ok(rows.every(r => r.valid && !r.duplicate));
  });

  test('a bare list of one IOC per line is unchanged by token splitting', async () => {
    const { parseBulkIocs } = await parser();
    const rows = parseBulkIocs('8.8.8.8\nexample.com\nd41d8cd98f00b204e9800998ecf8427e');
    assert.deepEqual(rows.map(r => [r.normalized, r.type]), [
      ['8.8.8.8', 'ip'], ['example.com', 'domain'], ['d41d8cd98f00b204e9800998ecf8427e', 'hash'],
    ]);
  });

  test('caps preview rows before scanning', async () => {
    const { parseBulkIocs, MAX_BULK_IOCS } = await parser();
    const rows = parseBulkIocs(Array.from({ length: MAX_BULK_IOCS + 10 }, (_, i) => `host${i}.example.com`).join('\n'));
    assert.equal(rows.length, MAX_BULK_IOCS);
  });

  test('caps raw text before parsing', async () => {
    const { parseBulkIocs, MAX_BULK_INPUT_CHARS } = await parser();
    const rows = parseBulkIocs(`${'x'.repeat(MAX_BULK_INPUT_CHARS)}\nexample.com`);
    assert.equal(rows.some(row => row.normalized === 'example.com'), false);
  });

  test('selects at most 100 rows and 100 domains by default', async () => {
    const { parseBulkIocs, MAX_SELECTED_DOMAINS } = await parser();
    const rows = parseBulkIocs([...Array.from({ length: 120 }, (_, i) => `domain${i}.example.com`), ...Array.from({ length: 80 }, (_, i) => `192.0.2.${i % 255}`)].join('\n'));
    assert.equal(rows.filter(row => row.selected && row.type === 'domain').length, MAX_SELECTED_DOMAINS);
    assert.equal(rows.filter(row => row.selected).length, 100);
  });
});
