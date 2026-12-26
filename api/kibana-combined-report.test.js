'use strict';
/**
 * Kibana combined EOD report: DCI and CTBC share one layout but read
 * different rule-name columns ("signal.rule.name" vs "kibana.alert.rule.name").
 * SMI / MMS inputs are no longer supported.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const { Readable } = require('node:stream');
const ExcelJS = require('exceljs');

const handler = require('./kibana-combined-report');

const BOUNDARY = '----kerennnnEodBoundary';

function multipartBody(fields = {}, files = {}) {
  const chunks = [];
  for (const [name, value] of Object.entries(fields)) {
    chunks.push(Buffer.from(
      `--${BOUNDARY}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`));
  }
  for (const [name, { filename, content }] of Object.entries(files)) {
    chunks.push(Buffer.from(
      `--${BOUNDARY}\r\nContent-Disposition: form-data; name="${name}"; filename="${filename}"\r\nContent-Type: text/csv\r\n\r\n`));
    chunks.push(Buffer.from(content));
    chunks.push(Buffer.from('\r\n'));
  }
  chunks.push(Buffer.from(`--${BOUNDARY}--\r\n`));
  return Buffer.concat(chunks);
}

function request({ fields, files } = {}) {
  const req = Readable.from([multipartBody(fields, files)]);
  req.method = 'POST';
  req.headers = { 'content-type': `multipart/form-data; boundary=${BOUNDARY}` };
  // requireAuth() short-circuits on a revalidated request; no cookie needed here.
  req.authCurrent = true;
  req.auth = { userId: 1, role: 'admin', username: 'tester' };
  return req;
}

function response() {
  return {
    statusCode: null,
    body: null,
    headers: {},
    setHeader(name, value) { this.headers[name.toLowerCase()] = value; },
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
    end(body) { this.body = body ?? this.body; return this; },
  };
}

async function run(input) {
  const res = response();
  await handler(request(input), res);
  return res;
}

async function loadSheets(buf) {
  const wb = new ExcelJS.Workbook();
  await wb.xlsx.load(buf);
  return wb;
}

const DCI_CSV = [
  'signal.rule.name: Ascending,signal.rule.severity: Descending,@timestamp: Descending',
  'DCI Brute Force,7,"Oct 11, 2026 @ 08:15:30.000"',
].join('\n');

const CTBC_CSV = [
  'kibana.alert.rule.name: Descending,kibana.alert.severity: Descending,@timestamp: Descending',
  'CTBC Suspicious Login,3,"Oct 11, 2026 @ 09:45:00.000"',
].join('\n');

test('DCI csv maps alarm name from signal.rule.name', async () => {
  const res = await run({
    fields: { report_date: '2026-10-11', shift_name: 'Morning' },
    files: { dci: { filename: 'dci.csv', content: DCI_CSV } },
  });
  assert.equal(res.statusCode, 200);
  const wb = await loadSheets(res.body);
  assert.deepEqual(wb.worksheets.map(w => w.name), ['DCI']);
  const sheet = wb.getWorksheet('DCI');
  assert.deepEqual(sheet.getRow(1).values.slice(1), ['Date', 'Alarm Name', 'Severity', 'Alarm Time', 'Alarm Taken', 'Min', 'Shift Name']);
  const row = sheet.getRow(2).values;
  assert.equal(row[2], 'DCI Brute Force');
  assert.equal(row[3], '7');
  assert.equal(row[4], '08:15:30');
  assert.equal(row[5], '08:20:30');
  assert.equal(row[6], 5);
  assert.equal(row[7], 'Morning');
});

test('CTBC csv maps alarm name from kibana.alert.rule.name', async () => {
  const res = await run({
    fields: { report_date: '2026-10-11', shift_name: 'Night' },
    files: { ctbc: { filename: 'ctbc.csv', content: CTBC_CSV } },
  });
  assert.equal(res.statusCode, 200);
  const wb = await loadSheets(res.body);
  assert.deepEqual(wb.worksheets.map(w => w.name), ['CTBC']);
  const row = wb.getWorksheet('CTBC').getRow(2).values;
  assert.equal(row[2], 'CTBC Suspicious Login');
  assert.equal(row[4], '09:45:00');
  assert.equal(row[7], 'Night');
});

test('DCI and CTBC together produce one sheet each, in order', async () => {
  const res = await run({
    fields: { report_date: '2026-10-11', shift_name: 'Morning' },
    files: {
      dci: { filename: 'dci.csv', content: DCI_CSV },
      ctbc: { filename: 'ctbc.csv', content: CTBC_CSV },
    },
  });
  assert.equal(res.statusCode, 200);
  const wb = await loadSheets(res.body);
  assert.deepEqual(wb.worksheets.map(w => w.name), ['DCI', 'CTBC']);
  assert.equal(wb.getWorksheet('DCI').getRow(2).getCell(2).value, 'DCI Brute Force');
  assert.equal(wb.getWorksheet('CTBC').getRow(2).getCell(2).value, 'CTBC Suspicious Login');
});

test('CTBC rows never read the DCI rule column and vice versa', async () => {
  // a CTBC export dropped into the DCI slot must not silently pick kibana.alert values
  const swapped = [
    'signal.rule.name: Ascending,signal.rule.severity: Descending,@timestamp: Descending',
    ',7,Oct 11, 2026 @ 10:00:00.000',
  ].join('\n');
  const res = await run({
    fields: { report_date: '2026-10-11' },
    files: { dci: { filename: 'dci.csv', content: swapped } },
  });
  assert.equal(res.statusCode, 200);
  const wb = await loadSheets(res.body);
  assert.equal(wb.getWorksheet('DCI').getRow(2).getCell(2).value, '');
});

test('SMI and MMS uploads are no longer accepted inputs', async () => {
  const daily = ['id,fullDescription,severity', '1,Offense,5'].join('\n');
  const res = await run({
    fields: { report_date: '2026-10-11' },
    files: { smi: { filename: 'daily.csv', content: daily } },
  });
  assert.equal(res.statusCode, 400);
  assert.match(res.body.error, /DCI, CTBC, BPRKS, PAC, atau Bank INA/);
});

test('PAC aggregated (Lens) export maps rule and severity despite the value-limit prefix', async () => {
  // Real PAC export shape: Top <N> values of ... + Count of records, no timestamp column.
  const PAC_CSV = [
    '"Top 500 values of signal.rule.name","Top 3 values of signal.rule.severity","Count of records"',
    '"Auditd: SELinux permission check.",low,44',
    '"[HIDS] Possible Web Attack Detected",high,43',
    '"[Cyberark]PTA - Sensitive credential file access in privileged session",high,1',
  ].join('\r\n');
  const res = await run({
    fields: { report_date: '2026-11-24', shift_name: 'Pagi', default_alarm_time: '07:00' },
    files: { pac: { filename: 'pac.csv', content: `\ufeff${PAC_CSV}` } },
  });
  assert.equal(res.statusCode, 200);
  const wb = await loadSheets(res.body);
  assert.deepEqual(wb.worksheets.map(w => w.name), ['PAC']);
  const sheet = wb.getWorksheet('PAC');
  assert.deepEqual(sheet.getRow(1).values.slice(1), ['Date', 'Event', 'Severity', 'Alarm Time', 'Alarm Taken', 'Min', 'Analyst']);
  const rows = [2, 3, 4].map(n => sheet.getRow(n).values.slice(1));
  assert.deepEqual(rows.map(r => [r[1], r[2]]), [
    ['Auditd: SELinux permission check.', 'low'],
    ['[HIDS] Possible Web Attack Detected', 'high'],
    ['[Cyberark]PTA - Sensitive credential file access in privileged session', 'high'],
  ]);
  // no timestamp in the export → default alarm time applies, no N/A anywhere
  assert.deepEqual(rows.map(r => r[3]), ['07:00:00', '07:00:00', '07:00:00']);
  assert.deepEqual(rows.map(r => r[6]), ['Pagi', 'Pagi', 'Pagi']);
  assert.ok(!rows.some(r => r.includes('N/A')), 'no field falls back to N/A');
});

test('PAC threshold-rule export reads kibana.alert.threshold_result.terms.value as Event', async () => {
  const PAC_CSV = [
    '"Top 500 values of kibana.alert.threshold_result.terms.value","Top 3 values of kibana.alert.severity","Count of records"',
    '"Multiple failed logins from same source",high,12',
  ].join('\r\n');
  const res = await run({
    fields: { report_date: '2026-11-24', shift_name: 'Pagi', default_alarm_time: '07:00' },
    files: { pac: { filename: 'pac.csv', content: `\ufeff${PAC_CSV}` } },
  });
  assert.equal(res.statusCode, 200);
  const sheet = (await loadSheets(res.body)).getWorksheet('PAC');
  const row = sheet.getRow(2).values.slice(1);
  assert.equal(row[1], 'Multiple failed logins from same source');
  assert.equal(row[2], 'high');
  assert.ok(!row.includes('N/A'), 'threshold field must not fall back to N/A');
});

test('missing every file still reports the supported inputs', async () => {
  const res = await run({ fields: { report_date: '2026-10-11' } });
  assert.equal(res.statusCode, 400);
  assert.match(res.body.error, /DCI, CTBC, BPRKS, PAC, atau Bank INA/);
  assert.doesNotMatch(res.body.error, /SMI/i);
});

test('Bank INA traffic sheet drops query strings, collapses per path, and totals', async () => {
  // Real export shape: BOM, one row per URL, '0' as a status column, TOTAL row.
  const INA_CSV = [
    'URL Endpoint,500,200,304,302,301,0,404,400,206,',
    '/ib/rest/server/checkAuthenticateFromOnBoarding,"474,982",,,,,,,,,',
    '/login,10,,,,,,4,,',
    '/ibb/accounts/v2/statement?accountNumber=deadbeef&_csrf=abc,,1,,,,,,,',
    '/ibb/accounts/v2/statement?accountNumber=cafe1234&_csrf=xyz,,2,,,,,,,',
    '/.git/config,1,,,,,,,,,',
    ',,,,,,,,,,',
    'TOTAL,"474,993",3,,,4,,,1,,',
  ].join('\r\n');
  const res = await run({ files: { bank_ina: { filename: 'ina.csv', content: `\ufeff${INA_CSV}` } } });
  assert.equal(res.statusCode, 200);
  const sheet = (await loadSheets(res.body)).getWorksheet('Bank INA');
  const rows = sheet.getRow(1).values.slice(1);
  assert.deepEqual(rows, ['Endpoint URL', '500', '200', '304', '302', '301', '0', '404', '400', '206', 'Other', 'Total']);
  const body = [];
  sheet.eachRow((row, n) => { if (n > 1) body.push(row.values.slice(1)); });
  // The two statement rows share a path once the query is stripped, so they merge.
  const statement = body.find(r => String(r[0]).startsWith('/ibb/accounts/v2/statement'));
  assert.equal(statement[0], '/ibb/accounts/v2/statement');
  assert.equal(statement[2], 3, 'merged 200 counts');
  assert.ok(!body.some(r => String(r[0]).includes('?')), 'no query string reaches the workbook');
  assert.ok(!body.some(r => String(r[0]).includes('deadbeef')), 'no account number reaches the workbook');
  // The TOTAL row must equal the sum of what is above it, so a merge/drop bug
  // cannot hide inside a plausible-looking total.
  const total = body[body.length - 1];
  const detail = body.slice(0, -1);
  assert.equal(total[0], 'TOTAL');
  for (const col of [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]) {
    assert.equal(total[col], detail.reduce((acc, r) => acc + (r[col] ?? 0), 0), `column ${col} total`);
  }
  assert.equal(total[1], 474993);
});

test('Bank INA long (Lens) export shape is accepted and totals reconcile', async () => {
  // The other real export: one row per (status, url), statuses beyond the fixed
  // column set (403/503/...) must land in Other instead of being dropped.
  const LENS_CSV = [
    '"Top 1000 values of waf.http_retcode.keyword","Top 500 values of waf.http_url.keyword","Count of records"',
    '500,"/ib/rest/server/checkAuthenticateFromOnBoarding","1,060,082"',
    '500,"/login",21',
    '200,"/login",10',
    '403,"/login",9',
    '503,"/login",3',
    '200,"/ibb/accounts/v1?type=1&accountNumber=deadbeef",139',
    '200,"/ibb/accounts/v1?type=1&accountNumber=cafe",61',
  ].join('\r\n');
  const res = await run({ files: { bank_ina: { filename: 'lens.csv', content: `\ufeff${LENS_CSV}` } } });
  assert.equal(res.statusCode, 200);
  const sheet = (await loadSheets(res.body)).getWorksheet('Bank INA');
  assert.deepEqual(sheet.getRow(1).values.slice(1),
    ['Endpoint URL', '500', '200', '304', '302', '301', '0', '404', '400', '206', 'Other', 'Total']);
  const rows = [];
  sheet.eachRow((row, n) => { if (n > 1) rows.push(row.values.slice(1)); });

  const login = rows.find(r => r[0] === '/login');
  assert.equal(login[1], 21, '500 count');
  assert.equal(login[2], 10, '200 count');
  assert.equal(login[10], 12, '403 + 503 land in Other');
  assert.equal(login[11], 43, 'Total spans every status');

  const acct = rows.find(r => String(r[0]).startsWith('/ibb/accounts/v1'));
  assert.equal(acct[0], '/ibb/accounts/v1', 'query strings stripped and rows merged');
  assert.equal(acct[2], 200);

  const total = rows[rows.length - 1];
  assert.equal(total[0], 'TOTAL');
  assert.equal(total[1], 1060103);
  assert.equal(total[11], 1060325);
  assert.ok(!rows.some(r => String(r[0]).includes('?') || String(r[0]).includes('deadbeef')));
});

test('Bank INA layout centers cells, highlights headers and TOTAL, and separates totals from data', async () => {
  const exports = [
    'URL Endpoint,500,200\n/login,2,3',
    '"Top 1000 values of waf.http_retcode.keyword","Top 500 values of waf.http_url.keyword","Count of records"\n500,/login,2\n200,/login,3',
  ];
  for (const content of exports) {
    const res = await run({ files: {
      dci: { filename: 'dci.csv', content: DCI_CSV },
      ctbc: { filename: 'ctbc.csv', content: CTBC_CSV },
      bprks: { filename: 'bprks.csv', content: DCI_CSV },
      pac: { filename: 'pac.csv', content: DCI_CSV },
      bank_ina: { filename: 'ina.csv', content },
    } });
    assert.equal(res.statusCode, 200);
    const wb = await loadSheets(res.body);
    const sheet = wb.getWorksheet('Bank INA');
    assert.equal(sheet.getCell('A1').value, 'Endpoint URL');
    assert.equal(sheet.rowCount, 4, 'header, detail, one blank row, TOTAL');
    assert.equal(sheet.getRow(2).getCell(1).value, '/login');
    assert.equal(sheet.getRow(3).hasValues, false, 'spacer row stays empty');
    assert.equal(sheet.getRow(4).getCell(1).value, 'TOTAL');
    assert.equal(sheet.getRow(4).getCell(12).value, 5, 'spacing does not change the total');
    sheet.eachRow(row => row.eachCell(cell => {
      assert.equal(cell.alignment.horizontal, 'center', cell.address);
      assert.equal(cell.alignment.vertical, 'middle', cell.address);
      const highlighted = row.number === 1 || (row.number === 4 && cell.col === 1);
      if (highlighted) {
        assert.equal(cell.fill.type, 'pattern', cell.address);
        assert.equal(cell.fill.pattern, 'solid', cell.address);
        assert.equal(cell.fill.fgColor.argb, 'FFFFFF00', cell.address);
      } else {
        assert.notEqual(cell.fill?.fgColor?.argb, 'FFFFFF00', cell.address);
      }
    }));
    for (const name of ['DCI', 'CTBC', 'BPRKS', 'PAC']) {
      const eod = wb.getWorksheet(name);
      assert.equal(eod.rowCount, 2, `${name}: no Bank INA spacer`);
      assert.notEqual(eod.getCell('A1').fill?.fgColor?.argb, 'FFFFFF00', `${name}: unchanged header`);
      assert.equal(eod.getCell('C2').alignment.horizontal, 'center');
      assert.notEqual(eod.getCell('A2').alignment?.horizontal, 'center', `${name}: unchanged alignment`);
    }
  }
});

async function runAs(auth) {
  const res = response();
  const req = request({});
  req.auth = auth;
  await handler(req, res);
  return res;
}

// The gate is "L1 or PAC, but only with PAC membership, plus L2/admin" — the team
// condition is what a role-only allowlist would silently drop.
for (const [label, auth, expected] of [
  ['charlie with PAC', { role: 'charlie', teamAccess: ['PAC'] }, 403],
  ['charlie without PAC', { role: 'charlie', teamAccess: [] }, 403],
  ['soc_lead with PAC', { role: 'soc_lead', teamAccess: ['PAC'] }, 403],
  ['l1 without PAC', { role: 'l1', teamAccess: [] }, 403],
  ['l1 with only CHARLIE', { role: 'l1', teamAccess: ['CHARLIE'] }, 403],
  ['l1 with PAC', { role: 'l1', teamAccess: ['PAC'] }, 400],
  ['l1 with PAC and CHARLIE', { role: 'l1', teamAccess: ['PAC', 'CHARLIE'] }, 400],
  ['pac with PAC', { role: 'pac', teamAccess: ['PAC'] }, 400],
  ['pac without PAC', { role: 'pac', teamAccess: [] }, 403],
  ['l2 without any team', { role: 'l2', teamAccess: [] }, 400],
  ['admin without any team', { role: 'admin', teamAccess: [] }, 400],
]) {
  test(`Reporting gate: ${label} -> ${expected}`, async () => {
    const res = await runAs({ userId: 2, username: 'analyst', ...auth });
    // 400 = authorised but no file attached; 403 = the gate refused.
    assert.equal(res.statusCode, expected);
  });
}

test('unsupported method is rejected', async () => {
  const res = response();
  const req = request({});
  req.method = 'GET';
  await handler(req, res);
  assert.equal(res.statusCode, 405);
});
