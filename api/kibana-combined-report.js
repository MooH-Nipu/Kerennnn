/**
 * Combined DCI / CTBC / BPRKS / PAC / Bank INA Excel export (port of coba.py subset).
 * POST multipart: dci, ctbc, bprks, pac, bank_ina (CSV); shift_name; report_date (Y-m-d);
 * default_alarm_time (HH:MM or HH:MM:SS) for rows without timestamp.
 */

const busboy = require('busboy');
const { parse } = require('csv-parse/sync');
const ExcelJS = require('exceljs');
const { requireAuth, requireCurrentRole } = require('./_auth');
const { getSupabase } = require('./_supabase');

// Reporting is L1 (PAC team only) and L2. `admin` stays in as the top tier: L2 is
// already admin-equivalent everywhere else, so excluding admin would be a lockout,
// not a rule. The PAC condition is checked separately below — a role array alone
// cannot express "L1, but only with PAC membership".
const REPORT_ROLES = ['admin', 'pac', 'l1', 'l2'];
const REPORT_TEAM_SCOPED_ROLES = ['pac', 'l1'];

function hasReportingAccess(auth) {
  if (!auth || !REPORT_ROLES.includes(auth.role)) return false;
  if (!REPORT_TEAM_SCOPED_ROLES.includes(auth.role)) return true;
  return Array.isArray(auth.teamAccess) && auth.teamAccess.includes('PAC');
}

const BPRKS_PAC_RULE = 'Top values of signal.rule.name';
const BPRKS_PAC_SEV = 'Top values of signal.rule.severity';

const OUTPUT_KEYS = ['Date', 'Alarm Name', 'Severity', 'Alarm Time', 'Alarm Taken', 'Min', 'Shift Name'];

// Columns 3-7: Severity, Alarm Time, Alarm Taken, Min, Shift Name
const EOD_CENTER_COLS = new Set([3, 4, 5, 6, 7]);

// PAC labels differ from the shared EOD layout: Event / Analyst instead of
// Alarm Name / Shift Name. Keys stay on OUTPUT_KEYS so the processor is shared.
const PAC_HEADERS = ['Date', 'Event', 'Severity', 'Alarm Time', 'Alarm Taken', 'Min', 'Analyst'];
const PAC_COLUMNS = OUTPUT_KEYS.map((key, i) => ({ header: PAC_HEADERS[i], key, width: 22 }));

// DCI export carries "signal.rule.name"; CTBC export carries "kibana.alert.rule.name".
const DCI_RULE_CANDIDATES = [
  'signal.rule.name: Ascending',
  'Top values of signal.rule.name',
  'signal.rule.name',
];
const CTBC_RULE_CANDIDATES = [
  'kibana.alert.rule.name: Descending',
  'Top values of kibana.alert.rule.name',
  'kibana.alert.rule.name',
];
const EOD_SEVERITY_CANDIDATES = [
  'signal.rule.severity: Descending',
  'kibana.alert.severity: Descending',
  'signal.rule.severity',
  'kibana.alert.severity',
];

const RULE_CANDIDATES = [
  BPRKS_PAC_RULE,
  'Top values of kibana.alert.threshold_result.terms.value',
  'kibana.alert.threshold_result.terms.value',
  'Top values of kibana.alert.rule.name',
  'kibana.alert.rule.name: Descending',
  'Rule Name',
  'rule.name',
];
const SEV_CANDIDATES = [
  BPRKS_PAC_SEV,
  'Top values of kibana.alert.severity',
  'kibana.alert.severity: Descending',
  'signal.rule.severity: Descending',
  'Severity',
  'severity',
];
const TS_CANDIDATES = [
  '@timestamp: Descending',
  'Top values of @timestamp',
  'Top values of @timestamp: Descending',
  'Time',
  '@timestamp',
  'Timestamp',
];


function todayMMDDYYYY() {
  const d = new Date();
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const dd = String(d.getDate()).padStart(2, '0');
  const y = d.getFullYear();
  return `${mm}/${dd}/${y}`;
}

/** HTML date (YYYY-MM-DD) or MM/DD/YYYY → Date column format MM/DD/YYYY */
function resolveReportDate(raw) {
  const s = raw != null ? String(raw).trim() : '';
  if (!s) return todayMMDDYYYY();
  const iso = s.match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (iso) return `${iso[2]}/${iso[3]}/${iso[1]}`;
  const us = s.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})$/);
  if (us) {
    const mm = us[1].padStart(2, '0');
    const dd = us[2].padStart(2, '0');
    return `${mm}/${dd}/${us[3]}`;
  }
  return todayMMDDYYYY();
}

/** HH:MM atau HH:MM:SS dari form → Date anchor untuk Alarm Time jika CSV tanpa timestamp */
function resolveDefaultAlarmTime(raw) {
  const s = raw != null ? String(raw).trim() : '';
  if (!s) return new Date(2000, 0, 1, 0, 0, 0);
  const m = s.match(/^(\d{1,2}):(\d{2})(?::(\d{2}))?$/);
  if (!m) return new Date(2000, 0, 1, 0, 0, 0);
  const h = Math.min(23, Math.max(0, parseInt(m[1], 10)));
  const mi = Math.min(59, Math.max(0, parseInt(m[2], 10)));
  const sec = m[3] !== undefined ? Math.min(59, Math.max(0, parseInt(m[3], 10))) : 0;
  return new Date(2000, 0, 1, h, mi, sec);
}

function sniffDelimiter(sample) {
  const firstLine = (sample.split(/\r?\n/).find((l) => l.trim()) || '').trim();
  const commas = (firstLine.match(/,/g) || []).length;
  const semi = (firstLine.match(/;/g) || []).length;
  return semi > commas ? ';' : ',';
}

// A 12MB CSV is ~290k rows and costs >1.5GB to materialise; the workbook is built
// fully in memory, so bound the row count before any row objects exist.
const MAX_CSV_ROWS = 20000;

function parseCsvBuffer(buf) {
  if (!buf || !buf.length) return [];
  const text = buf.toString('utf8');
  if (!text.trim()) return [];
  const delimiter = sniffDelimiter(text.slice(0, 2048));
  const rows = parse(text, {
    columns: true,
    skip_empty_lines: true,
    delimiter,
    relax_column_count: true,
    bom: true,
    trim: true,
  });
  if (rows.length > MAX_CSV_ROWS) {
    throw new Error(`CSV has ${rows.length} rows; the limit is ${MAX_CSV_ROWS} per file.`);
  }
  return rows;
}

/**
 * Lens headers carry the value limit ("Top 500 values of signal.rule.name"),
 * which changes as the analyst retunes the viz. Collapse the quantifier so the
 * candidate list matches whatever limit the export used.
 */
function normalizeColumnName(name) {
  return String(name).trim().toLowerCase().replace(/^top \d+ values of /, 'top values of ');
}

function firstPresent(row, names) {
  if (!row || typeof row !== 'object') return '';
  for (const name of names) {
    if (!name) continue;
    if (Object.prototype.hasOwnProperty.call(row, name) && row[name] !== undefined && row[name] !== '') {
      return row[name];
    }
  }
  const keys = Object.keys(row);
  for (const name of names) {
    if (!name) continue;
    const found = keys.find((k) => k.trim() === name.trim());
    if (found !== undefined && row[found] !== undefined && row[found] !== '') return row[found];
  }
  // Aggregated (Lens) exports: "Top 500 values of signal.rule.name" == "Top values of signal.rule.name"
  const targets = new Set(names.filter(Boolean).map(normalizeColumnName));
  for (const k of keys) {
    if (targets.has(normalizeColumnName(k)) && row[k] !== undefined && row[k] !== '') return row[k];
  }
  return '';
}

function parseTimestampToDate(tsRaw) {
  const now = new Date();
  const s = String(tsRaw ?? '');
  if (!s || s === 'undefined' || s === 'null') return now;

  if (s.includes('@')) {
    const part = s.split('@')[1]?.trim() || '';
    const m = part.match(/^(\d{2}):(\d{2}):(\d{2})(\.\d+)?/);
    if (m) {
      const h = Number(m[1]);
      const mi = Number(m[2]);
      const sec = Number(m[3]);
      const sub = m[4] ? parseFloat(m[4]) : 0;
      const d = new Date(2000, 0, 1, h, mi, sec + sub);
      return isNaN(d.getTime()) ? now : d;
    }
  }
  const m2 = s.match(/\d{2}:\d{2}:\d{2}/);
  if (m2) {
    const [h, mi, sec] = m2[0].split(':').map(Number);
    const d = new Date(2000, 0, 1, h, mi, sec);
    return isNaN(d.getTime()) ? now : d;
  }
  return now;
}

function formatHHMMSS(d) {
  const h = String(d.getHours()).padStart(2, '0');
  const m = String(d.getMinutes()).padStart(2, '0');
  const sec = String(d.getSeconds()).padStart(2, '0');
  return `${h}:${m}:${sec}`;
}

function addMinutesTime(d, mins) {
  const x = new Date(d.getTime() + mins * 60 * 1000);
  return formatHHMMSS(x);
}

/**
 * DCI and CTBC share the same 7-column EOD layout; the only difference is the
 * rule-name column in the Kibana CSV: "signal.rule.name" (DCI) vs
 * "kibana.alert.rule.name" (CTBC).
 */
function processEodAlerts(rows, picName, reportDate, fallbackAlarmTime, ruleCandidates) {
  const today = reportDate;
  const out = [];
  const fb = fallbackAlarmTime || new Date(2000, 0, 1, 0, 0, 0);
  for (const row of rows) {
    const tsRaw = String(firstPresent(row, ['@timestamp: Descending']) || '');
    const ts = tsRaw.trim() ? parseTimestampToDate(tsRaw) : fb;
    const name = firstPresent(row, ruleCandidates);
    const sev = firstPresent(row, EOD_SEVERITY_CANDIDATES);
    out.push({
      Date: today,
      'Alarm Name': name,
      Severity: sev,
      'Alarm Time': formatHHMMSS(ts),
      'Alarm Taken': addMinutesTime(ts, 5),
      Min: 5,
      'Shift Name': picName,
    });
  }
  return out.sort((a, b) => a['Alarm Time'].localeCompare(b['Alarm Time']));
}

function processKibanaBprksPac(rows, picName, reportDate, fallbackAlarmTime) {
  const today = reportDate;
  const out = [];
  const fb = fallbackAlarmTime || new Date(2000, 0, 1, 0, 0, 0);
  for (const row of rows) {
    const valRule = firstPresent(row, RULE_CANDIDATES);
    const valSev = firstPresent(row, SEV_CANDIDATES);
    const tsRaw = String(firstPresent(row, TS_CANDIDATES) || '');
    const ts = tsRaw.trim() ? parseTimestampToDate(tsRaw) : fb;
    out.push({
      Date: today,
      'Alarm Name': valRule || 'N/A',
      Severity: valSev || 'N/A',
      'Alarm Time': formatHHMMSS(ts),
      'Alarm Taken': addMinutesTime(ts, 5),
      Min: 5,
      'Shift Name': picName,
    });
  }
  return out.sort((a, b) => a['Alarm Time'].localeCompare(b['Alarm Time']));
}

/**
 * Bank INA traffic export: one row per endpoint, one column per HTTP status.
 * Two export shapes reach this function:
 *   wide  — "URL Endpoint,500,200,…" one row per URL (status = a column)
 *   long  — "Top N values of waf.http_retcode.keyword, …waf.http_url.keyword, Count of records"
 *           one row per (status, URL) pair (Kibana Lens)
 * Query strings carry account numbers and _csrf tokens, so they are dropped
 * before the workbook leaves the server; rows then collapse per path. Statuses
 * outside the fixed column set are kept in `other` instead of being discarded,
 * so the report total still matches the export.
 */
const INA_STATUSES = ['500', '200', '304', '302', '301', '0', '404', '400', '206'];
const INA_COLUMNS = [
  { header: 'Endpoint URL', key: 'endpoint', width: 60 },
  ...INA_STATUSES.map((s) => ({ header: s, key: s, width: 10 })),
  { header: 'Other', key: 'other', width: 10 },
  { header: 'Total', key: 'total', width: 12 },
];
// 2-12: status columns, Other, Total.
const INA_CENTER_COLS = new Set([2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);

function toCount(raw) {
  const n = Number(String(raw ?? '').replace(/[",\s]/g, ''));
  return Number.isFinite(n) && n > 0 ? n : 0;
}

/** Long (Lens) export → { endpoint, status, count } or null for anything else. */
function readLongRow(row) {
  const status = String(row['Top 1000 values of waf.http_retcode.keyword'] ?? '').trim();
  const endpoint = String(row['Top 500 values of waf.http_url.keyword'] ?? '').trim();
  const count = row['Count of records'];
  if (!status || !endpoint || count == null) return null;
  return { endpoint, status, count: toCount(count) };
}

function processBankInaTraffic(rows) {
  const byEndpoint = new Map();
  const add = (rawEndpoint, status, count) => {
    if (!rawEndpoint || !count) return;
    const endpoint = rawEndpoint.split('?')[0] || '/';
    const bucket = byEndpoint.get(endpoint) ?? { counts: INA_STATUSES.map(() => 0), other: 0 };
    const idx = INA_STATUSES.indexOf(status);
    if (idx >= 0) bucket.counts[idx] += count;
    else bucket.other += count;
    byEndpoint.set(endpoint, bucket);
  };

  for (const row of rows) {
    const long = readLongRow(row);
    if (long) {
      if (long.endpoint.toUpperCase() !== 'TOTAL') add(long.endpoint, long.status, long.count);
      continue;
    }
    const raw = String(row['URL Endpoint'] ?? '').trim();
    if (!raw || raw.toUpperCase() === 'TOTAL') continue;
    INA_STATUSES.forEach((status) => add(raw, status, toCount(row[status])));
  }

  const data = [...byEndpoint].map(([endpoint, { counts, other }]) => ({
    endpoint,
    ...Object.fromEntries(INA_STATUSES.map((s, i) => [s, counts[i]])),
    other,
    total: counts.reduce((a, b) => a + b, 0) + other,
  })).sort((a, b) => b.total - a.total);
  if (data.length) {
    const sum = (key) => data.reduce((acc, row) => acc + row[key], 0);
    data.push({
      endpoint: 'TOTAL',
      ...Object.fromEntries(INA_STATUSES.map((s) => [s, sum(s)])),
      other: sum('other'),
      total: sum('total'),
    });
  }
  return data;
}

function applySheetStyling(sheet, centerCols = new Set()) {
  const thin = {
    top: { style: 'thin' },
    left: { style: 'thin' },
    bottom: { style: 'thin' },
    right: { style: 'thin' },
  };
  sheet.eachRow((row) => {
    row.eachCell((cell) => {
      cell.font = { name: 'Times New Roman', size: 11 };
      cell.border = thin;
      if (sheet.name === 'Bank INA') {
        cell.alignment = { horizontal: 'center', vertical: 'middle' };
        if (row.number === 1 || (cell.col === 1 && cell.value === 'TOTAL')) {
          cell.fill = { type: 'pattern', pattern: 'solid', fgColor: { argb: 'FFFFFF00' } };
        }
      } else if (centerCols.has(cell.col)) {
        cell.alignment = { horizontal: 'center' };
      }
    });
  });
}

function parseMultipart(req) {
  return new Promise((resolve, reject) => {
    const fields = {};
    const files = {};
    // Bounded parsing: busboy's defaults are parts/fields = Infinity and
    // fieldSize = 1MB, so without these an authenticated caller streams
    // unlimited parts into memory before auth even matters.
    const bb = busboy({
      headers: req.headers,
      limits: { parts: 13, fields: 6, fieldSize: 8 * 1024, files: 5, fileSize: 12 * 1024 * 1024 },
    });

    bb.on('file', (name, file) => {
      const chunks = [];
      file.on('data', (d) => chunks.push(d));
      file.on('limit', () => file.resume());
      file.on('end', () => {
        files[name] = Buffer.concat(chunks);
      });
    });

    bb.on('field', (name, val) => {
      fields[name] = val;
    });

    bb.on('finish', () => resolve({ fields, files }));
    bb.on('error', reject);
    req.pipe(bb);
  });
}

module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'POST') {
    res.setHeader('Content-Type', 'application/json');
    return res.status(405).json({ error: 'Method not allowed' });
  }

  if (!requireAuth(req, res)) return;
  // Enforced on the server, not just by hiding the tab: this route now serves the
  // Reporting tab, which is L1/PAC and L2 only. requireCurrentRole re-reads the
  // role from the database (a stale cookie cannot smuggle an old role in); the PAC
  // membership check runs against that freshly revalidated identity.
  const supabase = getSupabase();
  if (supabase && !await requireCurrentRole(req, res, supabase, REPORT_ROLES)) return;
  if (!hasReportingAccess(req.auth)) {
    res.setHeader('Content-Type', 'application/json');
    return res.status(403).json({ error: 'Forbidden' });
  }

  let fields;
  let files;
  try {
    ({ fields, files } = await parseMultipart(req));
  } catch (e) {
    res.setHeader('Content-Type', 'application/json');
    return res.status(400).json({ error: e.message || 'Failed to parse multipart body.' });
  }

  const picRaw = fields.shift_name != null ? String(fields.shift_name) : '';
  const picName = picRaw.trim();
  const reportDate = resolveReportDate(fields.report_date);
  const fallbackAlarmTime = resolveDefaultAlarmTime(fields.default_alarm_time);

  const buffers = {
    dci: files.dci,
    ctbc: files.ctbc,
    bprks: files.bprks,
    pac: files.pac,
    bank_ina: files.bank_ina,
  };

  const anyFile = Object.values(buffers).some((b) => b && b.length);
  if (!anyFile) {
    res.setHeader('Content-Type', 'application/json');
    return res.status(400).json({ error: 'Unggah minimal satu file CSV (DCI, CTBC, BPRKS, PAC, atau Bank INA).' });
  }

  const sheets = [];

  try {
    const eodSources = [
      ['dci', 'DCI', DCI_RULE_CANDIDATES],
      ['ctbc', 'CTBC', CTBC_RULE_CANDIDATES],
    ];
    for (const [key, name, ruleCandidates] of eodSources) {
      if (buffers[key] && buffers[key].length) {
        const rows = parseCsvBuffer(buffers[key]);
        const data = processEodAlerts(rows, picName, reportDate, fallbackAlarmTime, ruleCandidates);
        if (data.length) sheets.push({ name, data, centerCols: EOD_CENTER_COLS });
      }
    }
    if (buffers.bprks && buffers.bprks.length) {
      const rows = parseCsvBuffer(buffers.bprks);
      const data = processKibanaBprksPac(rows, picName, reportDate, fallbackAlarmTime);
      if (data.length) sheets.push({ name: 'BPRKS', data, centerCols: EOD_CENTER_COLS });
    }
    if (buffers.pac && buffers.pac.length) {
      const rows = parseCsvBuffer(buffers.pac);
      const data = processKibanaBprksPac(rows, picName, reportDate, fallbackAlarmTime);
      if (data.length) sheets.push({ name: 'PAC', data, columns: PAC_COLUMNS, centerCols: EOD_CENTER_COLS });
    }
    if (buffers.bank_ina && buffers.bank_ina.length) {
      const rows = parseCsvBuffer(buffers.bank_ina);
      const data = processBankInaTraffic(rows);
      if (data.length) sheets.push({ name: 'Bank INA', data, columns: INA_COLUMNS, centerCols: INA_CENTER_COLS });
    }
  } catch (e) {
    res.setHeader('Content-Type', 'application/json');
    return res.status(400).json({ error: e.message || 'CSV processing failed.' });
  }

  if (!sheets.length) {
    res.setHeader('Content-Type', 'application/json');
    // Name the slots that were uploaded but produced nothing: "no valid rows" alone
    // is unactionable when the cause is one file in the wrong export shape.
    const empty = Object.keys(buffers).filter((k) => buffers[k] && buffers[k].length);
    const hint = empty.length
      ? ` Tidak ada baris yang terbaca dari: ${empty.join(', ')}. Periksa header CSV (harus hasil export Kibana yang sesuai).`
      : '';
    return res.status(400).json({ error: `Tidak ada baris data yang valid dari file yang diunggah.${hint}` });
  }

  const wb = new ExcelJS.Workbook();
  for (const { name, data, columns, centerCols } of sheets) {
    const sheet = wb.addWorksheet(name);
    sheet.columns = columns ?? OUTPUT_KEYS.map((k) => ({ header: k, key: k, width: 22 }));
    data.forEach((row) => {
      if (name === 'Bank INA' && row.endpoint === 'TOTAL') sheet.addRow([]);
      sheet.addRow(row);
    });
    applySheetStyling(sheet, centerCols);
  }

  const buf = await wb.xlsx.writeBuffer();
  const body = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);

  res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
  res.setHeader('Content-Disposition', 'attachment; filename="output_combined.xlsx"');
  return res.status(200).end(body);
};
