const { requireAuth } = require('../_auth');
const { getRoleContext } = require('../_tenancy');

module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'GET') return res.status(405).json({ error: 'Method not allowed' });

  if (!requireAuth(req, res)) return;
  // server.js runs revalidateRequestIdentity before dispatching, and that helper
  // overwrites req.auth with the row it just read from app_users. So this reflects
  // the current role/teams, not the values frozen in the token at login — an admin
  // demotion takes effect here immediately instead of at cookie expiry.
  return res.status(200).json({
    ok: true,
    role: req.auth.role,
    username: req.auth.username,
    teamAccess: req.auth.teamAccess,
    ...getRoleContext(req.auth.role, req.auth.teamAccess),
  });
};
