'use strict';

// Edge ceiling for multipart uploads. JSON routes reject multipart in
// readJsonBody, so without this a Content-Type swap turned every pre-auth route
// into a buffer-up-to-NMB request.
const MULTIPART_MAX_BYTES = 4 * 1024 * 1024;

function multipartGuard(req, res, next) {
  if (!req.is('multipart/form-data')) return next();
  const len = Number.parseInt(req.headers['content-length'], 10);
  if (Number.isFinite(len) && len > MULTIPART_MAX_BYTES) {
    return res.status(413).json({ error: 'Request body too large.' });
  }
  let seen = 0;
  req.on('data', (c) => {
    seen += c.length;
    if (seen > MULTIPART_MAX_BYTES) req.destroy(new Error('Multipart body too large'));
  });
  // Attaching a 'data' listener above starts flowing mode. The route awaits an
  // async identity revalidation before the busboy handler pipes the request, so
  // without this pause every byte arrives early and is discarded — busboy then
  // sees a truncated form and fails with "Unexpected end of form".
  req.pause();
  next();
}

module.exports = { multipartGuard, MULTIPART_MAX_BYTES };
