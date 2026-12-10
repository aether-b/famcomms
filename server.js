const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const page = fs.readFileSync(path.join(__dirname, 'public', 'index.html'));
const MAX_MESSAGES = 200;
const MAX_BODY_BYTES = 4096;

function createServer() {
  const messages = [];
  let nextId = 1;

  function send(res, status, data) {
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff'
    });
    res.end(JSON.stringify(data));
  }

  return http.createServer((req, res) => {
    const url = new URL(req.url, 'http://localhost');
    if (req.method === 'GET' && url.pathname === '/') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"
      });
      return res.end(page);
    }

    if (url.pathname !== '/api/messages') return send(res, 404, { error: 'Not found' });

    if (req.method === 'GET') {
      const name = (url.searchParams.get('name') || '').trim();
      const after = url.searchParams.get('after') || '0';
      if (!name || name.length > 32 || !/^\d+$/.test(after) || !Number.isSafeInteger(Number(after))) {
        return send(res, 400, { error: 'A valid name and message cursor are required' });
      }
      const viewer = name.toLowerCase();
      return send(res, 200, {
        messages: messages.filter(message => message.id > Number(after) &&
          (!message.to || message.to.toLowerCase() === viewer || message.from.toLowerCase() === viewer)),
        cursor: nextId - 1
      });
    }

    if (req.method === 'POST') {
      if (!/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] || '')) {
        return send(res, 415, { error: 'Expected JSON' });
      }
      const body = [];
      let size = 0;
      let tooLarge = false;
      req.on('data', chunk => {
        size += chunk.length;
        if (size > MAX_BODY_BYTES) {
          if (!tooLarge) send(res, 413, { error: 'Message is too large' });
          tooLarge = true;
        } else if (!tooLarge) {
          body.push(chunk);
        }
      });
      req.on('end', () => {
        if (tooLarge) return;
        let input;
        try {
          input = JSON.parse(Buffer.concat(body).toString('utf8'));
        } catch {
          return send(res, 400, { error: 'Invalid JSON' });
        }
        if (!input || typeof input.from !== 'string' || typeof input.text !== 'string' ||
            (input.to !== undefined && typeof input.to !== 'string')) {
          return send(res, 400, { error: 'Invalid message' });
        }
        const from = input.from.trim();
        const to = (input.to || '').trim();
        const text = input.text.trim();
        if (!from || from.length > 32 || to.length > 32 || !text || text.length > 1000) {
          return send(res, 400, { error: 'Names must be 1–32 characters and messages 1–1000 characters' });
        }
        const message = { id: nextId++, from, to, text, time: new Date().toISOString() };
        messages.push(message);
        if (messages.length > MAX_MESSAGES) messages.shift();
        return send(res, 201, message);
      });
      return;
    }

    res.setHeader('Allow', 'GET, POST');
    return send(res, 405, { error: 'Method not allowed' });
  });
}

if (require.main === module) {
  const port = process.env.PORT || 3000;
  createServer().listen(port, '0.0.0.0', () => {
    console.log(`Family chat listening on port ${port}`);
  });
}

module.exports = { createServer };
