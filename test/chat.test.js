const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { createServer } = require('../server');

async function start(t) {
  const server = createServer();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  return `http://127.0.0.1:${server.address().port}`;
}

function post(base, message) {
  return fetch(base + '/api/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(message)
  });
}

test('serves the chat page and routes public and direct messages', async t => {
  const base = await start(t);
  const page = await fetch(base);
  assert.equal(page.status, 200);
  assert.match(await page.text(), /Family chat/);

  assert.equal((await post(base, { from: 'Alice', text: 'Hello everyone' })).status, 201);
  assert.equal((await post(base, { from: 'Alice', to: 'Bob', text: 'Hello Bob' })).status, 201);
  assert.equal((await post(base, { from: 'Carol', to: 'Dave', text: 'Hello Dave' })).status, 201);

  const bob = await (await fetch(base + '/api/messages?name=bob')).json();
  assert.deepEqual(bob.messages.map(message => message.text), ['Hello everyone', 'Hello Bob']);
  assert.equal(bob.cursor, 3);
  const alice = await (await fetch(base + '/api/messages?name=Alice&after=1')).json();
  assert.deepEqual(alice.messages.map(message => message.text), ['Hello Bob']);
  const next = await (await fetch(base + '/api/messages?name=Bob&after=' + bob.cursor)).json();
  assert.deepEqual(next.messages, []);
});

test('validates input and limits request size', async t => {
  const base = await start(t);
  assert.equal((await fetch(base + '/api/messages?name=Bob&after=-1')).status, 400);
  assert.equal((await fetch(base + '/api/messages')).status, 400);
  assert.equal((await post(base, { from: ' ', text: 'Hello' })).status, 400);
  assert.equal((await post(base, { from: 'Bob', to: 5, text: 'Hello' })).status, 400);
  assert.equal((await post(base, { from: 'Bob', text: 'x'.repeat(1001) })).status, 400);
  assert.equal((await post(base, { from: 'Bob', text: 'x'.repeat(5000) })).status, 413);
  assert.equal((await fetch(base + '/api/messages', { method: 'POST', body: 'hello' })).status, 415);
  assert.equal((await fetch(base + '/api/messages', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{'
  })).status, 400);
});

test('preserves UTF-8 characters split across request chunks', async t => {
  const base = await start(t);
  const body = Buffer.from(JSON.stringify({ from: 'Alice', text: 'Hello 🌍' }));
  const split = body.indexOf(Buffer.from('🌍')) + 1;
  const response = await new Promise((resolve, reject) => {
    const request = http.request(base + '/api/messages', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }
    }, res => {
      let data = '';
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => resolve(JSON.parse(data)));
    });
    request.on('error', reject);
    request.write(body.subarray(0, split));
    setImmediate(() => request.end(body.subarray(split)));
  });
  assert.equal(response.text, 'Hello 🌍');
});

test('keeps only the latest 200 messages in memory', async t => {
  const base = await start(t);
  for (let i = 0; i < 201; i++) {
    assert.equal((await post(base, { from: 'Alice', text: String(i) })).status, 201);
  }
  const result = await (await fetch(base + '/api/messages?name=Alice')).json();
  assert.equal(result.messages.length, 200);
  assert.equal(result.messages[0].text, '1');
  assert.equal(result.cursor, 201);
});
