import assert from 'node:assert/strict';
import { test } from 'node:test';
import { trimTrailingSlashes } from '../util/url.js';

test('trailing slashes are trimmed, in linear time', () => {
  assert.equal(trimTrailingSlashes('https://example.com/v1//'), 'https://example.com/v1');
  assert.equal(trimTrailingSlashes('https://example.com'), 'https://example.com');
  assert.equal(trimTrailingSlashes('///'), '');
  assert.equal(trimTrailingSlashes(''), '');
  const long = '/'.repeat(200_000) + 'x';
  const started = Date.now();
  assert.equal(trimTrailingSlashes(long), long);
  assert.ok(Date.now() - started < 1000);
});
