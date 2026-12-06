'use strict';

const { strict: assert } = require('assert');
const { EventEmitter } = require('events');
const jwt = require('jsonwebtoken');

const FakeWorldIdIssuer = require('./helpers/fake_world_id_issuer');
const { Errors } = require('../core/enig_error');
const { WorldIdClient, requestJson } = require('../core/world_id');

class FakeClock {
    constructor() {
        this.now = Date.now();
        this.nextId = 1;
        this.timers = new Map();
    }

    setTimeout(fn, delay) {
        const id = this.nextId++;
        this.timers.set(id, { fn, at: this.now + delay });
        return id;
    }

    clearTimeout(id) {
        this.timers.delete(id);
    }

    tick(ms) {
        const target = this.now + ms;
        while (true) {
            const next = [...this.timers.entries()]
                .filter(([, timer]) => timer.at <= target)
                .sort((a, b) => a[1].at - b[1].at)[0];
            if (!next) {
                break;
            }
            const [id, timer] = next;
            this.timers.delete(id);
            this.now = timer.at;
            timer.fn();
        }
        this.now = target;
    }
}

function flushCallbacks() {
    return new Promise(resolve => setImmediate(resolve));
}

function worldIdConfig(issuer, overrides = {}) {
    return {
        enabled: true,
        issuer: issuer.issuer,
        clientId: issuer.clientId,
        clientSecret: 'test-client-secret',
        clientAuthMethod: 'client_secret_basic',
        acceptedClasses: ['orb', 'orb-face'],
        verifiedGroup: 'humans',
        startLimit: { windowMs: 600000, maxRequests: 3 },
        ...overrides,
    };
}

describe('World ID fake issuer', () => {
    it('serves its discovery document', done => {
        const issuer = new FakeWorldIdIssuer();

        issuer.request(
            `${issuer.issuer}/.well-known/openid-configuration`,
            { method: 'GET' },
            (err, response) => {
                if (err) {
                    return done(err);
                }
                assert.equal(response.statusCode, 200);
                assert.deepEqual(response.body, issuer.discovery);
                assert.equal(
                    response.body.device_authorization_endpoint,
                    `${issuer.issuer}/device`
                );
                assert.equal(response.body.token_endpoint, `${issuer.issuer}/token`);
                done();
            }
        );
    });
});

describe('World ID HTTPS helper', () => {
    it('rejects non-HTTPS endpoints without making a request', done => {
        requestJson(
            'http://auth.world.test/discovery',
            {
                httpsRequest: () => {
                    assert.fail('request should not be made');
                },
            },
            err => {
                assert.ok(err);
                assert.match(err.message, /HTTPS/);
                done();
            }
        );
    });

    it('returns redirects without following them', done => {
        let requestCount = 0;
        requestJson(
            'https://auth.world.test/discovery',
            {
                httpsRequest: (url, options, onResponse) => {
                    ++requestCount;
                    const req = new EventEmitter();
                    req.setTimeout = () => {};
                    req.destroy = () => {};
                    req.end = () => {
                        const res = new EventEmitter();
                        res.statusCode = 302;
                        res.headers = { location: 'https://elsewhere.test/' };
                        res.destroy = () => {};
                        onResponse(res);
                        res.emit('data', Buffer.from('{}'));
                        res.emit('end');
                    };
                    return req;
                },
            },
            (err, response) => {
                assert.ifError(err);
                assert.equal(response.statusCode, 302);
                assert.equal(requestCount, 1);
                done();
            }
        );
    });

    it('caps response sizes', done => {
        requestJson(
            'https://auth.world.test/discovery',
            {
                maxBytes: 3,
                httpsRequest: (url, options, onResponse) => {
                    const req = new EventEmitter();
                    req.setTimeout = () => {};
                    req.destroy = () => {};
                    req.end = () => {
                        const res = new EventEmitter();
                        res.statusCode = 200;
                        res.destroy = () => {};
                        onResponse(res);
                        res.emit('data', Buffer.from('{}'));
                        res.emit('data', Buffer.from('{}'));
                    };
                    return req;
                },
            },
            err => {
                assert.ok(err);
                assert.match(err.message, /too large/);
                done();
            }
        );
    });

    it('times out requests', done => {
        let onTimeout;
        requestJson(
            'https://auth.world.test/discovery',
            {
                timeoutMs: 25,
                httpsRequest: () => {
                    const req = new EventEmitter();
                    req.setTimeout = (ms, cb) => {
                        assert.equal(ms, 25);
                        onTimeout = cb;
                    };
                    req.destroy = () => {};
                    req.end = () => onTimeout();
                    return req;
                },
            },
            err => {
                assert.ok(err);
                assert.match(err.message, /Timeout/);
                done();
            }
        );
    });
});

describe('World ID discovery and keys', () => {
    it('caches discovery and refetches keys for an unknown kid at most once a minute', done => {
        const issuer = new FakeWorldIdIssuer();
        let now = 1000000;
        const client = new WorldIdClient(worldIdConfig(issuer), {
            request: issuer.request.bind(issuer),
            now: () => now,
        });

        client.getKey(issuer.kid, (err, key) => {
            assert.ifError(err);
            assert.ok(key);
            const firstKid = issuer.kid;
            issuer.rotateKey();
            const secondKid = issuer.kid;

            client.getKey(secondKid, tooSoonErr => {
                assert.ok(tooSoonErr);
                assert.equal(
                    issuer.requests.filter(r => r.url.endsWith('/keys')).length,
                    1
                );
                now += 60000;

                client.getKey(secondKid, (refetchErr, refetchedKey) => {
                    assert.ifError(refetchErr);
                    assert.ok(refetchedKey);
                    const urls = issuer.requests.map(r => r.url);
                    assert.equal(
                        urls.filter(url =>
                            url.endsWith('/.well-known/openid-configuration')
                        ).length,
                        1
                    );
                    assert.equal(urls.filter(url => url.endsWith('/keys')).length, 2);
                    assert.notEqual(firstKid, secondKid);
                    done();
                });
            });
        });
    });

    it('does not let a failed key fetch block an immediate retry', done => {
        const issuer = new FakeWorldIdIssuer();
        let failKeys = true;
        const client = new WorldIdClient(worldIdConfig(issuer), {
            request(url, options, cb) {
                if (failKeys && url.endsWith('/keys')) {
                    failKeys = false;
                    return setImmediate(() => cb(new Error('temporary network failure')));
                }
                return issuer.request(url, options, cb);
            },
        });

        client.getKey(issuer.kid, err => {
            assert.match(err.message, /temporary network failure/);
            client.getKey(issuer.kid, (retryErr, key) => {
                assert.ifError(retryErr);
                assert.ok(key);
                assert.equal(
                    issuer.requests.filter(r => r.url.endsWith('/keys')).length,
                    1
                );
                done();
            });
        });
    });
});

describe('World ID device flow start', () => {
    it('requests OpenID and every accepted class using basic client authentication', done => {
        const issuer = new FakeWorldIdIssuer();
        const client = new WorldIdClient(worldIdConfig(issuer), {
            request: issuer.request.bind(issuer),
        });

        client.start(42, (err, flow) => {
            assert.ifError(err);
            assert.equal(flow.userCode, 'ABCD-EFGH');
            assert.equal(flow.deviceCode, 'private-device-code');
            const request = issuer.requests.find(
                r => r.url === `${issuer.issuer}/device`
            );
            assert.deepEqual(request.form, {
                scope: 'openid',
                claims: JSON.stringify({
                    id_token: {
                        acr: {
                            essential: true,
                            values: [
                                'https://world.org/oidc/acr/orb',
                                'https://world.org/oidc/acr/orb-face',
                            ],
                        },
                    },
                }),
            });
            assert.equal(
                request.headers.Authorization,
                `Basic ${Buffer.from('test-client:test-client-secret').toString('base64')}`
            );
            assert.equal(request.form.client_id, undefined);
            assert.equal(request.form.client_secret, undefined);
            done();
        });
    });

    it('supports client secret post authentication', done => {
        const issuer = new FakeWorldIdIssuer();
        const client = new WorldIdClient(
            worldIdConfig(issuer, { clientAuthMethod: 'client_secret_post' }),
            { request: issuer.request.bind(issuer) }
        );

        client.start(42, err => {
            assert.ifError(err);
            const request = issuer.requests.find(
                r => r.url === `${issuer.issuer}/device`
            );
            assert.deepEqual(request.form, {
                scope: 'openid',
                claims: JSON.stringify({
                    id_token: {
                        acr: {
                            essential: true,
                            values: [
                                'https://world.org/oidc/acr/orb',
                                'https://world.org/oidc/acr/orb-face',
                            ],
                        },
                    },
                }),
                client_id: 'test-client',
                client_secret: 'test-client-secret',
            });
            assert.equal(request.headers.Authorization, undefined);
            done();
        });
    });

    it('returns the issuer retry delay after HTTP 429', done => {
        const issuer = new FakeWorldIdIssuer();
        issuer.queueDeviceResponse(
            429,
            { error: 'too_many_requests' },
            { 'Retry-After': '60' }
        );
        const now = 2000000;
        const client = new WorldIdClient(worldIdConfig(issuer), {
            request: issuer.request.bind(issuer),
            now: () => now,
        });

        client.start(42, err => {
            assert.ok(err);
            assert.equal(err.reasonCode, 'TOOMANY');
            assert.equal(err.retryAfter, now + 60000);
            assert.match(err.message, /try again later/);
            done();
        });
    });
});

describe('World ID polling', () => {
    async function setup(issuer, request) {
        const clock = new FakeClock();
        const client = new WorldIdClient(worldIdConfig(issuer), {
            request: request || issuer.request.bind(issuer),
            now: () => clock.now,
            setTimeout: clock.setTimeout.bind(clock),
            clearTimeout: clock.clearTimeout.bind(clock),
        });
        const flow = await new Promise((resolve, reject) => {
            client.start(42, (err, result) => (err ? reject(err) : resolve(result)));
        });
        return { clock, client, flow };
    }

    function tokenRequestCount(issuer) {
        return issuer.requests.filter(r => r.url === `${issuer.issuer}/token`).length;
    }

    it('waits for interval and keeps waiting after authorization_pending', async () => {
        const issuer = new FakeWorldIdIssuer();
        issuer.queueTokenResponse(400, { error: 'authorization_pending' });
        issuer.queueTokenResponse(400, { error: 'access_denied' });
        const { clock, client, flow } = await setup(issuer);
        const result = new Promise(resolve =>
            client.poll(flow, (err, identity) => resolve({ err, identity }))
        );

        clock.tick(4999);
        await flushCallbacks();
        assert.equal(tokenRequestCount(issuer), 0);
        clock.tick(1);
        await flushCallbacks();
        assert.equal(tokenRequestCount(issuer), 1);
        assert.equal(clock.timers.size, 1);

        clock.tick(5000);
        await flushCallbacks();
        const { err } = await result;
        assert.ok(err);
        assert.match(err.message, /refused/);
        assert.equal(tokenRequestCount(issuer), 2);
        assert.equal(clock.timers.size, 0);
    });

    it('adds five seconds to every later wait after slow_down', async () => {
        const issuer = new FakeWorldIdIssuer();
        issuer.queueTokenResponse(400, { error: 'slow_down' });
        issuer.queueTokenResponse(400, { error: 'authorization_pending' });
        issuer.queueTokenResponse(400, { error: 'access_denied' });
        const { clock, client, flow } = await setup(issuer);
        const result = new Promise(resolve => client.poll(flow, err => resolve(err)));

        clock.tick(5000);
        await flushCallbacks();
        assert.equal(tokenRequestCount(issuer), 1);
        clock.tick(9999);
        await flushCallbacks();
        assert.equal(tokenRequestCount(issuer), 1);
        clock.tick(1);
        await flushCallbacks();
        assert.equal(tokenRequestCount(issuer), 2);
        clock.tick(9999);
        await flushCallbacks();
        assert.equal(tokenRequestCount(issuer), 2);
        clock.tick(1);
        await flushCallbacks();
        assert.match((await result).message, /refused/);
    });

    [
        ['a network error', new Error('temporary network failure')],
        ['a timeout', Errors.Timeout('World ID request timed out')],
    ].forEach(([name, requestError]) => {
        it(`keeps polling after ${name}`, async () => {
            const issuer = new FakeWorldIdIssuer();
            issuer.queueTokenResponse(400, { error: 'access_denied' });
            let failToken = true;
            const { clock, client, flow } = await setup(issuer, (url, options, cb) => {
                if (failToken && url.endsWith('/token')) {
                    failToken = false;
                    return setImmediate(() => cb(requestError));
                }
                return issuer.request(url, options, cb);
            });
            let finished = false;
            const result = new Promise(resolve =>
                client.poll(flow, err => {
                    finished = true;
                    resolve(err);
                })
            );

            clock.tick(5000);
            await flushCallbacks();
            assert.equal(finished, false);
            assert.equal(clock.timers.size, 1);
            clock.tick(5000);
            await flushCallbacks();
            assert.match((await result).message, /refused/);
            assert.equal(tokenRequestCount(issuer), 1);
        });
    });

    it('keeps polling after a 5xx response', async () => {
        const issuer = new FakeWorldIdIssuer();
        issuer.queueTokenResponse(503, { error: 'temporarily_unavailable' });
        issuer.queueTokenResponse(400, { error: 'access_denied' });
        const { clock, client, flow } = await setup(issuer);
        let finished = false;
        const result = new Promise(resolve =>
            client.poll(flow, err => {
                finished = true;
                resolve(err);
            })
        );

        clock.tick(5000);
        await flushCallbacks();
        assert.equal(finished, false);
        assert.equal(clock.timers.size, 1);
        clock.tick(5000);
        await flushCallbacks();
        assert.match((await result).message, /refused/);
        assert.equal(tokenRequestCount(issuer), 2);
    });

    it('honours Retry-After when the token endpoint returns 429', async () => {
        const issuer = new FakeWorldIdIssuer();
        issuer.queueTokenResponse(
            429,
            { error: 'too_many_requests' },
            { 'Retry-After': '60' }
        );
        issuer.queueTokenResponse(400, { error: 'access_denied' });
        const { clock, client, flow } = await setup(issuer);
        const result = new Promise(resolve => client.poll(flow, err => resolve(err)));

        clock.tick(5000);
        await flushCallbacks();
        assert.equal(tokenRequestCount(issuer), 1);
        clock.tick(5000);
        await flushCallbacks();
        assert.equal(tokenRequestCount(issuer), 1);
        clock.tick(55000);
        await flushCallbacks();
        assert.match((await result).message, /refused/);
        assert.equal(tokenRequestCount(issuer), 2);
    });

    it('expires without another request during a retry delay', async () => {
        const issuer = new FakeWorldIdIssuer();
        issuer.queueTokenResponse(
            429,
            { error: 'too_many_requests' },
            { 'Retry-After': '60' }
        );
        const { clock, client, flow } = await setup(issuer);
        flow.expiresAt = clock.now + 10000;
        const result = new Promise(resolve => client.poll(flow, err => resolve(err)));

        clock.tick(5000);
        await flushCallbacks();
        clock.tick(60000);
        await flushCallbacks();
        assert.match((await result).message, /expired/);
        assert.equal(tokenRequestCount(issuer), 1);
        assert.equal(clock.timers.size, 0);
    });

    it('stops after access_denied', async () => {
        const issuer = new FakeWorldIdIssuer();
        issuer.queueTokenResponse(400, { error: 'access_denied' });
        const { clock, client, flow } = await setup(issuer);
        const result = new Promise(resolve => client.poll(flow, err => resolve(err)));

        clock.tick(5000);
        await flushCallbacks();
        const err = await result;
        assert.ok(err);
        assert.match(err.message, /refused/);
        assert.equal(clock.timers.size, 0);
        clock.tick(60000);
        assert.equal(tokenRequestCount(issuer), 1);
    });

    it('stops after expired_token', async () => {
        const issuer = new FakeWorldIdIssuer();
        issuer.queueTokenResponse(400, { error: 'expired_token' });
        const { clock, client, flow } = await setup(issuer);
        const result = new Promise(resolve => client.poll(flow, err => resolve(err)));

        clock.tick(5000);
        await flushCallbacks();
        const err = await result;
        assert.ok(err);
        assert.match(err.message, /expired/);
        assert.equal(clock.timers.size, 0);
    });

    it('stops after an unknown OAuth error', async () => {
        const issuer = new FakeWorldIdIssuer();
        issuer.queueTokenResponse(400, { error: 'something_new' });
        const { clock, client, flow } = await setup(issuer);
        const result = new Promise(resolve => client.poll(flow, err => resolve(err)));

        clock.tick(5000);
        await flushCallbacks();
        const err = await result;
        assert.ok(err);
        assert.match(err.message, /verification failed/);
        assert.equal(clock.timers.size, 0);
        assert.equal(tokenRequestCount(issuer), 1);
    });
});

describe('World ID token validation', () => {
    function validate(
        issuer,
        token,
        configOverrides = {},
        startedAt = Date.now() - 1000
    ) {
        const client = new WorldIdClient(worldIdConfig(issuer, configOverrides), {
            request: issuer.request.bind(issuer),
        });
        return new Promise((resolve, reject) => {
            client.validateToken(
                token,
                { startedAt, acceptedClasses: client.config.acceptedClasses },
                (err, identity) => (err ? reject(err) : resolve(identity))
            );
        });
    }

    it('accepts a valid proof token', async () => {
        const issuer = new FakeWorldIdIssuer();
        const identity = await validate(issuer, issuer.signToken());
        assert.equal(identity.issuer, issuer.issuer);
        assert.equal(identity.subject, 'opaque-subject');
        assert.equal(identity.assurance, 'orb');
        assert.deepEqual(identity.amr, ['pop']);
    });

    it('accepts a user-verified passkey for a baseline class', async () => {
        const issuer = new FakeWorldIdIssuer();
        const identity = await validate(
            issuer,
            issuer.signToken({ amr: ['pop', 'user', 'mfa'] })
        );
        assert.equal(identity.assurance, 'orb');
    });

    it('accepts the required methods for a face class', async () => {
        const issuer = new FakeWorldIdIssuer();
        const identity = await validate(
            issuer,
            issuer.signToken({
                acr: 'https://world.org/oidc/acr/orb-face',
                amr: ['pop', 'face', 'user'],
            }),
            { acceptedClasses: ['orb-face'] }
        );
        assert.equal(identity.assurance, 'orb-face');
    });

    it('rejects a bad signature', async () => {
        const issuer = new FakeWorldIdIssuer();
        const other = new FakeWorldIdIssuer();
        const token = issuer.signToken({}, { privateKey: other.privateKey });
        await assert.rejects(validate(issuer, token), /validation failed/);
    });

    it('rejects an unexpected signing algorithm', async () => {
        const issuer = new FakeWorldIdIssuer();
        const token = issuer.signToken({}, { algorithm: 'RS384' });
        await assert.rejects(validate(issuer, token), /unexpected signing algorithm/);
    });

    it('rejects the wrong issuer', async () => {
        const issuer = new FakeWorldIdIssuer();
        const token = issuer.signToken({ iss: 'https://other-issuer.test' });
        await assert.rejects(validate(issuer, token), /validation failed/);
    });

    it('rejects the wrong audience', async () => {
        const issuer = new FakeWorldIdIssuer();
        const token = issuer.signToken({ aud: 'another-client' });
        await assert.rejects(validate(issuer, token), /validation failed/);
    });

    it('rejects an expired token', async () => {
        const issuer = new FakeWorldIdIssuer();
        const now = Math.floor(Date.now() / 1000);
        const token = issuer.signToken({ iat: now - 600, exp: now - 300 });
        await assert.rejects(validate(issuer, token), /validation failed/);
    });

    it('rejects a token with no expiry', async () => {
        const issuer = new FakeWorldIdIssuer();
        const claims = jwt.decode(issuer.signToken());
        delete claims.exp;
        const token = issuer.signRawToken(claims);
        await assert.rejects(validate(issuer, token), /no valid expiry/);
    });

    it('rejects a non-numeric expiry', async () => {
        const issuer = new FakeWorldIdIssuer();
        const claims = jwt.decode(issuer.signToken());
        claims.exp = String(claims.exp);
        const token = issuer.signRawToken(claims);
        await assert.rejects(validate(issuer, token), /no valid expiry/);
    });

    it('rejects a class that is not accepted', async () => {
        const issuer = new FakeWorldIdIssuer();
        const token = issuer.signToken({ acr: 'https://world.org/oidc/acr/selfie' });
        await assert.rejects(validate(issuer, token), /level is not accepted/);
    });

    it('rejects a token with no class', async () => {
        const issuer = new FakeWorldIdIssuer();
        const token = issuer.signToken({ acr: undefined });
        await assert.rejects(validate(issuer, token), /level is not accepted/);
    });

    it('rejects missing authentication methods', async () => {
        const issuer = new FakeWorldIdIssuer();
        const token = issuer.signToken({ amr: undefined });
        await assert.rejects(validate(issuer, token), /method is not accepted/);
    });

    it('rejects unknown authentication methods', async () => {
        const issuer = new FakeWorldIdIssuer();
        const token = issuer.signToken({ amr: ['unknown'] });
        await assert.rejects(validate(issuer, token), /method is not accepted/);
    });

    it('rejects a face class without its required methods', async () => {
        const issuer = new FakeWorldIdIssuer();
        const token = issuer.signToken({
            acr: 'https://world.org/oidc/acr/orb-face',
            amr: ['pop'],
        });
        await assert.rejects(
            validate(issuer, token, { acceptedClasses: ['orb-face'] }),
            /method is not accepted/
        );
    });

    it('rejects stale authentication', async () => {
        const issuer = new FakeWorldIdIssuer();
        const startedAt = Date.now();
        const token = issuer.signToken({
            auth_time: Math.floor(startedAt / 1000) - 120,
        });
        await assert.rejects(validate(issuer, token, {}, startedAt), /stale/);
    });

    it('rejects authentication in the future', async () => {
        const issuer = new FakeWorldIdIssuer();
        const token = issuer.signToken({
            auth_time: Math.floor(Date.now() / 1000) + 120,
        });
        await assert.rejects(validate(issuer, token), /future/);
    });
});

describe('World ID start limits', () => {
    function start(client, accountId) {
        return new Promise((resolve, reject) => {
            client.start(accountId, (err, flow) => (err ? reject(err) : resolve(flow)));
        });
    }

    it('limits starts per account without sending another request', async () => {
        const issuer = new FakeWorldIdIssuer();
        const client = new WorldIdClient(
            worldIdConfig(issuer, { startLimit: { windowMs: 600000, maxRequests: 2 } }),
            { request: issuer.request.bind(issuer) }
        );
        await start(client, 42);
        await start(client, 42);
        const requestCount = issuer.requests.length;

        await assert.rejects(start(client, 42), /try again later/);
        assert.equal(issuer.requests.length, requestCount);
        await start(client, 43);
        assert.ok(issuer.requests.length > requestCount);
    });

    it('allows starts again after the account window expires', async () => {
        const issuer = new FakeWorldIdIssuer();
        let now = 1000000;
        const client = new WorldIdClient(
            worldIdConfig(issuer, { startLimit: { windowMs: 1000, maxRequests: 1 } }),
            { request: issuer.request.bind(issuer), now: () => now }
        );
        await start(client, 42);
        await assert.rejects(start(client, 42), /try again later/);
        now += 1000;
        await start(client, 42);
        assert.equal(issuer.requests.filter(r => r.url.endsWith('/device')).length, 2);
    });

    it('blocks every account after a 429 without sending another request', async () => {
        const issuer = new FakeWorldIdIssuer();
        issuer.queueDeviceResponse(
            429,
            { error: 'too_many_requests' },
            { 'retry-after': '60' }
        );
        let now = 1000000;
        const client = new WorldIdClient(worldIdConfig(issuer), {
            request: issuer.request.bind(issuer),
            now: () => now,
        });
        await assert.rejects(start(client, 42), /try again later/);
        const requestCount = issuer.requests.length;

        await assert.rejects(start(client, 43), /try again later/);
        assert.equal(issuer.requests.length, requestCount);
        now += 60000;
        await start(client, 43);
        assert.ok(issuer.requests.length > requestCount);
    });
});

describe('World ID logging', () => {
    it('keeps secrets, codes, tokens and subjects out of a full flow log', async () => {
        const issuer = new FakeWorldIdIssuer();
        const idToken = issuer.signToken();
        const accessToken = 'private-access-token';
        issuer.queueTokenResponse(200, { id_token: idToken, access_token: accessToken });
        const clock = new FakeClock();
        const logOutput = [];
        const log = {
            info(context, message) {
                logOutput.push(JSON.stringify({ context, message }));
            },
        };
        const client = new WorldIdClient(worldIdConfig(issuer), {
            request: issuer.request.bind(issuer),
            now: () => clock.now,
            setTimeout: clock.setTimeout.bind(clock),
            clearTimeout: clock.clearTimeout.bind(clock),
            log,
        });
        const flow = await new Promise((resolve, reject) => {
            client.start(42, (err, result) => (err ? reject(err) : resolve(result)));
        });
        const result = new Promise((resolve, reject) => {
            client.poll(flow, (err, identity) => (err ? reject(err) : resolve(identity)));
        });
        clock.tick(5000);
        await flushCallbacks();
        await flushCallbacks();
        await flushCallbacks();
        const identity = await result;

        assert.equal(identity.assurance, 'orb');
        const output = logOutput.join('\n');
        assert.match(output, /42/);
        assert.match(output, /https:\/\/auth\.world\.test/);
        assert.match(output, /orb/);
        [
            client.config.clientSecret,
            flow.deviceCode,
            idToken,
            accessToken,
            identity.subject,
        ].forEach(secret => assert.equal(output.includes(secret), false));
    });
});
