/* jslint node: true */
'use strict';

const crypto = require('crypto');
const https = require('https');
const querystring = require('querystring');
const jwt = require('jsonwebtoken');

const { Errors, ErrorReasons } = require('./enig_error');
const Config = require('./config');
const Log = require('./logger').log;

const ACR_PREFIX = 'https://world.org/oidc/acr/';
const DEVICE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';
const DEFAULT_TIMEOUT_MS = 10000;
const DEFAULT_MAX_RESPONSE_BYTES = 65536;
const DEFAULT_POLL_INTERVAL_SECONDS = 5;
const SLOW_DOWN_SECONDS = 5;
const CLOCK_ALLOWANCE_SECONDS = 30;
const KEY_REFETCH_MS = 60000;

exports.ACR_PREFIX = ACR_PREFIX;
exports.WorldIdClient = WorldIdClient;
exports.getWorldIdClient = getWorldIdClient;
exports.requestJson = requestJson;

let sharedWorldIdClient;

function getWorldIdClient() {
    if (!sharedWorldIdClient) {
        sharedWorldIdClient = new WorldIdClient(() => Config.get().users?.worldId || {});
    }
    return sharedWorldIdClient;
}

function requestJson(url, options, cb) {
    let target;
    try {
        target = new URL(url);
    } catch (err) {
        return cb(Errors.Invalid('Invalid World ID endpoint'));
    }
    if ('https:' !== target.protocol) {
        return cb(Errors.Invalid('World ID endpoints must use HTTPS'));
    }

    const form = options.form ? querystring.stringify(options.form) : null;
    const headers = {
        Accept: 'application/json',
        ...(options.headers || {}),
    };
    if (null !== form) {
        headers['Content-Type'] = 'application/x-www-form-urlencoded';
        headers['Content-Length'] = Buffer.byteLength(form);
    }

    const requestImpl = options.httpsRequest || https.request;
    const timeoutMs = options.timeoutMs || DEFAULT_TIMEOUT_MS;
    const maxBytes = options.maxBytes || DEFAULT_MAX_RESPONSE_BYTES;
    let finished = false;
    let req;

    const done = (err, response) => {
        if (finished) {
            return;
        }
        finished = true;
        return cb(err, response);
    };

    try {
        req = requestImpl(target, { method: options.method || 'GET', headers }, res => {
            const chunks = [];
            let size = 0;
            res.on('data', chunk => {
                size += chunk.length;
                if (size > maxBytes) {
                    done(Errors.General('World ID response is too large'));
                    req.destroy();
                    res.destroy();
                    return;
                }
                chunks.push(chunk);
            });
            res.on('error', () => done(Errors.General('World ID response failed')));
            res.on('end', () => {
                if (finished) {
                    return;
                }
                const text = Buffer.concat(chunks).toString('utf8');
                let body = null;
                if (text) {
                    try {
                        body = JSON.parse(text);
                    } catch (err) {
                        return done(Errors.General('World ID returned invalid JSON'));
                    }
                }
                return done(null, {
                    statusCode: res.statusCode,
                    headers: res.headers || {},
                    body,
                });
            });
        });
    } catch (err) {
        return done(Errors.General('World ID request failed'));
    }

    req.on('error', () => done(Errors.General('World ID request failed')));
    req.setTimeout(timeoutMs, () => {
        done(Errors.Timeout('World ID request timed out'));
        req.destroy();
    });
    if (null !== form) {
        req.write(form);
    }
    req.end();
}

function WorldIdClient(config, options = {}) {
    this.configProvider = 'function' === typeof config ? config : () => config;
    this.request = options.request || requestJson;
    this.now = options.now || Date.now;
    this.setTimeout = options.setTimeout || setTimeout;
    this.clearTimeout = options.clearTimeout || clearTimeout;
    this.log = options.log || Log;
    this.discovery = null;
    this.discoveryIssuer = null;
    this.keys = null;
    this.lastKeyFetch = 0;
    this.startTimes = new Map();
    this.boardRetryAfter = 0;
}

Object.defineProperty(WorldIdClient.prototype, 'config', {
    get() {
        return this.configProvider();
    },
});

WorldIdClient.prototype.isEnabled = function () {
    return !!(
        this.config.enabled &&
        this.config.issuer &&
        this.config.clientId &&
        this.config.clientSecret
    );
};

WorldIdClient.prototype._endpoint = function (url) {
    const endpoint = new URL(url);
    const issuer = new URL(this.config.issuer);
    if ('https:' !== endpoint.protocol || endpoint.origin !== issuer.origin) {
        throw Errors.Invalid('World ID endpoint is outside the configured issuer');
    }
    return endpoint.toString();
};

WorldIdClient.prototype._request = function (url, options, cb) {
    let endpoint;
    try {
        endpoint = this._endpoint(url);
    } catch (err) {
        return cb(err);
    }
    this.request(endpoint, options, (err, response) => {
        if (err) {
            return cb(err);
        }
        return cb(null, response);
    });
};

WorldIdClient.prototype.getDiscovery = function (cb) {
    const issuer = this.config.issuer.replace(/\/+$/, '');
    if (this.discovery && this.discoveryIssuer === issuer) {
        return cb(null, this.discovery);
    }
    this._request(
        `${issuer}/.well-known/openid-configuration`,
        { method: 'GET' },
        (err, response) => {
            if (err) {
                return cb(err);
            }
            if (!this._successful(response) || !response.body) {
                return cb(this._httpError(response));
            }
            if (response.body.issuer !== issuer) {
                return cb(Errors.Invalid('World ID discovery issuer mismatch'));
            }
            if (this.discoveryIssuer !== issuer) {
                this.keys = null;
                this.lastKeyFetch = 0;
            }
            this.discovery = response.body;
            this.discoveryIssuer = issuer;
            return cb(null, this.discovery);
        }
    );
};

WorldIdClient.prototype.getKey = function (kid, cb) {
    this.getDiscovery((err, discovery) => {
        if (err) {
            return cb(err);
        }
        this._getKey(discovery, kid, false, cb);
    });
};

WorldIdClient.prototype._getKey = function (discovery, kid, force, cb) {
    if (!force && this.keys) {
        const cached = this.keys.find(key => key.kid === kid);
        if (cached) {
            return this._importKey(cached, cb);
        }
    }
    if (this.lastKeyFetch && this.now() - this.lastKeyFetch < KEY_REFETCH_MS) {
        return cb(Errors.Invalid('World ID signing key is not known'));
    }

    this._request(discovery.jwks_uri, { method: 'GET' }, (err, response) => {
        if (err) {
            return cb(err);
        }
        if (!this._successful(response) || !Array.isArray(response.body?.keys)) {
            return cb(this._httpError(response));
        }
        this.lastKeyFetch = this.now();
        this.keys = response.body.keys;
        const key = this.keys.find(candidate => candidate.kid === kid);
        if (!key) {
            return cb(Errors.Invalid('World ID signing key is not known'));
        }
        return this._importKey(key, cb);
    });
};

WorldIdClient.prototype._importKey = function (jwk, cb) {
    try {
        return cb(null, crypto.createPublicKey({ key: jwk, format: 'jwk' }));
    } catch (err) {
        return cb(Errors.Invalid('World ID signing key is invalid'));
    }
};

WorldIdClient.prototype._successful = function (response) {
    return response && response.statusCode >= 200 && response.statusCode < 300;
};

WorldIdClient.prototype._httpError = function (response) {
    return Errors.HttpError(`World ID issuer returned HTTP ${response?.statusCode || 0}`);
};

WorldIdClient.prototype._authentication = function (form, headers) {
    if ('client_secret_post' === this.config.clientAuthMethod) {
        form.client_id = this.config.clientId;
        form.client_secret = this.config.clientSecret;
        return;
    }
    const credentials =
        querystring.escape(this.config.clientId) +
        ':' +
        querystring.escape(this.config.clientSecret);
    headers.Authorization = `Basic ${Buffer.from(credentials).toString('base64')}`;
};

WorldIdClient.prototype.start = function (accountId, cb) {
    if (!this.isEnabled()) {
        return cb(
            Errors.MissingConfig(
                'World ID verification is not available',
                ErrorReasons.NotEnabled
            )
        );
    }

    const now = this.now();
    if (now < this.boardRetryAfter) {
        return cb(this._startLimitError(this.boardRetryAfter));
    }
    const limit = this.config.startLimit || {};
    const windowMs = limit.windowMs || 0;
    const maxRequests = limit.maxRequests || 0;
    const key = String(accountId);
    const recent = (this.startTimes.get(key) || []).filter(time => now - time < windowMs);
    this.startTimes.set(key, recent);
    if (maxRequests > 0 && recent.length >= maxRequests) {
        return cb(this._startLimitError(recent[0] + windowMs));
    }

    this.getDiscovery((err, discovery) => {
        if (err) {
            return cb(err);
        }
        const form = {
            scope: 'openid',
            claims: JSON.stringify({
                id_token: {
                    acr: {
                        essential: true,
                        values: this.config.acceptedClasses.map(
                            name => `${ACR_PREFIX}${name}`
                        ),
                    },
                },
            }),
        };
        const headers = {};
        this._authentication(form, headers);
        this.startTimes.get(key).push(now);
        this._request(
            discovery.device_authorization_endpoint,
            { method: 'POST', form, headers },
            (requestErr, response) => {
                if (requestErr) {
                    return cb(requestErr);
                }
                if (429 === response.statusCode) {
                    this.boardRetryAfter =
                        this.now() + this._retryAfterMs(response.headers);
                    return cb(this._startLimitError(this.boardRetryAfter));
                }
                if (!this._successful(response)) {
                    return cb(this._httpError(response));
                }
                const body = response.body || {};
                if (
                    !body.device_code ||
                    !body.user_code ||
                    !body.verification_uri ||
                    !body.expires_in
                ) {
                    return cb(
                        Errors.Invalid('World ID returned an incomplete device response')
                    );
                }
                const startedAt = this.now();
                return cb(null, {
                    accountId,
                    deviceCode: body.device_code,
                    userCode: body.user_code,
                    verificationUri: body.verification_uri,
                    verificationUriComplete: body.verification_uri_complete,
                    expiresIn: body.expires_in,
                    interval: body.interval || DEFAULT_POLL_INTERVAL_SECONDS,
                    startedAt,
                    expiresAt: startedAt + body.expires_in * 1000,
                    acceptedClasses: [...this.config.acceptedClasses],
                });
            }
        );
    });
};

WorldIdClient.prototype._retryAfterMs = function (headers = {}, fallbackMs = 60000) {
    const value =
        headers['retry-after'] || headers['Retry-After'] || String(fallbackMs / 1000);
    const seconds = Number(value);
    if (Number.isFinite(seconds) && seconds >= 0) {
        return seconds * 1000;
    }
    const date = Date.parse(value);
    return Number.isFinite(date) ? Math.max(0, date - this.now()) : fallbackMs;
};

WorldIdClient.prototype._startLimitError = function (retryAfter) {
    const err = Errors.Busy(
        'Too many World ID verification starts; try again later',
        ErrorReasons.TooMany
    );
    err.retryAfter = retryAfter;
    return err;
};

WorldIdClient.prototype.poll = function (flow, cb) {
    let cancelled = false;
    let finished = false;
    let timer = null;
    let interval = flow.interval || DEFAULT_POLL_INTERVAL_SECONDS;

    const finish = (err, identity) => {
        if (finished) {
            return;
        }
        finished = true;
        if (timer) {
            this.clearTimeout(timer);
        }
        return cb(err, identity);
    };

    const schedule = (retryDelayMs = interval * 1000) => {
        if (cancelled || finished) {
            return;
        }
        timer = this.setTimeout(pollOnce, Math.max(interval * 1000, retryDelayMs));
    };

    const pollOnce = () => {
        timer = null;
        if (cancelled || finished) {
            return;
        }
        if (this.now() >= flow.expiresAt) {
            return finish(Errors.Expired('World ID verification code expired'));
        }
        this.getDiscovery((err, discovery) => {
            if (err) {
                return schedule();
            }
            const form = {
                grant_type: DEVICE_GRANT_TYPE,
                device_code: flow.deviceCode,
            };
            const headers = {};
            this._authentication(form, headers);
            this._request(
                discovery.token_endpoint,
                { method: 'POST', form, headers },
                (requestErr, response) => {
                    if (cancelled || finished) {
                        return;
                    }
                    if (this.now() >= flow.expiresAt) {
                        return finish(
                            Errors.Expired('World ID verification code expired')
                        );
                    }
                    if (requestErr) {
                        return schedule();
                    }
                    if (429 === response.statusCode || response.statusCode >= 500) {
                        return schedule(
                            this._retryAfterMs(response.headers, interval * 1000)
                        );
                    }
                    if (400 === response.statusCode) {
                        const oauthError = response.body?.error;
                        if ('authorization_pending' === oauthError) {
                            return schedule();
                        }
                        if ('slow_down' === oauthError) {
                            interval += SLOW_DOWN_SECONDS;
                            return schedule();
                        }
                        if ('access_denied' === oauthError) {
                            return finish(
                                Errors.AccessDenied('World ID verification was refused')
                            );
                        }
                        if ('expired_token' === oauthError) {
                            return finish(
                                Errors.Expired('World ID verification code expired')
                            );
                        }
                        return finish(Errors.General('World ID verification failed'));
                    }
                    if (!this._successful(response) || !response.body?.id_token) {
                        return finish(this._httpError(response));
                    }
                    this.validateToken(
                        response.body.id_token,
                        {
                            startedAt: flow.startedAt,
                            acceptedClasses: flow.acceptedClasses,
                        },
                        (validationErr, identity) => {
                            if (validationErr) {
                                return finish(validationErr);
                            }
                            this.log.info(
                                {
                                    userId: flow.accountId,
                                    issuer: identity.issuer,
                                    assurance: identity.assurance,
                                },
                                'World ID verification succeeded'
                            );
                            return finish(null, identity);
                        }
                    );
                }
            );
        });
    };

    schedule();
    return () => {
        if (finished || cancelled) {
            return;
        }
        cancelled = true;
        if (timer) {
            this.clearTimeout(timer);
        }
        finish(Errors.UserInterrupt('World ID verification cancelled'));
    };
};

WorldIdClient.prototype.validateToken = function (token, policy, cb) {
    let decoded;
    try {
        decoded = jwt.decode(token, { complete: true });
    } catch (err) {
        return cb(Errors.Invalid('World ID token is malformed'));
    }
    if (!decoded?.header?.kid || 'RS256' !== decoded.header.alg) {
        return cb(Errors.Invalid('World ID token has an unexpected signing algorithm'));
    }
    if (!Number.isFinite(decoded.payload?.exp)) {
        return cb(Errors.AccessDenied('World ID token has no valid expiry'));
    }

    this.getDiscovery((err, discovery) => {
        if (err) {
            return cb(err);
        }
        this._getKey(discovery, decoded.header.kid, false, (keyErr, key) => {
            if (keyErr) {
                return cb(keyErr);
            }
            let payload;
            try {
                payload = jwt.verify(token, key, {
                    algorithms: ['RS256'],
                    issuer: this.config.issuer.replace(/\/+$/, ''),
                    audience: this.config.clientId,
                });
            } catch (verifyErr) {
                return cb(Errors.AccessDenied('World ID token validation failed'));
            }
            return this._validateClaims(payload, policy, cb);
        });
    });
};

WorldIdClient.prototype._validateClaims = function (payload, policy, cb) {
    if (!payload.sub || 'string' !== typeof payload.sub) {
        return cb(Errors.AccessDenied('World ID token has no subject'));
    }
    const acceptedClasses = policy.acceptedClasses || this.config.acceptedClasses;
    const className = payload.acr?.startsWith(ACR_PREFIX)
        ? payload.acr.slice(ACR_PREFIX.length)
        : null;
    if (!className || !acceptedClasses.includes(className)) {
        return cb(
            Errors.AccessDenied('World ID verification level is not accepted here')
        );
    }
    if (!this._validMethods(className, payload.amr)) {
        return cb(Errors.AccessDenied('World ID authentication method is not accepted'));
    }
    if (!Number.isFinite(payload.auth_time)) {
        return cb(Errors.AccessDenied('World ID authentication time is missing'));
    }
    const nowSeconds = Math.floor(this.now() / 1000);
    const startSeconds = Math.floor(policy.startedAt / 1000);
    if (payload.auth_time < startSeconds - CLOCK_ALLOWANCE_SECONDS) {
        return cb(Errors.AccessDenied('World ID authentication is stale'));
    }
    if (payload.auth_time > nowSeconds + CLOCK_ALLOWANCE_SECONDS) {
        return cb(Errors.AccessDenied('World ID authentication is in the future'));
    }
    return cb(null, {
        issuer: payload.iss,
        subject: payload.sub,
        assurance: className,
        acr: payload.acr,
        amr: payload.amr,
        authTime: payload.auth_time,
    });
};

WorldIdClient.prototype._validMethods = function (className, amr) {
    if (!Array.isArray(amr)) {
        return false;
    }
    const methods = new Set(amr);
    if (methods.size !== amr.length) {
        return false;
    }
    if (className.endsWith('-face')) {
        return (
            3 === methods.size &&
            ['pop', 'face', 'user'].every(method => methods.has(method))
        );
    }
    const proof = 1 === methods.size && methods.has('pop');
    const passkey =
        3 === methods.size && ['pop', 'user', 'mfa'].every(method => methods.has(method));
    return proof || passkey;
};
