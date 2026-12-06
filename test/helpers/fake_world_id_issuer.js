'use strict';

const crypto = require('crypto');
const jwt = require('jsonwebtoken');

const ACR_PREFIX = 'https://world.org/oidc/acr/';

class FakeWorldIdIssuer {
    constructor(options = {}) {
        this.issuer = options.issuer || 'https://auth.world.test';
        this.clientId = options.clientId || 'test-client';
        this.kidSequence = 0;
        this.requests = [];
        this.deviceResponses = [];
        this.tokenResponses = [];
        this.deviceResponse = {
            statusCode: 200,
            body: {
                device_code: 'private-device-code',
                user_code: 'ABCD-EFGH',
                verification_uri: `${this.issuer}/verify`,
                verification_uri_complete: `${this.issuer}/verify?user_code=ABCD-EFGH`,
                expires_in: 1200,
                interval: 5,
            },
            headers: {},
        };
        this._replaceKey();
    }

    get discovery() {
        return {
            issuer: this.issuer,
            jwks_uri: `${this.issuer}/keys`,
            device_authorization_endpoint: `${this.issuer}/device`,
            token_endpoint: `${this.issuer}/token`,
        };
    }

    queueDeviceResponse(statusCode, body, headers = {}) {
        this.deviceResponses.push({ statusCode, body, headers });
    }

    queueTokenResponse(statusCode, body, headers = {}) {
        this.tokenResponses.push({ statusCode, body, headers });
    }

    signToken(claims = {}, options = {}) {
        const now = Math.floor(Date.now() / 1000);
        return jwt.sign(
            {
                iss: this.issuer,
                sub: 'opaque-subject',
                aud: this.clientId,
                exp: now + 300,
                iat: now,
                auth_time: now,
                acr: `${ACR_PREFIX}orb`,
                amr: ['pop'],
                ...claims,
            },
            options.privateKey || this.privateKey,
            {
                algorithm: options.algorithm || 'RS256',
                keyid: options.kid || this.kid,
            }
        );
    }

    signRawToken(claims, options = {}) {
        const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
        const input = `${encode({
            alg: 'RS256',
            typ: 'JWT',
            kid: options.kid || this.kid,
        })}.${encode(claims)}`;
        const signature = crypto.sign(
            'RSA-SHA256',
            Buffer.from(input),
            options.privateKey || this.privateKey
        );
        return `${input}.${signature.toString('base64url')}`;
    }

    rotateKey() {
        this._replaceKey();
    }

    request(url, options, cb) {
        const target = new URL(url);
        this.requests.push({
            url,
            method: options.method || 'GET',
            form: options.form || {},
            headers: options.headers || {},
        });

        let response;
        if (`${this.issuer}/.well-known/openid-configuration` === url) {
            response = { statusCode: 200, body: this.discovery, headers: {} };
        } else if (`${this.issuer}/keys` === url) {
            response = {
                statusCode: 200,
                body: { keys: [{ ...this.publicJwk, kid: this.kid, use: 'sig' }] },
                headers: {},
            };
        } else if (`${this.issuer}/device` === target.origin + target.pathname) {
            response = this.deviceResponses.shift() || this.deviceResponse;
        } else if (`${this.issuer}/token` === target.origin + target.pathname) {
            response = this.tokenResponses.shift() || {
                statusCode: 400,
                body: { error: 'authorization_pending' },
                headers: {},
            };
        } else {
            response = { statusCode: 404, body: { error: 'not_found' }, headers: {} };
        }

        setImmediate(() => cb(null, response));
    }

    _replaceKey() {
        const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
            modulusLength: 2048,
        });
        this.privateKey = privateKey.export({ type: 'pkcs8', format: 'pem' });
        this.publicJwk = publicKey.export({ format: 'jwk' });
        this.kid = `test-key-${++this.kidSequence}`;
    }
}

module.exports = FakeWorldIdIssuer;
