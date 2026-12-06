'use strict';

const { strict: assert } = require('assert');

const Meta = require('../core/config/meta');

describe('World ID configuration', () => {
    it('loads with verification disabled and Orb classes accepted by default', () => {
        const config = require('../core/config_default')();

        assert.equal(config.users.worldId.enabled, false);
        assert.equal(config.users.worldId.issuer, 'https://auth.world.org');
        assert.equal(config.users.worldId.clientId, '');
        assert.equal(config.users.worldId.clientSecret, '');
        assert.equal(config.users.worldId.clientAuthMethod, 'client_secret_basic');
        assert.deepEqual(config.users.worldId.acceptedClasses, ['orb', 'orb-face']);
        assert.equal(config.users.worldId.verifiedGroup, 'humans');
        assert.deepEqual(config.users.worldId.startLimit, {
            windowMs: 600000,
            maxRequests: 3,
        });
    });

    it('declares both supported client authentication methods', () => {
        assert.deepEqual(Meta['users.worldId.clientAuthMethod'].enum, [
            'client_secret_basic',
            'client_secret_post',
        ]);
    });
});
