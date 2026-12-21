'use strict';

const { strict: assert } = require('assert');
const fs = require('fs');
const os = require('os');
const paths = require('path');
const { spawnSync } = require('child_process');

//  In a process of its own: Config.create() replaces what other tests stub
function loadConfig(text, env = {}) {
    const dir = fs.mkdtempSync(paths.join(os.tmpdir(), 'enigma-token-config-'));
    try {
        const file = paths.join(dir, 'config.hjson');
        fs.writeFileSync(file, text);
        const script = `
            const configModule = require('./core/config.js');
            const options = { hotReload: false, reportValidation: false };
            configModule.Config.create(process.argv[1], options, err => {
                if (err) { throw err; }
                process.stdout.write(JSON.stringify(configModule.get().users.tokenLogin));
                process.exit(0);
            });`;
        const result = spawnSync(process.execPath, ['-e', script, file], {
            cwd: paths.join(__dirname, '..'),
            encoding: 'utf8',
            env: Object.assign({}, process.env, env),
        });
        assert.equal(result.status, 0, result.stderr);
        return JSON.parse(result.stdout);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
}

describe('token login configuration', function () {
    this.timeout(15000);

    it('is off by default, with sysops exempt', () => {
        const config = loadConfig('{}');
        assert.equal(config.enabled, false);
        assert.equal(config.contract, '');
        assert.deepEqual(config.rpcUrls, []);
        assert.deepEqual(config.exemptGroups, ['sysops']);
        assert.ok(fs.existsSync(config.pageTemplate));
    });

    it('exempts only the groups listed: a list replaces the default', () => {
        const exempt = list =>
            loadConfig(`{ users: { tokenLogin: { exemptGroups: ${list} } } }`)
                .exemptGroups;
        assert.deepEqual(exempt('[]'), []);
        assert.deepEqual(exempt('[ "trusted" ]'), ['trusted']);
    });

    it('takes node URLs from the environment', () => {
        const { rpcUrls } = loadConfig(
            '{ users: { tokenLogin: { rpcUrls: [ "@environment:TEST_ETH_RPC" ] } } }',
            { TEST_ETH_RPC: 'https://eth.example/key' }
        );
        assert.deepEqual(rpcUrls, ['https://eth.example/key']);
    });
});
