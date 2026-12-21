'use strict';

const { strict: assert } = require('assert');
const { spawnSync } = require('child_process');
const fsp = require('fs/promises');
const path = require('path');
const os = require('os');
const Database = require('better-sqlite3');
const moment = require('moment');

const { formatExternalIdentities } = require('../core/oputil/oputil_user');

const REPO_ROOT = path.join(__dirname, '..');
const ISSUER = 'https://issuer.example';
const SUBJECT = 'private-opaque-subject';
const LINKED_AT = '2026-01-02T03:04:05.000+00:00';

function oputil(root, args) {
    const result = spawnSync(
        process.execPath,
        ['./oputil.js', '-c', `${root}${path.sep}`, ...args],
        { cwd: REPO_ROOT, encoding: 'utf8', timeout: 15000, killSignal: 'SIGKILL' }
    );
    return {
        code: result.status,
        out: `${result.stdout || ''}${result.stderr || ''}`,
    };
}

function withUserDb(root, fn) {
    const db = new Database(path.join(root, 'db', 'user.sqlite3'));
    try {
        db.pragma('foreign_keys = ON');
        return fn(db);
    } finally {
        db.close();
    }
}

describe('oputil user external identities', function () {
    this.timeout(30000);

    describe('formatExternalIdentities()', function () {
        it('shows issuer, assurance and link time without the subject', function () {
            const output = formatExternalIdentities([
                {
                    issuer: ISSUER,
                    subject: SUBJECT,
                    assurance: 'orb',
                    linkedAt: LINKED_AT,
                },
            ]);

            assert.ok(output.includes(ISSUER));
            assert.match(output, /assurance: orb/);
            assert.ok(output.includes(moment(LINKED_AT).format()));
            assert.ok(!output.includes(SUBJECT));
        });

        it('reports when no identities are linked', function () {
            assert.equal(formatExternalIdentities([]), 'none');
        });
    });

    describe('commands', function () {
        let tmpDir;
        let root;
        let fixtureSequence = 0;

        before(async () => {
            tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'enigma_user_identity_'));
        });

        after(async () => {
            await fsp.rm(tmpDir, { recursive: true, force: true });
        });

        beforeEach(async () => {
            root = path.join(tmpDir, `fixture-${fixtureSequence++}`);
            for (const directory of ['db', 'logs', 'mods', path.join('db', 'mods')]) {
                await fsp.mkdir(path.join(root, directory), { recursive: true });
            }
            await fsp.writeFile(
                path.join(root, 'config.hjson'),
                JSON.stringify({
                    general: { boardName: 'External Identity Test' },
                    paths: {
                        db: path.join(root, 'db'),
                        logs: path.join(root, 'logs'),
                        mods: path.join(root, 'mods'),
                        modsDb: path.join(root, 'db', 'mods'),
                    },
                    loginServers: {
                        telnet: { enabled: false },
                        ssh: { enabled: false },
                    },
                    users: {
                        worldId: {
                            issuer: ISSUER,
                            verifiedGroup: 'humans',
                        },
                    },
                })
            );

            const initialized = oputil(root, ['user', 'list']);
            assert.equal(initialized.code, 0, initialized.out);

            withUserDb(root, db => {
                const userId = db
                    .prepare(`INSERT INTO user (user_name) VALUES (?);`)
                    .run('linked-user').lastInsertRowid;
                db.prepare(
                    `INSERT INTO user_external_identity
                        (issuer, subject, user_id, assurance, linked_at)
                    VALUES (?, ?, ?, ?, ?);`
                ).run(ISSUER, SUBJECT, userId, 'orb', LINKED_AT);
                db.prepare(
                    `INSERT INTO user_group_member (group_name, user_id)
                    VALUES ('humans', ?);`
                ).run(userId);
            });
        });

        it('shows linked identities in user info without exposing the subject', function () {
            const result = oputil(root, ['user', 'info', 'linked-user']);

            assert.equal(result.code, 0, result.out);
            assert.match(result.out, /Identities\s*:/);
            assert.ok(result.out.includes(ISSUER));
            assert.match(result.out, /assurance: orb/);
            assert.ok(result.out.includes(moment(LINKED_AT).format()));
            assert.ok(!result.out.includes(SUBJECT));
        });

        it('removes a linked identity and reports the issuer', function () {
            const result = oputil(root, [
                'user',
                'remove-identity',
                'linked-user',
                ISSUER,
            ]);

            assert.equal(result.code, 0, result.out);
            assert.ok(result.out.includes(ISSUER));
            assert.match(result.out, /removed for "linked-user"/);
            withUserDb(root, db => {
                const links = db.prepare(`SELECT * FROM user_external_identity;`).all();
                assert.deepEqual(links, []);
                const groups = db.prepare(`SELECT * FROM user_group_member;`).all();
                assert.deepEqual(groups, []);
            });
        });

        it('shows a login wallet, and removes it with the token', function () {
            const tokenIssuer = `eip155:1/erc721:0x${'c0'.repeat(20)}`;
            const wallet = `0x${'aA'.repeat(20)}`;
            withUserDb(root, db => {
                const { id } = db.prepare(`SELECT id FROM user;`).get();
                db.prepare(
                    `INSERT INTO user_property (user_id, prop_name, prop_value)
                    VALUES (?, 'token_login_wallet', ?);`
                ).run(id, wallet);
                db.prepare(
                    `INSERT INTO user_external_identity
                        (issuer, subject, user_id, assurance, linked_at)
                    VALUES (?, '18', ?, 'holder', ?);`
                ).run(tokenIssuer, id, LINKED_AT);
            });

            const info = oputil(root, ['user', 'info', 'linked-user']);
            assert.ok(info.out.includes(tokenIssuer), info.out);
            assert.ok(info.out.includes(`Login wallet : ${wallet}`), info.out);

            const remove = () =>
                oputil(root, ['user', 'remove-identity', 'linked-user', tokenIssuer]);
            const removed = remove();
            assert.equal(removed.code, 0, removed.out);
            withUserDb(root, db => {
                const links = db.prepare(`SELECT * FROM user_external_identity;`).all();
                assert.deepEqual(
                    links.map(l => l.issuer),
                    [ISSUER]
                );
                assert.deepEqual(
                    db
                        .prepare(
                            `SELECT * FROM user_property WHERE prop_name = 'token_login_wallet';`
                        )
                        .all(),
                    []
                );
            });
            assert.notEqual(remove().code, 0, 'nothing left to remove');
        });

        it('exits with an error when the account has no identity from the issuer', function () {
            const otherIssuer = 'https://other-issuer.example';
            const result = oputil(root, [
                'user',
                'remove-identity',
                'linked-user',
                otherIssuer,
            ]);

            assert.notEqual(result.code, 0, result.out);
            assert.match(result.out, /No identity from issuer/);
            assert.ok(result.out.includes(otherIssuer));
            withUserDb(root, db => {
                const links = db.prepare(`SELECT * FROM user_external_identity;`).all();
                assert.equal(links.length, 1);
                assert.equal(links[0].issuer, ISSUER);
            });
        });
    });
});
