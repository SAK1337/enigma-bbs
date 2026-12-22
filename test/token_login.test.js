'use strict';

const { strict: assert } = require('assert');
const { EventEmitter } = require('events');
const Database = require('better-sqlite3');
const http = require('http');

const configModule = require('../core/config');
const dbModule = require('../core/database');
const TokenLogin = require('../core/token_login');
const TokenTiers = require('../core/token_tiers');
const UserProps = require('../core/user_property');
const { ErrorCodes, ErrorReasons } = require('../core/enig_error');

const Contract = '0x' + 'c0'.repeat(20);
const Issuer = `eip155:1337/erc721:${Contract}`;
const Alice = '0x' + 'aA'.repeat(20);
const Bob = '0x' + 'bB'.repeat(20);

//  keccak256('levelOf(uint256)'): the tier view of the tests below
const LevelSelector = '6d5e3032';

describe('token login', () => {
    let node;
    let owners;
    let tiers;
    let nodeDown;
    let nodeUrl;
    let config;
    let previousConfig;
    let previousDb;
    let db;

    before(done => {
        node = http.createServer((req, resp) => {
            const chunks = [];
            req.on('data', c => chunks.push(c));
            req.on('end', () => {
                if (nodeDown) {
                    return resp.writeHead(503).end();
                }
                const answer = ({ id, method, params }) => {
                    if ('eth_chainId' === method) {
                        return { id, result: '0x539' };
                    }
                    const data = params[0].data;
                    const tokenId = BigInt('0x' + data.slice(10, 74));
                    if (data.startsWith(`0x${LevelSelector}`)) {
                        return undefined === tiers[tokenId]
                            ? { id, error: { code: 3, message: 'execution reverted' } }
                            : {
                                  id,
                                  result:
                                      '0x' +
                                      tiers[tokenId].toString(16).padStart(64, '0'),
                              };
                    }
                    const owner = owners[tokenId];
                    return owner
                        ? { id, result: '0x' + owner.slice(2).padStart(64, '0') }
                        : { id, error: { code: 3, message: 'execution reverted' } };
                };
                const body = JSON.parse(Buffer.concat(chunks));
                return resp.end(
                    JSON.stringify(Array.isArray(body) ? body.map(answer) : answer(body))
                );
            });
        });
        node.listen(0, '127.0.0.1', () => {
            nodeUrl = `http://127.0.0.1:${node.address().port}`;
            return done();
        });
    });

    after(() => {
        node.closeAllConnections();
        node.close();
    });

    beforeEach(() => {
        owners = {};
        tiers = {};
        nodeDown = false;
        config = {
            menus: { cls: false },
            general: { boardName: 'Test Board' },
            contentServers: {
                web: {
                    domain: 'bbs.example.com',
                    http: { enabled: false },
                    https: { enabled: true, port: 443 },
                },
            },
            users: {
                tokenLogin: {
                    enabled: true,
                    chainId: 1337,
                    contract: Contract.toUpperCase().replace('0X', '0x'),
                    rpcUrls: [nodeUrl],
                    delegateRegistry: '',
                    exemptGroups: ['sysops'],
                    recheckMinutes: 15,
                    rememberKeyDays: 90,
                },
            },
        };
        previousConfig = configModule._pushTestConfig(config);
        previousDb = dbModule.dbs.user;
        db = dbModule.dbs.user = new Database(':memory:');
        db.exec(`
            CREATE TABLE user (id INTEGER PRIMARY KEY, user_name VARCHAR NOT NULL);
            CREATE TABLE user_property (
                user_id INTEGER NOT NULL, prop_name VARCHAR NOT NULL, prop_value VARCHAR,
                UNIQUE(user_id, prop_name)
            );
            CREATE TABLE user_external_identity (
                issuer VARCHAR NOT NULL, subject VARCHAR NOT NULL,
                user_id INTEGER NOT NULL, assurance VARCHAR, linked_at DATETIME NOT NULL,
                UNIQUE(issuer, subject), UNIQUE(issuer, user_id)
            );
            CREATE TABLE user_wallet_ssh_key (
                user_id INTEGER NOT NULL, fingerprint VARCHAR NOT NULL,
                key_type VARCHAR NOT NULL, key_data VARCHAR NOT NULL,
                wallet VARCHAR NOT NULL, created_at DATETIME NOT NULL,
                expires_at DATETIME NOT NULL, last_used_at DATETIME,
                UNIQUE(user_id, fingerprint)
            );
        `);
    });

    afterEach(() => {
        dbModule.dbs.user = previousDb;
        db.close();
        configModule._popTestConfig(previousConfig);
    });

    const settings = () => config.users.tokenLogin;

    function makeClient(userId, extra = {}) {
        const client = new EventEmitter();
        Object.assign(client, {
            clientEnded: false,
            node: 1,
            written: '',
            endCount: 0,
            log: { info() {}, warn() {}, error() {}, debug() {} },
            term: { write: text => (client.written += text) },
            end() {
                ++client.endCount;
                client.clientEnded = true;
            },
            user: {
                userId,
                username: `user${userId}`,
                groups: ['users'],
                properties: {},
            },
            ...extra,
        });
        return client;
    }

    const verify = (client, tokenId) =>
        new Promise(resolve => TokenLogin.verifyHolding(client, tokenId, resolve));

    //  as a login does once everything else is done
    const link = async (client, tokenId) =>
        (await verify(client, tokenId)) || TokenLogin.commitHolding(client);

    function prove(client, wallet, purpose = 'login') {
        TokenLogin.beginProof(client, purpose, { name: 'mainMenu' });
        assert.ok(TokenLogin.walletProven(client, { signedBy: wallet, tokenId: null }));
    }

    describe('who has to show a token', () => {
        const user = (userId, ...groups) => ({ userId, groups });

        it('everyone but members of an exempt group', () => {
            assert.equal(TokenLogin.mustProve(user(2, 'users')), true);
            assert.equal(TokenLogin.mustProve(user(2)), true);
            assert.equal(TokenLogin.mustProve({ userId: 2 }), true);
            assert.equal(TokenLogin.mustProve(user(2, 'users', 'sysops')), false);
        });

        it('not the first account, as long as sysops are exempt', () => {
            assert.equal(TokenLogin.mustProve(user(1, 'users')), false);
            settings().exemptGroups = ['trusted'];
            assert.equal(TokenLogin.mustProve(user(1, 'users', 'sysops')), true);
            assert.equal(TokenLogin.mustProve(user(3, 'trusted')), false);
            for (const none of [[], undefined, null, 'sysops']) {
                settings().exemptGroups = none;
                assert.equal(TokenLogin.mustProve(user(1, 'sysops')), true, String(none));
            }
        });

        it('nobody when it is off, or not in the config at all', () => {
            settings().enabled = false;
            assert.equal(TokenLogin.mustProve(user(2)), false);
            assert.deepEqual(TokenLogin.stepsFor(user(2)), []);
            delete config.users.tokenLogin;
            assert.equal(TokenLogin.mustProve(user(2)), false);
        });

        it('everyone still, when it is on and not set up', () => {
            settings().contract = '';
            settings().rpcUrls = null;
            assert.equal(TokenLogin.mustProve(user(2)), true);
        });
    });

    describe('settings', () => {
        it('that work are no problem', () => {
            assert.equal(TokenLogin.getConfigProblem(), null);
        });

        const broken = {
            'no contract': () => (settings().contract = ''),
            'a contract that is no address': () => (settings().contract = '0x12'),
            'no chain': () => (settings().chainId = undefined),
            'a chain as text': () => (settings().chainId = '1'),
            'no node': () => (settings().rpcUrls = []),
            'a node over plain http': () => settings().rpcUrls.push('http://eth.example'),
            'a bad registry': () => (settings().delegateRegistry = 'delegate.xyz'),
            'no web server': () => (config.contentServers.web.https.enabled = false),
            'a web server without https': () =>
                Object.assign(config.contentServers.web, {
                    https: { enabled: false },
                    http: { enabled: true, port: 80 },
                }),
        };
        Object.entries(broken).forEach(([what, breakIt]) => {
            it(`${what}: is a problem, and no token is checked`, async () => {
                breakIt();
                assert.equal(typeof TokenLogin.getConfigProblem(), 'string');
                owners[1] = Alice;
                const client = makeClient(2);
                prove(client, Alice);
                assert.ok((await verify(client, '1')) instanceof Error);
                assert.equal(TokenLogin.getProof(client).holding, null);
            });
        });

        it('a reverse proxy with https will do', () => {
            Object.assign(config.contentServers.web, {
                https: { enabled: false },
                http: { enabled: true, port: 8080 },
                overrideUrlPrefix: 'https://bbs.example.com',
            });
            assert.equal(TokenLogin.getConfigProblem(), null);
        });
    });

    describe('the gate', () => {
        const pending = (...steps) => ({
            user: { pendingSteps: new Set(steps), authenticated: false },
        });

        it('is shut for every menu but the proof and the goodbyes', () => {
            for (const client of [
                pending('wallet', 'token'),
                pending('token'),
                pending('wallet', 'token', 'otp'),
            ]) {
                assert.equal(TokenLogin.isGated(client, 'mainMenu'), true);
                assert.equal(TokenLogin.isGated(client, 'loginTwoFactorAuthOTP'), true);
                assert.equal(TokenLogin.isGated(client, TokenLogin.ProofMenu), false);
                assert.equal(TokenLogin.isGated(client, 'logoff'), false);
            }
        });

        it('is open before a login, after it, and for OTP alone', () => {
            assert.equal(TokenLogin.isGated({ user: {} }, 'matrix'), false);
            assert.equal(TokenLogin.isGated({}, 'matrix'), false);
            assert.equal(TokenLogin.isGated(pending(), 'mainMenu'), false);
            assert.equal(TokenLogin.isGated(pending('otp'), 'mainMenu'), false);
        });
    });

    describe('linking', () => {
        it('links the account to the wallet and its token', async () => {
            owners[18] = Alice;
            const client = makeClient(2);
            prove(client, Alice);
            assert.equal(await link(client, '18'), null);
            assert.deepEqual(TokenLogin.getLink(2), { wallet: Alice, tokenId: '18' });
            assert.equal(client.user.properties[UserProps.TokenLoginWallet], Alice);
            assert.deepEqual(
                db.prepare('SELECT issuer, subject FROM user_external_identity').all(),
                [{ issuer: Issuer, subject: '18' }]
            );
        });

        it('needs a wallet proven on this connection, for this account', async () => {
            owners[18] = Alice;
            const client = makeClient(2);
            assert.ok(await link(client, '18'));
            prove(client, Alice);
            client.user = makeClient(3).user;
            assert.equal((await link(client, '18')).code, ErrorCodes.AccessDenied);
            assert.equal(TokenLogin.getLink(3).wallet, null);
        });

        it('forgets a proven wallet when another account logs in', () => {
            const client = makeClient(2);
            prove(client, Alice);
            assert.equal(TokenLogin.getProvenWallet(client), Alice);
            TokenLogin.beginProof(client, 'login', {});
            assert.equal(TokenLogin.getProvenWallet(client), Alice, 'the same account');
            client.user.userId = 3;
            assert.equal(TokenLogin.getProvenWallet(client), null);
            TokenLogin.beginProof(client, 'login', {});
            assert.equal(TokenLogin.getProvenWallet(client), null);
        });

        it('refuses a wallet without the token, and a token that is not there', async () => {
            owners[18] = Bob;
            const client = makeClient(2);
            prove(client, Alice);
            for (const id of ['18', '19']) {
                const err = await link(client, id);
                assert.equal(err.reasonCode, ErrorReasons.DoesNotExist);
            }
            assert.equal(TokenLogin.getLink(2).wallet, null);
        });

        it('a login never changes the wallet of an account', async () => {
            owners[18] = Alice;
            const first = makeClient(2);
            prove(first, Alice);
            await link(first, '18');

            owners[18] = Bob; //  sold
            const buyer = makeClient(2);
            prove(buyer, Bob);
            assert.equal((await link(buyer, '18')).code, ErrorCodes.AccessDenied);
            assert.equal(TokenLogin.getLink(2).wallet, Alice);
        });

        it('the settings do', async () => {
            owners[18] = Alice;
            owners[19] = Bob;
            const client = makeClient(2);
            prove(client, Alice);
            await link(client, '18');
            prove(client, Bob, 'change');
            assert.equal(await link(client, '19'), null);
            assert.deepEqual(TokenLogin.getLink(2), { wallet: Bob, tokenId: '19' });
        });

        it('a token has one account while its holder keeps it', async () => {
            owners[18] = Alice;
            const first = makeClient(2);
            prove(first, Alice);
            await link(first, '18');

            const second = makeClient(3);
            prove(second, Alice);
            assert.equal((await link(second, '18')).code, ErrorCodes.Duplicate);

            owners[18] = Bob;
            const buyer = makeClient(3);
            prove(buyer, Bob);
            assert.equal(await link(buyer, '18'), null);
            assert.deepEqual(TokenLogin.getLink(3), { wallet: Bob, tokenId: '18' });
            assert.deepEqual(TokenLogin.getLink(2), { wallet: Alice, tokenId: null });
        });

        it('a link is not taken over while the node cannot be asked', async () => {
            owners[18] = Alice;
            const first = makeClient(2);
            prove(first, Alice);
            await link(first, '18');
            nodeDown = true;
            const other = makeClient(3);
            prove(other, Bob);
            assert.ok(await link(other, '18'));
            assert.equal(TokenLogin.getLink(2).tokenId, '18');
        });

        it('changes nothing until the login is complete', async () => {
            owners[18] = Alice;
            const client = makeClient(2);
            prove(client, Alice);
            assert.equal(await verify(client, '18'), null);
            assert.deepEqual(TokenLogin.getLink(2), { wallet: null, tokenId: null });
            assert.equal(TokenLogin.commitHolding(client), null);
            assert.equal(TokenLogin.getLink(2).wallet, Alice);
            assert.ok(TokenLogin.commitHolding(client) instanceof Error, 'once');
        });

        it('does not take effect for another account, or much later', async () => {
            owners[18] = Alice;
            const verified = async () => {
                const client = makeClient(2);
                prove(client, Alice);
                await verify(client, '18');
                return client;
            };
            const other = await verified();
            other.user.userId = 3;
            assert.ok(TokenLogin.commitHolding(other) instanceof Error);
            const late = await verified();
            TokenLogin.getProof(late).holding.at -= 10 * 60 * 1000;
            assert.ok(TokenLogin.commitHolding(late) instanceof Error);
            [2, 3].forEach(id => assert.equal(TokenLogin.getLink(id).wallet, null));
        });

        it('the first of two logins that link an account wins', async () => {
            owners[18] = Alice;
            owners[19] = Bob;
            const [first, second] = [makeClient(2), makeClient(2)];
            prove(first, Alice);
            prove(second, Bob);
            await verify(first, '18');
            await verify(second, '19');
            assert.equal(TokenLogin.commitHolding(first), null);
            assert.ok(TokenLogin.commitHolding(second) instanceof Error);
            assert.deepEqual(TokenLogin.getLink(2), { wallet: Alice, tokenId: '18' });
        });

        it('a wallet a sysop clears is not brought back by a login under way', async () => {
            owners[18] = Alice;
            const first = makeClient(2);
            prove(first, Alice);
            await link(first, '18');

            const client = makeClient(2);
            prove(client, Alice);
            assert.equal(await verify(client, '18'), null);
            await new Promise(resolve => TokenLogin.clearLink(2, resolve));
            assert.match(TokenLogin.commitHolding(client).message, /was removed/);
            assert.deepEqual(TokenLogin.getLink(2), { wallet: null, tokenId: null });

            //  nor by going back to the proof screen, as after a one-time
            //  password: it has to sign again
            TokenLogin.beginProof(client, 'login', {});
            assert.equal(TokenLogin.getProvenWallet(client), null);
            assert.ok((await verify(client, '18')) instanceof Error);

            //  the next login links again
            const next = makeClient(2);
            prove(next, Bob);
            owners[18] = Bob;
            assert.equal(await link(next, '18'), null);
            assert.equal(TokenLogin.getLink(2).wallet, Bob);
        });

        it('one session at a time: the first login to complete has it', async () => {
            const {
                clientConnections,
                getConnectionByUserId,
            } = require('../core/client_connections');
            const visible = { isVisible: () => true, isAvailable: () => true };
            owners[18] = Alice;
            const [first, second] = [makeClient(2), makeClient(2)];
            [first, second].forEach(c => Object.assign(c.user, visible));
            const before = clientConnections.splice(0);
            clientConnections.push(first, second);
            try {
                for (const client of [first, second]) {
                    prove(client, Alice);
                    await verify(client, '18');
                }
                assert.equal(
                    getConnectionByUserId(2),
                    undefined,
                    'neither is the user yet'
                );
                assert.equal(TokenLogin.commitHolding(second), null);
                second.user.authenticated = true;
                assert.equal(getConnectionByUserId(2), second);
                assert.equal(
                    TokenLogin.commitHolding(first).reasonCode,
                    ErrorReasons.AlreadyLoggedIn
                );
            } finally {
                clientConnections.splice(0, 2, ...before);
            }
        });

        it('a leftover link goes to one account, not to two at once', async () => {
            owners[18] = Alice;
            const seller = makeClient(2);
            prove(seller, Alice);
            await link(seller, '18');
            owners[18] = Bob;
            const [first, second] = [makeClient(3), makeClient(4)];
            prove(first, Bob);
            prove(second, Bob);
            await Promise.all([verify(first, '18'), verify(second, '18')]);
            assert.equal(TokenLogin.commitHolding(first), null);
            assert.equal(TokenLogin.commitHolding(second).code, ErrorCodes.Duplicate);
            assert.equal(TokenLogin.getLink(3).tokenId, '18');
            assert.equal(TokenLogin.getLink(4).tokenId, null);
        });

        it('a sysop can clear it', done => {
            owners[18] = Alice;
            const client = makeClient(2);
            prove(client, Alice);
            link(client, '18').then(() =>
                TokenLogin.clearLink(2, (err, removed) => {
                    assert.ifError(err);
                    assert.equal(removed, true);
                    assert.deepEqual(TokenLogin.getLink(2), {
                        wallet: null,
                        tokenId: null,
                    });
                    return TokenLogin.clearLink(2, (err, again) => {
                        assert.equal(again, false);
                        return done(err);
                    });
                })
            );
        });
    });

    describe('an application for an account', () => {
        const begin = client =>
            new Promise(resolve => TokenLogin.beginApplication(client, resolve));

        beforeEach(() => db.exec(`INSERT INTO user VALUES (1, 'theop')`));

        async function applicant(wallet, tokenId) {
            const client = makeClient(0);
            prove(client, wallet, 'apply');
            assert.equal(await verify(client, tokenId), null);
            return client;
        }

        it('needs a token, except for the first account of a board', async () => {
            const client = makeClient(0);
            assert.equal(TokenLogin.needsApplicationProof(client), true);
            assert.ok(await begin(client));
            db.exec('DELETE FROM user');
            assert.equal(TokenLogin.needsApplicationProof(client), false);
            assert.equal(await begin(client), null);
            db.exec(`INSERT INTO user VALUES (1, 'theop')`);
            settings().enabled = false;
            assert.equal(TokenLogin.needsApplicationProof(client), false);
            assert.equal(await begin(client), null);
        });

        it('is linked once, and its login needs no second signature', async () => {
            owners[25] = Alice;
            const client = await applicant(Alice, '25');
            assert.equal(TokenLogin.needsApplicationProof(client), false);
            assert.equal(await begin(client), null);
            const newUser = { userId: 7, properties: {} };
            assert.equal(TokenLogin.endApplication(client, newUser), null);
            assert.deepEqual(TokenLogin.getLink(7), { wallet: Alice, tokenId: '25' });

            client.user.userId = 7;
            TokenLogin.beginProof(client, 'login', {});
            assert.equal(TokenLogin.getProvenWallet(client), Alice);

            //  a second account needs a second token
            const again = makeClient(0);
            prove(again, Alice, 'apply');
            assert.equal((await verify(again, '25')).code, ErrorCodes.Duplicate);
        });

        it('makes one account for a token shown on several connections', async () => {
            owners[25] = Alice;
            const [first, second, third] = [
                await applicant(Alice, '25'),
                await applicant(Alice, '25'),
                await applicant(Alice, '25'),
            ];
            const answers = await Promise.all([begin(first), begin(second)]);
            assert.equal(answers.filter(err => null === err).length, 1);
            const winner = null === answers[0] ? first : second;
            TokenLogin.endApplication(winner, { userId: 7, properties: {} });
            assert.equal((await begin(third)).code, ErrorCodes.Duplicate);
        });

        it('is refused when the token went while the form was filled in', async () => {
            owners[25] = Alice;
            const client = await applicant(Alice, '25');
            owners[25] = Bob;
            assert.ok(await begin(client));
        });

        it('can be sent in again when the account could not be made', async () => {
            owners[25] = Alice;
            const client = await applicant(Alice, '25');
            await begin(client);
            assert.equal(TokenLogin.endApplication(client, null), null);
            assert.equal(await begin(client), null);
            TokenLogin.endApplication(client, { userId: 7, properties: {} });
            assert.equal(TokenLogin.getLink(7).tokenId, '25');
        });

        it('does not keep a token for somebody who hung up', async () => {
            owners[25] = Alice;
            const client = await applicant(Alice, '25');
            await begin(client);
            client.end();
            assert.equal(await begin(await applicant(Alice, '25')), null);
        });

        it('does not go by a wallet proven for a login', async () => {
            const client = makeClient(5);
            prove(client, Alice);
            TokenLogin.beginProof(client, 'apply', {});
            assert.equal(TokenLogin.getProvenWallet(client), null);
        });
    });

    describe('an SSH key the wallet approves', () => {
        const WalletSshKey = require('../core/wallet_ssh_key');
        const key = { algo: 'ssh-ed25519', data: Buffer.from('a public key') };
        const keysOf = userId => WalletSshKey.list(userId).length;

        async function approve(client, wallet, tokenId, purpose = 'login') {
            TokenLogin.beginProof(client, purpose, {});
            TokenLogin.walletProven(client, { signedBy: wallet, rememberKey: key });
            assert.equal(await verify(client, tokenId), null);
        }

        it('is remembered once the login is complete, not before', async () => {
            owners[18] = Alice;
            const client = makeClient(2);
            await approve(client, Alice, '18');
            assert.equal(keysOf(2), 0);
            assert.equal(TokenLogin.commitHolding(client), null);
            assert.equal(keysOf(2), 1);
        });

        it('is named in what the wallet signs, and on the page', async () => {
            const client = makeClient(2);
            TokenLogin.beginProof(client, 'login', {});
            const text = rememberKey =>
                new Promise(resolve =>
                    TokenLogin.challenges.getMessage(
                        TokenLogin.startChallenge(client, { wallet: Alice, rememberKey })
                            .code,
                        Alice,
                        (err, message) => resolve(message)
                    )
                );
            const approval =
                `Also let the SSH key ${WalletSshKey.fingerprintOf(key)} log in to the ` +
                'account without this wallet, for 90 days.';
            assert.ok((await text(key)).includes(approval));
            assert.ok(!/SSH key/.test(await text(undefined)));
        });

        it('stands for the wallet at the next login, but not for the token', async () => {
            owners[18] = Alice;
            const first = makeClient(2);
            await approve(first, Alice, '18');
            TokenLogin.commitHolding(first);

            const client = makeClient(2);
            client.user.walletKey = {
                wallet: Alice,
                fingerprint: WalletSshKey.fingerprintOf(key),
            };
            TokenLogin.beginProof(client, 'login', {});
            assert.equal(TokenLogin.getProvenWallet(client), Alice);
            assert.equal(await verify(client, '18'), null);
            owners[18] = Bob;
            assert.ok(await verify(client, '18'));

            //  nor for changing the wallet, or applying
            TokenLogin.beginProof(client, 'change', {});
            assert.equal(TokenLogin.getProvenWallet(client), null);
            TokenLogin.beginProof(client, 'apply', {});
            assert.equal(TokenLogin.getProvenWallet(client), null);
        });

        it('does not complete a login once it is forgotten, or its wallet is', async () => {
            owners[18] = Alice;
            const forget = {
                key: () => WalletSshKey.forget(2),
                wallet: () => new Promise(resolve => TokenLogin.clearLink(2, resolve)),
            };
            for (const what of ['key', 'wallet']) {
                const first = makeClient(2);
                await approve(first, Alice, '18');
                assert.equal(TokenLogin.commitHolding(first), null);
                const client = makeClient(2);
                client.user.walletKey = {
                    wallet: Alice,
                    fingerprint: WalletSshKey.fingerprintOf(key),
                };
                TokenLogin.beginProof(client, 'login', {});
                assert.equal(await verify(client, '18'), null);
                await forget[what]();
                assert.ok(TokenLogin.commitHolding(client) instanceof Error, what);
                assert.equal(keysOf(2), 0);
            }
        });

        it('is forgotten with its wallet', async () => {
            owners[18] = Alice;
            owners[19] = Bob;
            const client = makeClient(2);
            await approve(client, Alice, '18');
            TokenLogin.commitHolding(client);
            TokenLogin.beginProof(client, 'change', {});
            TokenLogin.walletProven(client, { signedBy: Bob });
            await verify(client, '19');
            assert.equal(TokenLogin.commitHolding(client), null);
            assert.equal(keysOf(2), 0);

            await approve(client, Bob, '19');
            TokenLogin.commitHolding(client);
            assert.equal(keysOf(2), 1);
            await new Promise(resolve => TokenLogin.clearLink(2, resolve));
            assert.equal(keysOf(2), 0);
        });
    });

    describe('during a session', () => {
        async function inSession() {
            owners[18] = Alice;
            const client = makeClient(2);
            prove(client, Alice, 'change');
            assert.equal(await link(client, '18'), null);
            return client;
        }
        const recheck = async client => {
            TokenLogin.getProof(client).watch.recheck();
            await new Promise(resolve => setTimeout(resolve, 60));
        };

        it('a caller who keeps the token is left alone', async () => {
            const client = await inSession();
            await recheck(client);
            assert.equal(client.endCount, 0);
            client.emit('end');
        });

        it('a caller whose token is gone is told, and hung up on', async () => {
            const client = await inSession();
            owners[18] = Bob;
            await recheck(client);
            assert.equal(client.endCount, 1);
            assert.match(client.written, /Token #18 is not in your wallet any more/);
            await recheck(client);
            assert.equal(client.endCount, 1);
        });

        it('a node that does not answer ends no session', async () => {
            const client = await inSession();
            nodeDown = true;
            await recheck(client);
            assert.equal(client.endCount, 0);
            nodeDown = false;
            owners[18] = Bob;
            await recheck(client);
            assert.equal(client.endCount, 1, 'the next answer does');
        });

        it('the tier is worked out again at every check', async () => {
            settings().tiers = {
                function: 'levelOf(uint256)',
                firstTokenId: 17,
                lastTokenId: 20,
            };
            TokenTiers.clearCache();
            tiers[17] = 1;
            tiers[18] = 6;
            tiers[20] = 3;
            const client = await inSession();
            await recheck(client);
            assert.equal(TokenTiers.tierOf(client), 6);
            owners[20] = Alice; //  bought in the middle of a call
            await recheck(client);
            assert.equal(TokenTiers.tierOf(client), 3);
            owners[20] = Bob; //  and sold again
            await recheck(client);
            assert.equal(TokenTiers.tierOf(client), 6);
            nodeDown = true; //  no answer: the tier stays
            await recheck(client);
            assert.equal(TokenTiers.tierOf(client), 6);
            assert.equal(client.endCount, 0);
            client.emit('end');
        });

        it('the tier is worked out as soon as a token is linked', async () => {
            settings().tiers = {
                function: 'levelOf(uint256)',
                firstTokenId: 17,
                lastTokenId: 20,
            };
            TokenTiers.clearCache();
            tiers[18] = 4;
            tiers[19] = 1;
            const client = await inSession();
            await new Promise(resolve => setTimeout(resolve, 60));
            assert.equal(TokenTiers.tierOf(client), 4);
            owners[19] = Bob; //  another wallet, linked from the TOKEN menu
            prove(client, Bob, 'change');
            await link(client, '19');
            await new Promise(resolve => setTimeout(resolve, 60));
            assert.equal(TokenTiers.tierOf(client), 1);
            client.emit('end');
        });

        it('another token linked in the session is the one looked at', async () => {
            const client = await inSession();
            owners[19] = Bob;
            prove(client, Bob, 'change');
            await link(client, '19');
            owners[18] = Bob;
            await recheck(client);
            assert.equal(client.endCount, 0);
            client.emit('end');
        });
    });

    describe('the token before the password (proofFirst)', () => {
        const identify = (client, tokenId) =>
            new Promise(resolve =>
                TokenLogin.identify(client, tokenId, (err, account) =>
                    resolve(err || account)
                )
            );
        const loginForm = {
            form: {
                0: { submit: { '*': [{ value: {}, action: '@systemMethod:login' }] } },
            },
        };

        //  an account that logs in with |wallet| and |tokenId|
        async function account(userId, name, wallet, tokenId) {
            db.prepare('INSERT INTO user VALUES (?, ?)').run(userId, name);
            const client = makeClient(userId);
            prove(client, wallet);
            assert.equal(await link(client, tokenId), null);
        }

        //  somebody who has named no account, with |wallet| proven
        function caller(wallet) {
            const client = makeClient(0);
            prove(client, wallet, 'identify');
            return client;
        }

        beforeEach(() => {
            settings().proofFirst = true;
            db.exec(`INSERT INTO user VALUES (1, 'theop')`);
        });

        it('is off unless asked for, and off with token login', () => {
            assert.equal(TokenLogin.isProofFirst(), true);
            settings().proofFirst = false;
            assert.equal(TokenLogin.isProofFirst(), false);
            delete settings().proofFirst;
            assert.equal(TokenLogin.isProofFirst(), false);
            //  as for |enabled|: a typo is not "off"
            settings().proofFirst = 'ture';
            assert.equal(TokenLogin.isProofFirst(), true);
            settings().enabled = false;
            assert.equal(TokenLogin.isProofFirst(), false);
        });

        it('knows a login form by what it submits to, whatever it is called', () => {
            assert.equal(TokenLogin.isLoginForm(loginForm), true);
            assert.equal(
                TokenLogin.isLoginForm({ submit: [{ action: '@systemMethod:login' }] }),
                true
            );
            assert.equal(
                TokenLogin.isLoginForm({
                    form: {
                        0: { submit: { '*': [{ action: '@systemMethod:logoff' }] } },
                    },
                }),
                false
            );
            assert.equal(
                TokenLogin.isLoginForm({ desc: '@systemMethod:login', art: 'LOGIN' }),
                false
            );
            assert.equal(TokenLogin.isLoginForm({}), false);
            assert.equal(TokenLogin.isLoginForm(undefined), false);
        });

        it('sends a caller to show a token before a login form, and no other menu', async () => {
            owners[18] = Alice;
            await account(2, 'alice', Alice, '18');
            const client = makeClient(0);
            assert.equal(TokenLogin.needsIdentityProof(client, loginForm), true);
            assert.equal(TokenLogin.needsIdentityProof(client, { art: 'MATRIX' }), false);
            //  not somebody logged in, or half way: the gate has those
            assert.equal(TokenLogin.needsIdentityProof(makeClient(2), loginForm), false);

            prove(client, Alice, 'identify');
            assert.equal(TokenLogin.needsIdentityProof(client, loginForm), true);
            assert.equal((await identify(client, '18')).username, 'alice');
            assert.equal(TokenLogin.needsIdentityProof(client, loginForm), false);

            settings().proofFirst = false;
            assert.equal(TokenLogin.needsIdentityProof(makeClient(0), loginForm), false);
        });

        it('a password is looked at for the account the token led to, and no other', async () => {
            owners[18] = Alice;
            owners[19] = Bob;
            await account(2, 'alice', Alice, '18');
            await account(3, 'bob', Bob, '19');

            const client = makeClient(0);
            ['alice', 'bob', 'theop', 'nobody'].forEach(name =>
                assert.equal(TokenLogin.mayUsePassword(client, name), false)
            );
            prove(client, Alice, 'identify');
            assert.equal(TokenLogin.mayUsePassword(client, 'alice'), false);

            assert.deepEqual(await identify(client, '18'), {
                userId: 2,
                username: 'alice',
                tokenId: '18',
            });
            assert.deepEqual(TokenLogin.getIdentified(client), {
                userId: 2,
                username: 'alice',
                tokenId: '18',
            });
            assert.equal(TokenLogin.mayUsePassword(client, 'alice'), true);
            assert.equal(TokenLogin.mayUsePassword(client, 'ALICE'), true);
            ['bob', 'theop', 'nobody', '', undefined].forEach(name =>
                assert.equal(TokenLogin.mayUsePassword(client, name), false)
            );
            //  on that connection only
            assert.equal(TokenLogin.mayUsePassword(makeClient(0), 'alice'), false);

            settings().proofFirst = false;
            assert.equal(TokenLogin.mayUsePassword(makeClient(0), 'bob'), true);
        });

        it('needs a wallet proven for this, on this connection', async () => {
            owners[18] = Alice;
            await account(2, 'alice', Alice, '18');
            assert.ok((await identify(makeClient(0), '18')) instanceof Error);
            //  not one proven for something else
            const applicant = makeClient(0);
            prove(applicant, Alice, 'apply');
            assert.ok((await identify(applicant, '18')) instanceof Error);
            assert.equal(TokenLogin.getIdentified(applicant), null);
        });

        it('refuses a wallet without the token, and says so apart from a node that is down', async () => {
            owners[17] = Alice;
            owners[18] = Bob;
            await account(2, 'alice', Alice, '17');
            const client = caller(Alice);
            const notHeld = await identify(client, '18');
            assert.equal(notHeld.reasonCode, ErrorReasons.DoesNotExist);
            assert.equal(TokenLogin.getIdentified(client), null);
            assert.equal(TokenLogin.mayUsePassword(client, 'alice'), false);

            nodeDown = true;
            const down = await identify(client, '18');
            assert.ok(down instanceof Error);
            assert.notEqual(down.reasonCode, ErrorReasons.DoesNotExist);
            assert.equal(TokenLogin.getIdentified(client), null);
        });

        it('the wallet says whose account it is, also with another of its tokens', async () => {
            owners[18] = Alice;
            owners[30] = Alice;
            await account(2, 'alice', Alice, '18');
            const client = caller(Alice);
            assert.equal((await identify(client, '30')).userId, 2);
            assert.equal(TokenLogin.getIdentified(client).tokenId, '30');
        });

        it('a token sold leads its buyer to no account, and not to the seller’s', async () => {
            owners[18] = Alice;
            await account(2, 'alice', Alice, '18');
            owners[18] = Bob;

            const buyer = caller(Bob);
            assert.equal(await identify(buyer, '18'), null);
            assert.equal(TokenLogin.getIdentified(buyer), null);
            assert.equal(TokenLogin.mayUsePassword(buyer, 'alice'), false);

            //  what the buyer proved counts for an application
            TokenLogin.beginProof(buyer, 'apply', {});
            assert.equal(TokenLogin.getProvenWallet(buyer), Bob);
            assert.equal(await verify(buyer, '18'), null);

            //  and the seller's wallet gets nowhere with it
            const seller = caller(Alice);
            assert.equal(
                (await identify(seller, '18')).reasonCode,
                ErrorReasons.DoesNotExist
            );
        });

        it('the login that follows needs no second signature; another account’s does', async () => {
            owners[18] = Alice;
            owners[19] = Bob;
            await account(2, 'alice', Alice, '18');
            await account(3, 'bob', Bob, '19');

            const client = caller(Alice);
            await identify(client, '18');
            client.user.userId = 2;
            TokenLogin.beginProof(client, 'login', {});
            assert.equal(TokenLogin.getProvenWallet(client), Alice);
            assert.equal(await link(client, '18'), null);

            const other = caller(Alice);
            await identify(other, '18');
            other.user.userId = 3;
            TokenLogin.beginProof(other, 'login', {});
            assert.equal(TokenLogin.getProvenWallet(other), null);
        });

        it('the login that follows is one made with the wallet, and only that one', async () => {
            owners[18] = Alice;
            await account(2, 'alice', Alice, '18');

            const client = caller(Alice);
            await identify(client, '18');
            assert.equal(TokenLogin.signedBeforeLogin(client), false, 'no login yet');
            client.user.userId = 2;
            TokenLogin.beginProof(client, 'login', {});
            assert.equal(TokenLogin.signedBeforeLogin(client), true);

            //  not a login whose wallet was never asked to sign on the connection
            const plain = makeClient(2);
            TokenLogin.beginProof(plain, 'login', {});
            assert.equal(TokenLogin.signedBeforeLogin(plain), false);
            prove(plain, Alice);
            assert.equal(TokenLogin.signedBeforeLogin(plain), false);

            //  nor the login after an application, which says nothing today
            owners[19] = Bob;
            const applicant = makeClient(0);
            prove(applicant, Bob, 'apply');
            applicant.user.userId = 0;
            TokenLogin.beginProof(applicant, 'login', {});
            assert.equal(TokenLogin.signedBeforeLogin(applicant), false);
        });

        it('a token shown does not count for an application once it led to an account', async () => {
            owners[18] = Alice;
            await account(2, 'alice', Alice, '18');
            const client = caller(Alice);
            await identify(client, '18');
            TokenLogin.beginProof(client, 'apply', {});
            assert.equal(TokenLogin.getProvenWallet(client), null);
        });

        it('does not last longer than the wallet proof', async () => {
            owners[18] = Alice;
            await account(2, 'alice', Alice, '18');
            const client = caller(Alice);
            await identify(client, '18');
            TokenLogin.getProof(client).provenAt -= 31 * 60 * 1000;
            assert.equal(TokenLogin.getIdentified(client), null);
            assert.equal(TokenLogin.mayUsePassword(client, 'alice'), false);
            assert.equal(TokenLogin.needsIdentityProof(client, loginForm), true);
            client.user.userId = 2;
            TokenLogin.beginProof(client, 'login', {});
            assert.equal(TokenLogin.getProvenWallet(client), null);
        });

        it('a wallet with two accounts: the token says which, or nothing does', async () => {
            owners[18] = Alice;
            owners[19] = Alice;
            owners[30] = Alice;
            await account(2, 'alice', Alice, '18');
            await account(3, 'alias', Alice, '19');
            assert.equal((await identify(caller(Alice), '19')).username, 'alias');
            assert.equal((await identify(caller(Alice), '18')).username, 'alice');
            const neither = await identify(caller(Alice), '30');
            assert.ok(neither instanceof Error);
            assert.match(neither.message, /more than one account/);
        });

        it('the wallet that signs may be any that holds the token, though it has an account', async () => {
            owners[18] = Alice;
            await account(2, 'alice', Alice, '18');
            const client = makeClient(0);
            TokenLogin.beginProof(client, 'identify', {});
            const challenge = TokenLogin.startChallenge(client, {
                wallet: null,
                tokenId: '18',
            });
            assert.equal(challenge.purpose, 'identify');
            const check = address =>
                new Promise(resolve => challenge.checkWallet(address, resolve));
            assert.equal(await check(Alice), null);
            assert.ok((await check(Bob)) instanceof Error);

            const text = await new Promise(resolve =>
                TokenLogin.challenges.getMessage(challenge.code, Alice, (err, message) =>
                    resolve(message)
                )
            );
            assert.match(text, /Show token 18 to Test Board, node 1, to log in/);
        });

        it('knows the wallet on file for a token, for a connection anyone can change', async () => {
            owners[18] = Alice;
            await account(2, 'alice', Alice, '18');
            assert.equal(TokenLogin.walletOnFileFor('18'), Alice);
            assert.equal(TokenLogin.walletOnFileFor('19'), null);
        });

        it('an account made on the connection may log in there with its password', () => {
            const client = makeClient(0);
            TokenLogin.noteApplication(client, { userId: 9, username: 'Newcomer' });
            assert.equal(TokenLogin.mayUsePassword(client, 'newcomer'), true);
            assert.equal(TokenLogin.mayUsePassword(client, 'theop'), false);
            assert.equal(TokenLogin.mayUsePassword(makeClient(0), 'newcomer'), false);
            //  giving up on a proof does not take that away
            TokenLogin.beginProof(client, 'identify', {});
            TokenLogin.endProof(client);
            assert.equal(TokenLogin.mayUsePassword(client, 'newcomer'), true);
        });
    });

    it('reads token numbers, and nothing else as one', () => {
        assert.equal(TokenLogin.parseTokenId(' #018 '), '18');
        assert.equal(TokenLogin.parseTokenId('0'), '0');
        assert.equal(TokenLogin.parseTokenId((2n ** 256n - 1n).toString()).length, 78);
        [2n ** 256n, '', '-1', '1.5', '0x12', '1e3', 'eighteen', '9'.repeat(79)].forEach(
            text => assert.equal(TokenLogin.parseTokenId(text), null, String(text))
        );
    });

    it('knows its own links from other identities', () => {
        assert.equal(TokenLogin.getIssuer(), Issuer);
        assert.ok(TokenLogin.isTokenIssuer(Issuer));
        ['https://auth.world.org', 'eip155:1', `${Issuer}/18`].forEach(i =>
            assert.ok(!TokenLogin.isTokenIssuer(i))
        );
    });

    describe('the page', () => {
        const Web = require('../core/token_login_web');

        function request(handler, { url, method = 'GET', headers = {}, body }) {
            return new Promise(resolve => {
                const req = new EventEmitter();
                Object.assign(req, { url, method, headers, socket: {} });
                const resp = {
                    writeHead(status, h) {
                        Object.assign(resp, { status, headers: h });
                    },
                    end(data) {
                        resolve({
                            status: resp.status,
                            headers: resp.headers,
                            body: `${data}`,
                        });
                    },
                    once() {},
                    on() {},
                    setHeader() {},
                };
                handler(
                    {
                        checkRateLimit: () => true,
                        getClientAddress: () => '192.0.2.1',
                        fileNotFound: () => resolve({ status: 404 }),
                        internalServerError: (r, err) => resolve({ status: 500, err }),
                    },
                    req,
                    resp
                );
                if (undefined !== body) {
                    req.emit('data', Buffer.from(body));
                    req.emit('end');
                }
            });
        }

        function challengeFor(username) {
            config.users.tokenLogin.pageTemplate = require('path').join(
                __dirname,
                '../www/token_login.template.html'
            );
            const client = makeClient(2);
            client.user.username = username;
            TokenLogin.beginProof(client, 'login', {});
            return TokenLogin.startChallenge(client, { wallet: Alice, tokenId: '18' });
        }

        it('shows what is signed for, with names as text', async () => {
            config.general.boardName = '<script>alert(1)</script>';
            const { code } = challengeFor(`"><img src=x onerror='1'>%NONCE%`);
            const page = await request(Web.handlePage, { url: `/_enig/token/${code}` });
            assert.equal(page.status, 200);
            assert.ok(!page.body.includes('<script>alert'));
            assert.ok(!page.body.includes('<img'));
            assert.ok(page.body.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
            assert.ok(page.body.includes('%NONCE%'), 'a name is not filled in again');
            assert.ok(page.body.includes(`${code.slice(0, 5)}-${code.slice(5)}`));
            assert.ok(
                page.body.includes(
                    `https://link.metamask.io/dapp/bbs.example.com/_enig/token/${code.slice(0, 5)}`
                )
            );
        });

        it('runs no script but its own, in no frame', async () => {
            const { code } = challengeFor('phreak');
            const page = await request(Web.handlePage, { url: `/_enig/token/${code}` });
            const csp = page.headers['Content-Security-Policy'];
            const nonce = csp.match(/script-src 'nonce-([^']+)'/)[1];
            assert.match(csp, /default-src 'none'/);
            assert.match(csp, /frame-ancestors 'none'/);
            assert.ok(!/unsafe/.test(csp));
            const scripts = page.body.match(/<script[^>]*>/gi);
            assert.deepEqual(scripts, [`<script nonce="${nonce}">`]);
            assert.ok(!/\son[a-z]+=/i.test(page.body), 'no inline handlers');
            assert.doesNotMatch(page.body, /%[A-Z_]+%/, 'everything is filled in');
            assert.equal(page.headers['Cache-Control'], 'no-store');
            const again = await request(Web.handlePage, { url: `/_enig/token/${code}` });
            assert.notEqual(again.headers['Content-Security-Policy'], csp);
        });

        it('is not there without a live code', async () => {
            const url = '/_enig/token/0000000000';
            assert.equal((await request(Web.handlePage, { url })).status, 404);
            const post = {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
            };
            const answer = await request(Web.handleMessage, {
                ...post,
                url: `${url}/message`,
                body: JSON.stringify({ address: Alice }),
            });
            assert.equal(answer.status, 404);
        });

        it('has a limit for made up codes, and another for each good one', async () => {
            const { code } = challengeFor('phreak');
            const limited = [];
            const server = {
                checkRateLimit: (req, resp, key) => limited.push(key) && false,
                fileNotFound: () => assert.fail('over the limit'),
            };
            const get = c =>
                new Promise(resolve =>
                    Web.handlePage(
                        server,
                        { url: `/_enig/token/${c}`, headers: {} },
                        { writeHead: resolve, end() {} }
                    )
                );
            Web.handlePage(server, { url: '/_enig/token/0000000000', headers: {} }, {});
            assert.deepEqual(limited, ['token:page']);
            assert.equal(await get(code), 200);
            assert.equal(limited.length, 1, 'a good code is not charged to the address');

            for (let i = 0; i < 200; ++i) {
                TokenLogin.challenges.visit(code);
            }
            assert.equal(
                TokenLogin.challenges.get(code),
                null,
                'nor is it good for ever'
            );
        });

        it('takes JSON from itself only', async () => {
            const { code } = challengeFor('phreak');
            const url = `/_enig/token/${code}/message`;
            const body = JSON.stringify({ address: Alice });
            const send = (headers, b = body) =>
                request(Web.handleMessage, { url, method: 'POST', headers, body: b });
            const json = { 'content-type': 'application/json' };
            assert.equal((await send({ 'content-type': 'text/plain' })).status, 403);
            assert.equal((await send({})).status, 403);
            assert.equal(
                (await send({ ...json, origin: 'https://evil.example' })).status,
                403
            );
            assert.equal((await send({ ...json, origin: 'null' })).status, 403);
            for (const junk of ['', '[]', 'null', '{', '"x"']) {
                assert.equal((await send(json, junk)).status, 400, junk);
            }
            const good = await send({ ...json, origin: 'https://bbs.example.com' });
            assert.equal(good.status, 200);
            assert.match(JSON.parse(good.body).message, /^bbs\.example\.com wants you/);
        });
    });
});
