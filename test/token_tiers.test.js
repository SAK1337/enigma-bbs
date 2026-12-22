'use strict';

const { strict: assert } = require('assert');

const configModule = require('../core/config');
const { EthRpc, Selectors } = require('../core/eth_rpc');
const TokenTiers = require('../core/token_tiers');
const acsParser = require('../core/acs_parser');

const Contract = '0x' + 'c0'.repeat(20);
const Other = '0x' + 'c1'.repeat(20);
const Registry = '0x' + 'de'.repeat(20);
const Alice = '0x' + 'aa'.repeat(20);
const Bob = '0x' + 'bb'.repeat(20);
const Vault = '0x' + 'ee'.repeat(20);
const Zero = '0'.repeat(64);

const word = hex => hex.replace('0x', '').toLowerCase().padStart(64, '0');
const num = n => word(BigInt(n).toString(16));
const LevelOf = 'levelOf(uint256)';
const LevelSelector = '6d5e3032'; //  keccak256('levelOf(uint256)')

//
//  A chain with one collection: |owners| and |tiers| by token ID (a tier of
//  'revert' has none yet), and the delegations each wallet was given.
//
function chain({ owners = {}, tiers = {}, delegations = {} }) {
    const counts = { tier: 0, owner: 0, batches: 0 };
    const answer = (to, data) => {
        const sel = data.slice(2, 10);
        const arg = data.slice(10);
        if (to === Registry && sel === Selectors.getIncomingDelegations) {
            const list = delegations[`0x${arg.slice(24)}`] || [];
            return (
                '0x' +
                num(32) +
                num(list.length) +
                list
                    .map(
                        d =>
                            num(d.type) +
                            word(`0x${arg.slice(24)}`) +
                            word(d.from) +
                            (d.rights || Zero) +
                            word(d.contract || Contract) +
                            num(d.tokenId || 0) +
                            num(0)
                    )
                    .join('')
            );
        }
        if (to !== Contract) {
            return '0x';
        }
        const id = Number(BigInt('0x' + arg));
        if (sel === Selectors.ownerOf) {
            ++counts.owner;
            return owners[id]
                ? '0x' + word(owners[id])
                : { error: { code: 3, message: 'execution reverted' } };
        }
        if (sel === LevelSelector) {
            ++counts.tier;
            const t = tiers[id];
            return undefined === t || 'revert' === t
                ? { error: { code: 3, message: 'execution reverted' } }
                : '0x' + num(t);
        }
        return { error: { code: -32000, message: 'unknown' } };
    };
    const node = {
        counts,
        post(url, body, timeoutMs, cb) {
            const one = b => {
                if ('eth_chainId' === b.method) {
                    return { id: b.id, result: '0x1' };
                }
                const a = answer(b.params[0].to, b.params[0].data);
                return a.error ? { id: b.id, error: a.error } : { id: b.id, result: a };
            };
            if (Array.isArray(body)) {
                ++counts.batches;
            }
            const response = Array.isArray(body) ? body.map(one).reverse() : one(body);
            setImmediate(() => cb(null, response));
        },
    };
    return node;
}

const rpcFor = (node, urls = ['a']) =>
    new EthRpc({ urls, chainId: 1, delegateRegistry: Registry, post: node.post });

const lowest = (rpc, wallet) =>
    new Promise((resolve, reject) =>
        TokenTiers.lowestTier({ rpc, contract: Contract, wallet }, (err, tier) =>
            err ? reject(err) : resolve(tier)
        )
    );

describe('Token tiers', () => {
    let previousConfig;
    const tiersConfig = (
        tiers = { function: LevelOf, firstTokenId: 1, lastTokenId: 8 }
    ) => {
        configModule._popTestConfig(previousConfig);
        previousConfig = configModule._pushTestConfig({
            users: { tokenLogin: { enabled: true, contract: Contract, tiers } },
        });
    };

    beforeEach(() => {
        previousConfig = configModule._pushTestConfig({
            users: {
                tokenLogin: {
                    enabled: true,
                    contract: Contract,
                    tiers: { function: LevelOf, firstTokenId: 1, lastTokenId: 8 },
                },
            },
        });
        TokenTiers.clearCache();
    });
    afterEach(() => configModule._popTestConfig(previousConfig));

    it('is the lowest tier among the tokens the wallet holds', async () => {
        const node = chain({
            owners: { 1: Bob, 2: Alice, 5: Alice, 7: Alice },
            tiers: { 1: 0, 2: 5, 5: 2, 7: 7 },
        });
        assert.equal(await lowest(rpcFor(node), Alice), 2);
        assert.equal(
            await lowest(rpcFor(node), Alice.toUpperCase().replace('0X', '0x')),
            2
        );
        assert.equal(await lowest(rpcFor(node), Bob), 0);
    });

    it('is none for a wallet that holds no token', async () => {
        const node = chain({ owners: { 1: Bob }, tiers: { 1: 0 } });
        assert.equal(await lowest(rpcFor(node), Alice), null);
    });

    it('is none until the view answers, and is then read once', async () => {
        const state = { owners: { 3: Alice }, tiers: { 3: 'revert' } };
        const node = chain(state);
        assert.equal(await lowest(rpcFor(node), Alice), null);
        assert.equal(await lowest(rpcFor(node), Alice), null);
        assert.equal(node.counts.tier, 2); //  a token with no tier is asked again

        state.tiers[3] = 4; //  the reveal
        assert.equal(await lowest(rpcFor(node), Alice), 4);
        assert.equal(await lowest(rpcFor(node), Alice), 4);
        assert.equal(node.counts.tier, 3); //  and once it has one, never again
    });

    it('counts tokens delegated to the wallet in full', async () => {
        const node = chain({
            owners: { 1: Vault, 2: Vault, 3: Bob, 4: Bob, 6: Alice },
            tiers: { 1: 1, 2: 3, 3: 0, 4: 2, 6: 6 },
            delegations: {
                [Alice]: [
                    { type: 3, from: Bob, tokenId: 4 }, //  token 4 only
                    { type: 3, from: Bob, tokenId: 3, contract: Other }, //  another collection
                    { type: 1, from: '0x' + '99'.repeat(20) }, //  holds nothing
                ],
            },
        });
        assert.equal(await lowest(rpcFor(node), Alice), 2);

        const vault = chain({
            owners: { 1: Vault, 6: Alice },
            tiers: { 1: 1, 6: 6 },
            delegations: { [Alice]: [{ type: 2, from: Vault }] }, //  the whole contract
        });
        TokenTiers.clearCache();
        assert.equal(await lowest(rpcFor(vault), Alice), 1);

        const all = chain({
            owners: { 1: Vault },
            tiers: { 1: 1 },
            delegations: { [Alice]: [{ type: 1, from: Vault }] }, //  everything
        });
        TokenTiers.clearCache();
        assert.equal(await lowest(rpcFor(all), Alice), 1);
    });

    it('does not count a delegation of some rights only, or of another contract', async () => {
        const node = chain({
            owners: { 1: Vault, 2: Bob },
            tiers: { 1: 0, 2: 0 },
            delegations: {
                [Alice]: [
                    { type: 1, from: Vault, rights: word('6c6f67696e') },
                    { type: 2, from: Bob, contract: Other },
                ],
            },
        });
        assert.equal(await lowest(rpcFor(node), Alice), null);
    });

    it('asks in batches of at most 100 calls', async () => {
        tiersConfig({ function: LevelOf, firstTokenId: 1, lastTokenId: 250 });
        const owners = { 250: Alice };
        const node = chain({ owners, tiers: { 250: 3 } });
        assert.equal(await lowest(rpcFor(node), Alice), 3);
        assert.equal(node.counts.owner, 250);
        assert.equal(node.counts.batches, 3 + 1); //  owners in 3, the one tier in 1
    });

    it('needs two nodes to agree on the owners', async () => {
        const good = chain({ owners: { 1: Alice }, tiers: { 1: 1 } });
        const liar = chain({ owners: { 1: Bob }, tiers: { 1: 1 } });
        const post = (url, ...rest) => (url === 'b' ? liar : good).post(url, ...rest);
        const two = new EthRpc({
            urls: ['a', 'b'],
            chainId: 1,
            delegateRegistry: Registry,
            post,
        });
        await assert.rejects(lowest(two, Alice), /disagree/);

        const three = new EthRpc({
            urls: ['a', 'b', 'c'],
            chainId: 1,
            delegateRegistry: Registry,
            post,
        });
        assert.equal(await lowest(three, Alice), 1);
    });

    it('fails, rather than say none, when a node answers no batch', async () => {
        const node = chain({ owners: { 1: Alice }, tiers: { 1: 1 } });
        const post = (url, body, ms, cb) =>
            Array.isArray(body)
                ? setImmediate(() =>
                      cb(null, { error: { code: -32600, message: 'no batches' } })
                  )
                : node.post(url, body, ms, cb);
        const rpc = new EthRpc({
            urls: ['a'],
            chainId: 1,
            delegateRegistry: Registry,
            post,
        });
        await assert.rejects(lowest(rpc, Alice), /no batch/);
    });

    it('refuses a wallet with too many delegations', async () => {
        const many = Array.from({ length: 101 }, () => ({ type: 1, from: Vault }));
        const node = chain({
            owners: { 1: Alice },
            tiers: { 1: 1 },
            delegations: { [Alice]: many },
        });
        await assert.rejects(lowest(rpcFor(node), Alice), /Too many delegations/);
    });

    describe('with a session', () => {
        const refresh = (client, rpc, wallet) =>
            new Promise(resolve =>
                TokenTiers.refresh(
                    client,
                    { rpc, contract: Contract, wallet },
                    (err, tier) => resolve({ err, tier })
                )
            );

        it('keeps the tier with the session, and the last one on an error', async () => {
            const client = {};
            const state = { owners: { 2: Alice }, tiers: { 2: 3 } };
            const node = chain(state);
            assert.equal(TokenTiers.tierOf(client), null);
            assert.equal((await refresh(client, rpcFor(node), Alice)).tier, 3);
            assert.equal(TokenTiers.tierOf(client), 3);

            const down = new EthRpc({
                urls: ['a'],
                chainId: 1,
                delegateRegistry: Registry,
                post: (url, body, ms, cb) => setImmediate(() => cb(new Error('down'))),
            });
            const failed = await refresh(client, down, Alice);
            assert.ok(failed.err);
            assert.equal(TokenTiers.tierOf(client), 3);
            //  ...but not for another wallet
            await refresh(client, down, Bob);
            assert.equal(TokenTiers.tierOf(client), null);
        });

        it('drops the tier once the token is sold', async () => {
            const client = {};
            const state = { owners: { 2: Alice, 3: Alice }, tiers: { 2: 1, 3: 6 } };
            const node = chain(state);
            await refresh(client, rpcFor(node), Alice);
            assert.equal(TokenTiers.tierOf(client), 1);
            state.owners[2] = Bob;
            await refresh(client, rpcFor(node), Alice);
            assert.equal(TokenTiers.tierOf(client), 6);
        });

        it('passes TK[n] for a tier of n or lower', async () => {
            const client = { log: { warn() {} } };
            const parse = (acs, c = client) =>
                acsParser.parse(acs, { subject: { client: c, user: { groups: [] } } });

            assert.equal(parse('TK7'), false); //  no tier yet
            const node = chain({ owners: { 4: Alice }, tiers: { 4: 2 } });
            await refresh(client, rpcFor(node), Alice);
            assert.equal(parse('TK1'), false);
            assert.equal(parse('TK2'), true);
            assert.equal(parse('TK1 | GM[sysops]'), false);
            assert.equal(parse('TK7'), true);
            assert.equal(parse('!TK1'), true);
            assert.equal(parse('TK2', null), false); //  no session: NNTP, REST
        });

        it('gives no tier when tiers are not set up', async () => {
            configModule._popTestConfig(previousConfig);
            previousConfig = configModule._pushTestConfig({
                users: { tokenLogin: { enabled: true, contract: Contract } },
            });
            const client = {};
            const node = chain({ owners: { 4: Alice }, tiers: { 4: 2 } });
            assert.equal((await refresh(client, rpcFor(node), Alice)).tier, null);
            assert.equal(TokenTiers.tierOf(client), null);
        });
    });

    describe('settings', () => {
        const problem = tiers => {
            tiersConfig(tiers);
            return TokenTiers.getConfigProblem();
        };

        it('are fine when set right, or not at all', () => {
            assert.equal(
                problem({ function: LevelOf, firstTokenId: 1, lastTokenId: 8 }),
                null
            );
            assert.equal(
                problem({
                    function: 'rankOf(uint256)',
                    firstTokenId: 0,
                    lastTokenId: 0,
                }),
                null
            );
            assert.equal(problem(null), null); //  not set
            assert.equal(TokenTiers.isEnabled(), false);
        });

        it('name what is wrong', () => {
            for (const tiers of [
                { function: 'levelOf', firstTokenId: 1, lastTokenId: 8 },
                { function: 'levelOf(uint8)', firstTokenId: 1, lastTokenId: 8 },
                { function: 'a(uint256);b(uint256)', firstTokenId: 1, lastTokenId: 8 },
                { function: LevelOf, firstTokenId: 9, lastTokenId: 8 },
                { function: LevelOf, firstTokenId: -1, lastTokenId: 8 },
                { function: LevelOf, lastTokenId: 8 },
                { function: LevelOf, firstTokenId: 1, lastTokenId: 1.5 },
                { function: LevelOf, firstTokenId: 1, lastTokenId: 10001 },
            ]) {
                assert.ok(problem(tiers), JSON.stringify(tiers));
            }
        });
    });
});
