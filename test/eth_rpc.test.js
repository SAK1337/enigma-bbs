'use strict';

const { strict: assert } = require('assert');
const http = require('http');

const { EthRpc, isAllowedRpcUrl, Selectors } = require('../core/eth_rpc');

const Contract = '0x' + 'c0'.repeat(20);
const Registry = '0x' + 'de'.repeat(20);
const Alice = '0x' + 'aa'.repeat(20);
const Bob = '0x' + 'bb'.repeat(20);
const word = hex => '0x' + hex.replace('0x', '').padStart(64, '0');

describe('Ethereum node client', () => {
    //  nodes: url -> { chainId, call(to, data) } giving a result, { error },
    //  or an Error for no answer at all
    function make(nodes, options = {}) {
        const calls = [];
        const rpc = new EthRpc({
            urls: Object.keys(nodes),
            chainId: 1,
            delegateRegistry: Registry,
            post(url, body, timeoutMs, cb) {
                calls.push({ url, method: body.method, params: body.params });
                const node = nodes[url];
                const answer =
                    'eth_chainId' === body.method
                        ? node.chainId || '0x1'
                        : node.call(body.params[0].to, body.params[0].data);
                setImmediate(() => {
                    if (answer instanceof Error) {
                        return cb(answer);
                    }
                    return cb(null, answer.error ? answer : { result: answer });
                });
            },
            ...options,
        });
        rpc.calls = calls;
        return rpc;
    }

    const call = (rpc, method, ...args) =>
        new Promise((resolve, reject) =>
            rpc[method](...args, (err, result) => (err ? reject(err) : resolve(result)))
        );

    const owned = owner => ({ call: () => word(owner) });

    it('asks for the owner of a token at the latest block', async () => {
        const rpc = make({ a: owned(Alice) });
        assert.equal(await call(rpc, 'ownerOf', Contract, '18'), Alice);
        const { params } = rpc.calls.find(c => 'eth_call' === c.method);
        assert.deepEqual(params, [
            { to: Contract, data: '0x6352211e' + '12'.padStart(64, '0') },
            'latest',
        ]);
    });

    it('has no owner for a token that is not there', async () => {
        for (const error of [
            { code: 3, message: 'execution reverted' },
            { code: -32000, message: 'VM Exception: revert' },
        ]) {
            const rpc = make({ a: { call: () => ({ error }) } });
            assert.equal(await call(rpc, 'ownerOf', Contract, '1'), null);
            assert.equal(await call(rpc, 'holdsToken', Alice, Contract, '1'), false);
        }
        const rpc = make({ a: owned('0x' + '00'.repeat(20)) });
        assert.equal(await call(rpc, 'ownerOf', Contract, '1'), null);
    });

    it('gives an error, not a no, when there is no usable answer', async () => {
        for (const answer of [
            new Error('down'),
            { error: { code: -32005, message: 'rate limited' } },
            '0x', //  no contract at the address
            '0x1234',
            word('ff'.repeat(32)),
        ]) {
            const rpc = make({ a: { call: () => answer } });
            await assert.rejects(call(rpc, 'holdsToken', Alice, Contract, '1'));
        }
        await assert.rejects(call(make({}), 'holdsToken', Alice, Contract, '1'));
    });

    it('does not ask a node on another chain', async () => {
        const rpc = make({ a: { chainId: '0xaa36a7', call: () => word(Alice) } });
        await assert.rejects(
            call(rpc, 'holdsToken', Alice, Contract, '1'),
            /another chain/
        );
        assert.ok(!rpc.calls.some(c => 'eth_call' === c.method));
    });

    it('asks a node which chain it is on once', async () => {
        const rpc = make({ a: owned(Alice) });
        await call(rpc, 'ownerOf', Contract, '1');
        await call(rpc, 'ownerOf', Contract, '2');
        assert.equal(rpc.calls.filter(c => 'eth_chainId' === c.method).length, 1);
    });

    describe('with several nodes', () => {
        const down = { call: () => new Error('down') };

        it('goes by what two agree on', async () => {
            const rpc = make({ liar: owned(Bob), a: owned(Alice), b: owned(Alice) });
            assert.equal(await call(rpc, 'ownerOf', Contract, '1'), Alice);
            const withOneDown = make({ a: owned(Alice), down, b: owned(Alice) });
            assert.equal(await call(withOneDown, 'ownerOf', Contract, '1'), Alice);
        });

        it('takes no answer from one alone', async () => {
            await assert.rejects(
                call(make({ a: owned(Alice), down }), 'holdsToken', Alice, Contract, '1'),
                /Too few/
            );
        });

        it('takes no answer when they disagree', async () => {
            await assert.rejects(
                call(
                    make({ a: owned(Alice), b: owned(Bob) }),
                    'holdsToken',
                    Alice,
                    Contract,
                    '1'
                ),
                /disagree/
            );
        });

        it('does not count one on another chain', async () => {
            await assert.rejects(
                call(
                    make({
                        a: owned(Alice),
                        b: { chainId: '0x5', call: () => word(Alice) },
                    }),
                    'holdsToken',
                    Alice,
                    Contract,
                    '1'
                )
            );
        });
    });

    describe('a delegated token', () => {
        const node = answer => ({
            call: (to, data) =>
                to === Registry
                    ? 'function' === typeof answer
                        ? answer(data)
                        : answer
                    : word(Alice),
        });

        it('counts for the wallet it was delegated to', async () => {
            let asked;
            const rpc = make({
                a: node(data => {
                    asked = data;
                    return word('1');
                }),
            });
            assert.equal(await call(rpc, 'holdsToken', Bob, Contract, '18'), true);
            //  (address to, address from, address contract_, uint256, bytes32):
            //  |to| is the delegate, |from| the vault
            assert.equal(
                asked,
                '0x' +
                    Selectors.checkDelegateForERC721 +
                    [Bob, Alice, Contract, '12', '0'].map(w => word(w).slice(2)).join('')
            );
        });

        it('does not for any other', async () => {
            for (const answer of [word('0'), '0x', word('2'), word('ff'.repeat(32))]) {
                const rpc = make({ a: node(answer) });
                assert.equal(await call(rpc, 'holdsToken', Bob, Contract, '1'), false);
            }
        });

        it('is not looked for without a registry', async () => {
            const rpc = make({ a: node(word('1')) }, { delegateRegistry: '' });
            assert.equal(await call(rpc, 'holdsToken', Bob, Contract, '1'), false);
        });
    });

    it('asks a contract wallet about its signature (ERC-1271)', async () => {
        let asked;
        const yes = '0x1626ba7e' + '0'.repeat(56);
        const rpc = make({
            a: {
                call: (to, data) => {
                    asked = { to, data };
                    return yes;
                },
            },
        });
        const hash = Buffer.alloc(32, 7);
        const signature = '0x' + 'ab'.repeat(70);
        assert.equal(
            await call(rpc, 'isValidContractSignature', Alice, hash, signature),
            true
        );
        assert.equal(asked.to, Alice);
        assert.equal(
            asked.data,
            '0x1626ba7e' +
                '07'.repeat(32) +
                word('40').slice(2) +
                word('46').slice(2) +
                'ab'.repeat(70) +
                '00'.repeat(26)
        );
        //  an ordinary account has no code: "0x"
        for (const no of ['0x', word('1'), '0xffffffff' + '0'.repeat(56)]) {
            const other = make({ a: { call: () => no } });
            assert.equal(
                await call(other, 'isValidContractSignature', Alice, hash, signature),
                false
            );
        }
    });

    it('takes https URLs, and http ones to this machine only', () => {
        [
            'https://eth.example.com/v3/key',
            'http://127.0.0.1:8545',
            'http://localhost:8545',
            'http://[::1]:8545',
        ].forEach(url => assert.ok(isAllowedRpcUrl(url), url));
        [
            'http://eth.example.com',
            'http://127.0.0.1.example.com',
            'ws://127.0.0.1',
            'file:///etc/passwd',
            '',
            null,
            undefined,
        ].forEach(url => assert.ok(!isAllowedRpcUrl(url), String(url)));
    });

    it('gives up on a node that does not finish its answer', async () => {
        const server = http.createServer((req, resp) => resp.write('{"jsonrpc":'));
        await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
        try {
            const rpc = new EthRpc({
                urls: [`http://127.0.0.1:${server.address().port}`],
                chainId: 1,
                timeoutMs: 100,
            });
            const startedAt = Date.now();
            await assert.rejects(call(rpc, 'ownerOf', Contract, '1'));
            assert.ok(Date.now() - startedAt < 2000);
        } finally {
            server.closeAllConnections();
            server.close();
        }
    });
});
