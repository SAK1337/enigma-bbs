'use strict';

//
//  For token_login.live.js: a throwaway board with token login on, everything
//  a caller can log in through switched on, an Ethereum node that says what it
//  is told to, and callers for all of it. Everything listens on 127.0.0.1, but
//  for NNTP, which has no setting for that.
//

const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const net = require('net');
const tls = require('tls');
const os = require('os');
const paths = require('path');
const { execFileSync, spawn } = require('child_process');
const Database = require('better-sqlite3');
const hjson = require('hjson');
const ssh2 = require('ssh2');
const WebSocket = require('ws');
const { secp256k1 } = require('@noble/curves/secp256k1');
const { keccak_256 } = require('@noble/hashes/sha3');

const { Selectors } = require('../../core/eth_rpc.js');
const { hashPersonalMessage, toChecksumAddress } = require('../../core/wallet_proof.js');
const { REPO_ROOT, freePort } = require('./instance');
const TestCert = require('../helpers/ftps_test_cert');

const Contract = '0x' + 'c0'.repeat(20);
const Registry = '0x' + 'de'.repeat(20);
const Password = 'correct-horse';

//  telnet
const [IAC, WILL, WONT, DO, SB, SE, TTYPE] = [255, 251, 252, 253, 250, 240, 24];

//  as User stores it (see derivePasswordKeyHex() in core/user.js)
const PasswordProps = (() => {
    const params = { iterations: 210000, digest: 'sha512', keyLen: 64, saltLen: 32 };
    const salt = crypto.randomBytes(params.saltLen).toString('hex');
    return {
        pw_pbkdf2_salt: salt,
        pw_pbkdf2_dk: crypto
            .pbkdf2Sync(
                Buffer.from(Password).toString('hex'),
                salt,
                params.iterations,
                params.keyLen,
                params.digest
            )
            .toString('hex'),
        pw_hash_params: JSON.stringify(params),
    };
})();

const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

async function until(what, check, ms = 15000) {
    const giveUpAt = Date.now() + ms;
    for (;;) {
        const result = await check();
        if (result) {
            return result;
        }
        if (Date.now() > giveUpAt) {
            throw new Error(`timed out waiting for ${what()}`);
        }
        await delay(25);
    }
}

//  An ordinary account: a key, and signatures as a wallet makes them
class Wallet {
    constructor() {
        this.key = secp256k1.utils.randomPrivateKey();
        const publicKey = secp256k1.getPublicKey(this.key, false);
        this.address = toChecksumAddress(
            '0x' +
                Buffer.from(keccak_256(publicKey.subarray(1)).subarray(12)).toString(
                    'hex'
                )
        );
    }

    sign(message) {
        const sig = secp256k1.sign(hashPersonalMessage(message), this.key);
        return `0x${sig.toCompactHex()}${(27 + sig.recovery).toString(16)}`;
    }
}

//  JSON-RPC, as far as core/eth_rpc.js asks
class FakeNode {
    constructor() {
        this.owners = new Map(); //  token id -> address
        this.delegates = new Set(); //  `${hot}|${vault}|${id}`, lower case
        this.down = false;
        this.chainId = 1337;
        this.asked = 0;
    }

    async start() {
        this.server = http.createServer((req, resp) => {
            const chunks = [];
            req.on('data', c => chunks.push(c));
            req.on('end', () => {
                ++this.asked;
                if (this.down) {
                    return resp.writeHead(503).end('down');
                }
                const { id, method, params } = JSON.parse(Buffer.concat(chunks));
                resp.writeHead(200, { 'Content-Type': 'application/json' });
                resp.end(
                    JSON.stringify({ jsonrpc: '2.0', id, ...this.answer(method, params) })
                );
            });
        });
        await new Promise(resolve => this.server.listen(0, '127.0.0.1', resolve));
        this.url = `http://127.0.0.1:${this.server.address().port}/key-in-url`;
    }

    stop() {
        this.server.closeAllConnections();
        this.server.close();
    }

    answer(method, params) {
        if ('eth_chainId' === method) {
            return { result: '0x' + this.chainId.toString(16) };
        }
        const [{ to, data }] = params;
        const words = data.slice(10).match(/.{64}/g);
        const address = w => '0x' + w.slice(24);
        const word = hex => '0x' + hex.replace('0x', '').toLowerCase().padStart(64, '0');
        if (to === Contract && data.startsWith(`0x${Selectors.ownerOf}`)) {
            const owner = this.owners.get(String(BigInt('0x' + words[0])));
            return owner
                ? { result: word(owner) }
                : { error: { code: 3, message: 'execution reverted' } };
        }
        if (to === Registry && data.startsWith(`0x${Selectors.checkDelegateForERC721}`)) {
            const [hot, vault, contract, id] = words;
            const key = `${address(hot)}|${address(vault)}|${BigInt('0x' + id)}`;
            return {
                result: word(
                    address(contract) === Contract && this.delegates.has(key) ? '1' : '0'
                ),
            };
        }
        return { result: '0x' };
    }

    delegate(hot, vault, id) {
        this.delegates.add(`${hot}|${vault}|${id}`.toLowerCase());
    }
}

//
//  A port nobody has right now, and none this process was given before: a free
//  port is only reserved once something listens on it, and several boards
//  start at once.
//
const givenPorts = new Set();
async function ownPort() {
    for (;;) {
        const port = await freePort();
        if (!givenPorts.has(port)) {
            givenPorts.add(port);
            return port;
        }
    }
}

class Board {
    //  |tokenLogin|: settings over the working ones; |menus(text)| edits the
    //  login menus
    constructor({ tokenLogin = {}, menus, node } = {}) {
        this.tokenLogin = tokenLogin;
        this.editMenus = menus;
        this.node = node;
    }

    //  Another process can still take a port in between: then again, with others
    async start() {
        for (let tries = 1; ; ++tries) {
            try {
                return await this.startOnce();
            } catch (err) {
                await this.stop();
                if (3 === tries) {
                    throw err;
                }
            }
        }
    }

    async startOnce() {
        this.exited = false;
        this.dir = fs.mkdtempSync(paths.join(os.tmpdir(), 'enigma-token-login-'));
        const names = ['telnet', 'ssh', 'ws', 'web', 'nntp'];
        this.ports = {};
        for (const name of names) {
            this.ports[name] = await ownPort();
        }
        const { ports } = this;
        const inst = paths.join(this.dir, 'board');

        //  stock menus and theme, as a new board has them
        execFileSync(
            process.execPath,
            ['dev_util/term_harness/make_instance.js', inst, String(ports.telnet)],
            { cwd: REPO_ROOT }
        );
        const loginMenus = paths.join(inst, 'menus', 'harness-login.hjson');
        if (this.editMenus) {
            fs.writeFileSync(
                loginMenus,
                this.editMenus(fs.readFileSync(loginMenus, 'utf8'))
            );
        }

        const pem = paths.join(inst, 'security', 'ssh.pem');
        fs.writeFileSync(
            pem,
            crypto.generateKeyPairSync('rsa', {
                modulusLength: 2048,
                publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
                privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
            }).privateKey
        );

        const configFile = (this.configFile = paths.join(inst, 'config.hjson'));
        const config = hjson.parse(fs.readFileSync(configFile, 'utf8'));
        config.users = Object.assign(config.users || {}, {
            //  every caller here has the same address
            failedLogin: { perAddress: 0 },
            tokenLogin: Object.assign(
                {
                    enabled: true,
                    chainId: 1337,
                    contract: Contract,
                    delegateRegistry: Registry,
                    rpcUrls: [this.node.url],
                },
                this.tokenLogin
            ),
        });
        Object.assign(config.loginServers.ssh, {
            enabled: true,
            port: ports.ssh,
            address: '127.0.0.1',
            privateKeyPem: pem,
        });
        delete config.loginServers.ssh.privateKeyPass;
        Object.assign(config.loginServers.webSocket.ws, {
            enabled: true,
            port: ports.ws,
            address: '127.0.0.1',
        });
        config.contentServers.web = Object.assign(config.contentServers.web || {}, {
            domain: '127.0.0.1',
            http: { enabled: true, port: ports.web, address: '127.0.0.1' },
            https: { enabled: false },
        });
        config.contentServers.web.handlers = { restApi: { enabled: true } };
        //  with TLS: a password is refused without it, whatever it is
        const certPem = paths.join(inst, 'security', 'nntps_cert.pem');
        const keyPem = paths.join(inst, 'security', 'nntps_key.pem');
        fs.writeFileSync(certPem, TestCert.cert);
        fs.writeFileSync(keyPem, TestCert.key);
        config.contentServers.nntp = {
            nntps: { enabled: true, port: ports.nntp, certPem, keyPem },
            publicMessageConferences: { local: ['general'] },
        };
        fs.writeFileSync(configFile, hjson.stringify(config, { emitRootBraces: true }));

        this.output = '';
        this.child = spawn(process.execPath, ['main.js', '--config', inst + '/'], {
            cwd: REPO_ROOT,
            stdio: ['ignore', 'pipe', 'pipe'],
        });
        const onData = chunk => (this.output += chunk);
        this.child.stdout.on('data', onData);
        this.child.stderr.on('data', onData);
        this.child.on('exit', () => (this.exited = true));
        await until(
            () => `the board to start:\n${this.output}`,
            () => {
                if (this.exited) {
                    throw new Error(`the board did not start:\n${this.output}`);
                }
                return this.output.includes('System started!');
            },
            10000
        );
        this.logFile = paths.join(inst, 'logs', 'enigma-bbs.log');
        this.db = new Database(paths.join(inst, 'db', 'user.sqlite3'));
        this.db.pragma('busy_timeout = 5000');
        this.dbDir = paths.join(inst, 'db');
    }

    async stop() {
        if (this.db) {
            this.db.close();
            this.db = null;
        }
        if (this.child && !this.exited) {
            this.child.kill('SIGKILL');
            await until(
                () => 'the board to exit',
                () => this.exited
            );
        }
        if (this.dir) {
            fs.rmSync(this.dir, { recursive: true, force: true });
        }
    }

    //  Change config.hjson under the running board, which picks it up
    async reconfigure(edit) {
        const config = hjson.parse(fs.readFileSync(this.configFile, 'utf8'));
        edit(config);
        const reloads = () =>
            this.log().filter(
                e => /config/i.test(e.msg) && /reload|changed/i.test(e.msg)
            );
        const before = reloads().length;
        fs.writeFileSync(
            this.configFile,
            hjson.stringify(config, { emitRootBraces: true })
        );
        await until(
            () => 'the board to read its configuration again',
            () => reloads().length > before
        );
        //  logged when it is seen; read again a moment later
        await delay(1500);
    }

    get webUrl() {
        return `http://127.0.0.1:${this.ports.web}`;
    }

    //  An account as sign-up makes it, straight into the database
    addUser(username, { props = {}, groups = ['users'], userId } = {}) {
        const info = this.db
            .prepare('INSERT INTO user (id, user_name) VALUES (?, ?)')
            .run(userId || null, username);
        const id = Number(info.lastInsertRowid);
        const all = Object.assign(
            {
                ...PasswordProps,
                account_status: '2',
                account_created: new Date().toISOString(),
                theme_id: 'luciano_blocktronics',
            },
            props
        );
        Object.entries(all).forEach(([name, value]) => this.setProp(id, name, value));
        groups.forEach(g =>
            this.db
                .prepare(
                    'INSERT INTO user_group_member (group_name, user_id) VALUES (?, ?)'
                )
                .run(g, id)
        );
        return id;
    }

    setProp(userId, name, value) {
        this.db
            .prepare(
                'REPLACE INTO user_property (user_id, prop_name, prop_value) VALUES (?, ?, ?)'
            )
            .run(userId, name, String(value));
    }

    getProp(userId, name) {
        const row = this.db
            .prepare(
                'SELECT prop_value FROM user_property WHERE user_id = ? AND prop_name = ?'
            )
            .get(userId, name);
        return row && row.prop_value;
    }

    userId(username) {
        const row = this.db
            .prepare('SELECT id FROM user WHERE user_name = ? COLLATE NOCASE')
            .get(username);
        return row && row.id;
    }

    //  Completed logins: recordLogin() counts one when, and only when, a login
    //  is complete
    loginCount(username) {
        return Number(this.getProp(this.userId(username), 'login_count') || 0);
    }

    link(username) {
        const id = this.userId(username);
        const row = this.db
            .prepare(
                `SELECT subject FROM user_external_identity
                WHERE user_id = ? AND issuer LIKE 'eip155:%'`
            )
            .get(id);
        return {
            wallet: this.getProp(id, 'token_login_wallet') || null,
            tokenId: row ? row.subject : null,
        };
    }

    setLink(username, wallet, tokenId) {
        const id = this.userId(username);
        this.setProp(id, 'token_login_wallet', wallet.address);
        this.db
            .prepare(
                `INSERT INTO user_external_identity
                    (issuer, subject, user_id, assurance, linked_at)
                VALUES (?, ?, ?, 'holder', '2026-01-01')`
            )
            .run(
                `eip155:${this.tokenLogin.chainId || 1337}/erc721:${Contract}`,
                String(tokenId),
                id
            );
    }

    log() {
        return fs
            .readFileSync(this.logFile, 'utf8')
            .split('\n')
            .filter(Boolean)
            .map(line => JSON.parse(line));
    }

    //  The menus a caller on |username|'s connection got to once their
    //  password or key was accepted
    menusOf(username) {
        return this.log()
            .filter(e => 'Goto menu module' === e.msg && e.username === username)
            .map(e => e.menuName);
    }

    async post(path, body, headers = {}) {
        const response = await fetch(this.webUrl + path, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', ...headers },
            body: JSON.stringify(body),
        });
        return { status: response.status, body: await response.json().catch(() => null) };
    }

    //  What a holder does with the address on |caller|'s screen: the number to
    //  type there, or the refusal
    async sign(caller, wallet) {
        const path = await caller.codePath();
        const asked = await this.post(`${path}/message`, { address: wallet.address });
        if (200 !== asked.status) {
            return asked;
        }
        const signed = await this.post(`${path}/sign`, {
            address: wallet.address,
            signature: wallet.sign(asked.body.message),
        });
        return { ...signed, message: asked.body.message, path };
    }

    async signAndConfirm(caller, wallet) {
        const signed = await this.sign(caller, wallet);
        if (200 !== signed.status) {
            throw new Error(`not signed: ${JSON.stringify(signed)}`);
        }
        await caller.see(/Number shown in your browser/);
        caller.type(signed.body.number);
        return signed;
    }

    //  |key|: log in with it. |offer|: a key the client tries first, and then
    //  the password, as SyncTERM and OpenSSH do
    ssh(username, { key, offer, password = Password } = {}) {
        const caller = new Caller();
        const client = new ssh2.Client();
        client.on('ready', () => {
            caller.accepted = true;
            client.shell({ term: 'xterm', cols: 80, rows: 60 }, (err, stream) => {
                if (err) {
                    return caller.gone();
                }
                caller.attach(stream);
            });
        });
        client.on('error', err => (caller.error = err));
        client.on('close', () => caller.gone());
        client.connect({
            host: '127.0.0.1',
            port: this.ports.ssh,
            username,
            password: key ? undefined : password,
            privateKey: key,
            readyTimeout: 20000,
            authHandler: offer
                ? [
                      { type: 'publickey', username, key: offer },
                      { type: 'password', username, password },
                  ]
                : undefined,
        });
        caller.hangUp = () => client.end();
        return caller;
    }

    telnet() {
        const caller = new Caller();
        const socket = net.connect(this.ports.telnet, '127.0.0.1');
        socket.on('error', err => (caller.error = err));
        socket.on('close', () => caller.gone());
        socket.on('connect', () => caller.attach(socket));
        //  no to every option but the terminal type
        socket.on('data', chunk => {
            for (let i = 0; i + 2 < chunk.length; ++i) {
                if (IAC !== chunk[i]) {
                    continue;
                }
                const [verb, option] = [chunk[i + 1], chunk[i + 2]];
                if (DO === verb) {
                    socket.write(
                        Buffer.from([IAC, TTYPE === option ? WILL : WONT, option])
                    );
                } else if (SB === verb && TTYPE === option) {
                    socket.write(
                        Buffer.concat([
                            Buffer.from([IAC, SB, TTYPE, 0]),
                            Buffer.from('ansi-bbs'),
                            Buffer.from([IAC, SE]),
                        ])
                    );
                }
            }
        });
        caller.hangUp = () => socket.destroy();
        return caller;
    }

    webSocket() {
        const caller = new Caller();
        const ws = new WebSocket(`ws://127.0.0.1:${this.ports.ws}`);
        const stream = WebSocket.createWebSocketStream(ws);
        stream.on('error', err => (caller.error = err));
        ws.on('close', () => caller.gone());
        ws.on('open', () => caller.attach(stream));
        caller.hangUp = () => ws.terminate();
        return caller;
    }

    //  "login" at the matrix, then handle and password
    async loginAt(caller, username, password = Password) {
        await caller.see(/log off/i);
        caller.type('');
        await caller.menuSettled();
        caller.type(username);
        await delay(150);
        caller.type(password);
    }

    //  An NNTP login: the server's answer to the password
    nntp(username, password = Password) {
        return new Promise((resolve, reject) => {
            const socket = tls.connect({
                host: '127.0.0.1',
                port: this.ports.nntp,
                rejectUnauthorized: false,
            });
            const send = [`AUTHINFO USER ${username}`, `AUTHINFO PASS ${password}`];
            socket.setEncoding('utf8');
            socket.on('error', reject);
            socket.on('data', line => {
                if (0 === send.length) {
                    socket.destroy();
                    return resolve(line.trim());
                }
                socket.write(send.shift() + '\r\n');
            });
        });
    }
}

//  Somebody at a terminal
class Caller {
    constructor() {
        this.raw = '';
        this.mark = 0;
        this.ended = false;
    }

    attach(stream) {
        this.stream = stream;
        stream.on('data', chunk => {
            const text = chunk.toString('latin1');
            this.raw += text;
            //  where is the cursor?
            for (let i = 0; i < (text.match(/\x1b\[6n/g) || []).length; ++i) {
                stream.write('\x1b[1;1R');
            }
        });
    }

    gone() {
        this.ended = true;
    }

    get text() {
        //  eslint-disable-next-line no-control-regex
        return this.raw.replace(/\x1b\[[0-9;?=]*[A-Za-z]/g, '');
    }

    see(pattern, ms) {
        return until(
            () => `${pattern} on:\n${this.text.slice(-1500)}\n(ended: ${this.ended})`,
            () => {
                const match = this.text.slice(this.mark).match(pattern);
                if (!match && this.ended) {
                    throw new Error(
                        `hung up before ${pattern}:\n${this.text.slice(-1500)}`
                    );
                }
                return match;
            },
            ms
        );
    }

    //  only what comes from now on counts for see()
    forget() {
        this.mark = this.text.length;
    }

    type(text) {
        this.stream.write(`${text}\r`);
    }

    async menuSettled() {
        let size;
        do {
            size = this.raw.length;
            await delay(200);
        } while (size !== this.raw.length);
    }

    async codePath() {
        const [, path] = await this.see(/(\/_enig\/token\/[0-9A-Z]{5}-[0-9A-Z]{5})/);
        return path;
    }

    async hungUp(ms) {
        await until(
            () => `the board to hang up:\n${this.text.slice(-1000)}`,
            () => this.ended,
            ms
        );
        return this.text;
    }
}

module.exports = { Board, Caller, FakeNode, Wallet, Contract, Password, delay, until };
