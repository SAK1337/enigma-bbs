'use strict';

const { strict: assert } = require('assert');
const { EventEmitter } = require('events');

const { Errors } = require('../core/enig_error');
const { MenuModule } = require('../core/menu_module');
const UserWorldIdWaitModule = require('../core/user_world_id_wait').getModule;
const { WorldIdWaitScreen } = require('../core/world_id_wait_screen');
const { VirtualScreen } = require('./helpers/virtual_screen');

describe('World ID wait screen', () => {
    function harness(options = {}) {
        const virtualScreen = new VirtualScreen(
            options.width || 80,
            options.height || 25
        );
        const client = new EventEmitter();
        client.term = {
            termWidth: options.width || 80,
            termHeight: options.height || 25,
            rawWriteCount: 0,
            writtenText: '',
            rawWrite(data) {
                ++this.rawWriteCount;
                virtualScreen.write(data);
            },
            write(data) {
                this.writtenText += data;
                virtualScreen.write(data);
            },
        };
        client.idleOverride = null;
        client.idleRestoreCount = 0;
        client.overrideIdleLogoutSeconds = seconds => {
            client.idleOverride = seconds;
        };
        client.restoreIdleLogoutSeconds = () => {
            client.idleOverride = null;
            ++client.idleRestoreCount;
        };
        client.explicitActivityTimeUpdate = () => {};

        let now = 1000000;
        const state = { now: () => now };
        const worldIdClient = {
            poll(flow, cb) {
                state.pollCallback = cb;
                state.pollCount = (state.pollCount || 0) + 1;
                return () => {
                    state.cancelCount = (state.cancelCount || 0) + 1;
                    cb(Errors.UserInterrupt('World ID verification cancelled'));
                };
            },
        };
        const flow = {
            userCode: 'ABCD-EFGH',
            deviceCode: 'private-device-code',
            verificationUri: 'https://auth.world.test/verify',
            verificationUriComplete: options.longAddress
                ? `https://auth.world.test/verify?${'x'.repeat(500)}`
                : 'https://auth.world.test/verify?code=ABCD-EFGH',
            expiresAt: now + 1200000,
        };
        const intervals = new Set();
        const screen = new WorldIdWaitScreen({
            client,
            worldIdClient,
            flow,
            now: () => now,
            setInterval(fn) {
                intervals.add(fn);
                return fn;
            },
            clearInterval(fn) {
                intervals.delete(fn);
            },
        });
        const result = new Promise(resolve => {
            state.resolve = resolve;
        });
        screen.start((err, identity) => state.resolve({ err, identity }));
        return { client, virtualScreen, state, screen, flow, intervals, result };
    }

    it('shows the code, address and QR code, then restores idle after approval', async () => {
        const h = harness();
        const text = h.virtualScreen.text().join('\n');
        assert.match(text, /ABCD-EFGH/);
        assert.match(text, /https:\/\/auth\.world\.test\/verify\?code=ABCD-EFGH/);
        assert.equal(text.includes(h.flow.deviceCode), false);
        assert.equal(h.screen.qrDrawn, true);
        assert.equal(h.client.idleOverride, 1200);

        h.state.pollCallback(null, { assurance: 'orb' });
        const { err, identity } = await h.result;
        assert.ifError(err);
        assert.equal(identity.assurance, 'orb');
        assert.equal(h.client.idleRestoreCount, 1);
        assert.equal(h.client.idleOverride, null);
        assert.equal(h.intervals.size, 0);
    });

    it('sends QR art through the terminal text encoder', () => {
        const h = harness();
        assert.match(h.client.term.writtenText, /[▀▄█]/);
        assert.equal(h.client.term.rawWriteCount, 0);
        h.screen.cancel();
    });

    it('omits a QR code that does not fit', () => {
        const h = harness({ longAddress: true, width: 40, height: 12 });
        assert.equal(h.screen.qrDrawn, false);
        const text = h.virtualScreen.text().join('\n');
        assert.match(text, /ABCD-EFGH/);
        assert.match(text, /Open:/);
        h.screen.cancel();
    });

    it('restores idle after refusal', async () => {
        const h = harness();
        h.state.pollCallback(Errors.AccessDenied('World ID verification was refused'));
        const { err } = await h.result;
        assert.ok(err);
        assert.match(err.message, /refused/);
        assert.equal(h.client.idleRestoreCount, 1);
        assert.equal(h.client.listenerCount('key press'), 0);
    });

    it('restores idle after expiry', async () => {
        const h = harness();
        h.state.pollCallback(Errors.Expired('World ID verification code expired'));
        const { err } = await h.result;
        assert.ok(err);
        assert.match(err.message, /expired/);
        assert.equal(h.client.idleRestoreCount, 1);
        assert.equal(h.intervals.size, 0);
    });

    it('cancels polling and restores idle when Escape is pressed', async () => {
        const h = harness();
        h.client.emit('key press', '\x1b', { name: 'escape' });
        const { err } = await h.result;
        assert.ok(err);
        assert.match(err.message, /cancelled/);
        assert.equal(h.state.cancelCount, 1);
        assert.equal(h.state.pollCount, 1);
        assert.equal(h.client.idleRestoreCount, 1);
        assert.equal(h.client.listenerCount('key press'), 0);
        assert.equal(h.intervals.size, 0);
    });

    it('does not auto-next a formless wait menu', () => {
        const context = {
            menuConfig: { runtime: { autoNext: true } },
            prevMenuCount: 0,
            haveNext: () => false,
            hasNextTimeout: () => false,
            prevMenu() {
                ++this.prevMenuCount;
            },
        };
        MenuModule.prototype.autoNextMenu.call(context, () => {});
        assert.equal(context.prevMenuCount, 1, 'the base menu would leave');

        UserWorldIdWaitModule.prototype.autoNextMenu.call(context, () => {});
        assert.equal(context.prevMenuCount, 1);
        assert.notEqual(
            UserWorldIdWaitModule.prototype.autoNextMenu,
            MenuModule.prototype.autoNextMenu
        );
    });
});
