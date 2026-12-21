'use strict';

const { strict: assert } = require('assert');
const { EventEmitter } = require('events');
const jsQR = require('jsqr');

const { WorldIdWaitScreen } = require('../core/world_id_wait_screen');
const { VirtualScreen } = require('./helpers/virtual_screen');

//  What a camera sees of a text screen: a cell is 8x16, lit in the parts its
//  half block fills. Read either way round, as phones do.
function readQr(lines, width) {
    const [cellW, cellH, margin] = [8, 16, 4];
    const w = (width + 2 * margin) * cellW;
    const h = (lines.length + 2 * margin) * cellH;
    const px = new Uint8ClampedArray(w * h * 4);
    for (let i = 3; i < px.length; i += 4) {
        px[i] = 255;
    }
    lines.forEach((line, row) =>
        [...line].forEach((ch, col) => {
            const top = '█▀'.includes(ch);
            const bottom = '█▄'.includes(ch);
            for (let y = 0; y < cellH; ++y) {
                if (y < cellH / 2 ? !top : !bottom) {
                    continue;
                }
                for (let x = 0; x < cellW; ++x) {
                    const at =
                        ((row + margin) * cellH + y) * w + (col + margin) * cellW + x;
                    px[at * 4] = px[at * 4 + 1] = px[at * 4 + 2] = 255;
                }
            }
        })
    );
    const found = jsQR(px, w, h, { inversionAttempts: 'attemptBoth' });
    return found && found.data;
}

describe('token login QR code', () => {
    function show(url, width, height) {
        const screen = new VirtualScreen(width, height);
        const client = new EventEmitter();
        client.term = {
            termWidth: width,
            termHeight: height,
            write: data => screen.write(data),
        };
        client.overrideIdleLogoutSeconds = () => {};
        client.restoreIdleLogoutSeconds = () => {};
        client.explicitActivityTimeUpdate = () => {};
        const wait = new WorldIdWaitScreen({
            client,
            worldIdClient: { poll: () => () => {} },
            flow: {
                userCode: 'ABCDE-FGHJK',
                verificationUri: url,
                expiresAt: Date.now() + 300000,
            },
            text: { title: 'Title', warning: 'Warning' },
        });
        wait.start(() => {});
        const lines = screen.text();
        wait.cancel();
        clearInterval(wait.countdownTimer);
        return { drawn: wait.qrDrawn, lines };
    }

    it('fits an 80x25 terminal, with everything else, and can be scanned', () => {
        for (const host of [
            'bbs.io',
            'bbs.example.com',
            'a-long-board-name.example.org:8443',
        ]) {
            const url = `https://${host}/_enig/token/ABCDE-FGHJK`;
            const { drawn, lines } = show(url, 80, 25);
            const text = lines.join('\n');
            assert.equal(drawn, true, host);
            assert.equal(readQr(lines, 80), url);
            assert.equal(text.split(url).length, 2, 'the address, once');
            assert.match(text, /Time remaining/);
            assert.match(text, /Press Esc to cancel/);
        }
    });

    it('leaves the address on a terminal too small for it', () => {
        const url = 'https://bbs.example.com/_enig/token/ABCDE-FGHJK';
        const { drawn, lines } = show(url, 40, 25);
        const text = lines.map(l => l.trimEnd()).join('');
        assert.equal(text.split(url).length, 2, 'the address, once');
        assert.equal(drawn, null !== readQr(lines, 40));
    });
});
