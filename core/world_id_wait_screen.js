/* jslint node: true */
'use strict';

const qrGen = require('qrcode-generator');

exports.WorldIdWaitScreen = class WorldIdWaitScreen {
    constructor(options) {
        this.client = options.client;
        this.worldIdClient = options.worldIdClient;
        this.flow = options.flow;
        this.startRow = options.startRow || 1;
        //  the words, for another kind of code to approve elsewhere
        this.text = Object.assign(
            {
                title: 'World ID verification',
                warning: 'Approve only a code you started yourself.',
                approved: 'Verification approved.',
                cancelled: 'World ID verification cancelled',
            },
            options.text
        );
        this.now = options.now || Date.now;
        this.setInterval = options.setInterval || setInterval;
        this.clearInterval = options.clearInterval || clearInterval;
        this.finished = false;
        this.qrDrawn = false;
        this.cancelPolling = null;
        this.countdownTimer = null;
        this.keyPressHandler = (ch, key) => {
            if ('\x1b' === ch || 'escape' === key?.name) {
                this.cancel();
            }
        };
    }

    start(cb) {
        this.callback = cb;
        const remainingSeconds = Math.max(
            1,
            Math.ceil((this.flow.expiresAt - this.now()) / 1000)
        );
        this.client.overrideIdleLogoutSeconds(remainingSeconds);
        this.client.explicitActivityTimeUpdate();
        this.client.on('key press', this.keyPressHandler);
        this._draw();
        this.countdownTimer = this.setInterval(() => this._countdown(), 1000);
        this.cancelPolling = this.worldIdClient.poll(this.flow, (err, identity) => {
            this._finish(err, identity);
        });
    }

    cancel() {
        if (this.finished) {
            return;
        }
        if (this.cancelPolling) {
            return this.cancelPolling();
        }
        this._finish(new Error(this.text.cancelled));
    }

    _draw() {
        const term = this.client.term;
        const width = term.termWidth || 80;
        const height = term.termHeight || 25;
        const address = this.flow.verificationUriComplete || this.flow.verificationUri;
        const lines = [
            this.text.title,
            `Code: ${this.flow.userCode}`,
            ...this._wrap(`Open: ${address}`, width),
            this.text.warning,
        ];
        const reservedRows = 3;
        const qrLines = this._qrLines(
            address,
            width,
            height - (this.startRow - 1) - lines.length - reservedRows
        );
        if (qrLines.length) {
            lines.push(...qrLines);
            this.qrDrawn = true;
        }

        lines.forEach((line, index) => this._writeLine(this.startRow + index, line));
        this.countdownRow = this.startRow + lines.length;
        this.statusRow = this.countdownRow + 2;
        this._countdown();
        this._writeLine(this.statusRow, 'Press Esc to cancel.');
    }

    //
    //  The code in light blocks, with the widest light border that fits. The
    //  border is part of the code: without one, its edge runs into the dark
    //  terminal around it and no camera finds it. The standard asks for four
    //  modules; readers manage with one. None that fits: no code.
    //
    _qrLines(address, maxColumns, maxRows) {
        try {
            const qr = qrGen(0, 'L');
            qr.addData(address);
            qr.make();
            for (const border of [4, 2, 1]) {
                const lines = qr.createASCII(1, border).split('\n');
                if (lines.length <= maxRows && lines[0].length <= maxColumns) {
                    return lines;
                }
            }
        } catch (err) {
            //  too long for any code: the address is there as text
        }
        return [];
    }

    _wrap(text, width) {
        const lines = [];
        for (let offset = 0; offset < text.length; offset += width) {
            lines.push(text.slice(offset, offset + width));
        }
        return lines;
    }

    _countdown() {
        if (this.finished) {
            return;
        }
        this.client.explicitActivityTimeUpdate();
        const remaining = Math.max(
            0,
            Math.ceil((this.flow.expiresAt - this.now()) / 1000)
        );
        const minutes = Math.floor(remaining / 60);
        const seconds = String(remaining % 60).padStart(2, '0');
        this._writeLine(this.countdownRow, `Time remaining: ${minutes}:${seconds}`);
    }

    _writeLine(row, text) {
        const height = this.client.term.termHeight || 25;
        if (row < 1 || row > height) {
            return;
        }
        this.client.term.write(`\x1b[${row};1H\x1b[K${text}`);
    }

    _finish(err, identity) {
        if (this.finished) {
            return;
        }
        this.finished = true;
        if (this.countdownTimer) {
            this.clearInterval(this.countdownTimer);
        }
        this.client.removeListener('key press', this.keyPressHandler);
        this.client.restoreIdleLogoutSeconds();

        let message = this.text.approved;
        if (err) {
            message = err.message;
        }
        this._writeLine(this.statusRow, message);
        return this.callback(err, identity);
    }
};
