/* jslint node: true */
'use strict';

const qrGen = require('qrcode-generator');

exports.WorldIdWaitScreen = class WorldIdWaitScreen {
    constructor(options) {
        this.client = options.client;
        this.worldIdClient = options.worldIdClient;
        this.flow = options.flow;
        this.startRow = options.startRow || 1;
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
        this._finish(new Error('World ID verification cancelled'));
    }

    _draw() {
        const term = this.client.term;
        const width = term.termWidth || 80;
        const height = term.termHeight || 25;
        const address = this.flow.verificationUriComplete || this.flow.verificationUri;
        const lines = [
            'World ID verification',
            `Code: ${this.flow.userCode}`,
            ...this._wrap(`Open: ${address}`, width),
            'Approve only a code you started yourself.',
        ];
        const qrLines = this._qrLines(address);
        const reservedRows = 3;
        const availableQrRows =
            height - (this.startRow - 1) - lines.length - reservedRows;
        const qrWidth = Math.max(0, ...qrLines.map(line => line.length));
        if (qrLines.length && qrLines.length <= availableQrRows && qrWidth <= width) {
            lines.push(...qrLines);
            this.qrDrawn = true;
        }

        lines.forEach((line, index) => this._writeLine(this.startRow + index, line));
        this.countdownRow = this.startRow + lines.length;
        this.statusRow = this.countdownRow + 2;
        this._countdown();
        this._writeLine(this.statusRow, 'Press Esc to cancel.');
    }

    _qrLines(address) {
        try {
            const qr = qrGen(0, 'L');
            qr.addData(address);
            qr.make();
            return qr.createASCII(1, 0).split('\n');
        } catch (err) {
            return [];
        }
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
        this.client.term.rawWrite(`\x1b[${row};1H\x1b[K${text}`);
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

        let message = 'Verification approved.';
        if (err) {
            message = err.message;
        }
        this._writeLine(this.statusRow, message);
        return this.callback(err, identity);
    }
};
