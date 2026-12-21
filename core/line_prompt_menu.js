/* jslint node: true */
'use strict';

//
//  A menu that prints its text line by line and asks for one thing at a time,
//  with no art, form or cursor placement: for what has to work on any terminal
//  and any board, whatever its theme has.
//

//  ENiGMA½
const { MenuModule } = require('./menu_module.js');

exports.LinePromptMenu = class LinePromptMenu extends MenuModule {
    constructor(options) {
        super(options);
        this.pendingRead = null;
    }

    leave() {
        if (this.pendingRead) {
            this.pendingRead(null);
        }
        return super.leave();
    }

    isGone() {
        return this.client.clientEnded || this.hasLeftMenu();
    }

    say(text = '') {
        this.client.term.pipeWrite(`|07${text}\n`);
    }

    //  Call |onKey(ch, name, done)| for each key until it calls done(result).
    //  Resolves with null for ESC, and when the caller leaves.
    _read(prompt, onKey) {
        const { client } = this;
        if (this.isGone()) {
            return Promise.resolve(null);
        }
        client.term.pipeWrite(`|07${prompt}|15`);
        return new Promise(resolve => {
            const done = result => {
                client.removeListener('key press', keyPress);
                client.removeListener('end', onEnd);
                this.pendingRead = null;
                if (!this.isGone()) {
                    client.term.pipeWrite('|07\n');
                }
                return resolve(result);
            };
            const onEnd = () => done(null);
            const keyPress = (ch, key) => {
                const name = key && key.name;
                return 'escape' === name ? done(null) : onKey(ch, name, done);
            };
            this.pendingRead = done;
            client.on('key press', keyPress);
            client.once('end', onEnd);
        });
    }

    //  What is typed up to ENTER: at most |maxLength| characters |allowed|
    readLine(prompt, maxLength, allowed = /^[0-9]$/) {
        const { term } = this.client;
        let text = '';
        return this._read(prompt, (ch, name, done) => {
            if (['return', 'enter', 'line feed'].includes(name)) {
                return done(text);
            }
            if (['backspace', 'delete'].includes(name)) {
                if (text.length > 0) {
                    text = text.slice(0, -1);
                    term.write('\b \b');
                }
                return;
            }
            if ('string' === typeof ch && allowed.test(ch) && text.length < maxLength) {
                text += ch;
                term.write(ch);
            }
        });
    }

    //  true for Y; false for N or ENTER
    readYesNo(prompt) {
        return this._read(`${prompt} (y/N) `, (ch, name, done) => {
            const isYes = /^y$/i.test(ch || '');
            if (isYes || /^n$/i.test(ch || '') || ['return', 'enter'].includes(name)) {
                this.client.term.write(isYes ? 'Yes' : 'No');
                return done(isYes);
            }
        });
    }
};
