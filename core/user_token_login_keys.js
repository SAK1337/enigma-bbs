/* jslint node: true */
'use strict';

//
//  The terminals an account's wallet has approved (core/wallet_ssh_key.js):
//  shows them, and forgets one or all.
//

//  ENiGMA½
const { LinePromptMenu } = require('./line_prompt_menu.js');
const WalletSshKey = require('./wallet_ssh_key.js');
const ansi = require('./ansi_term.js');

//  deps
const moment = require('moment');

exports.moduleInfo = {
    name: 'Remembered Terminals',
    desc: 'SSH keys approved by a login wallet',
    author: 'NuSkooler',
};

exports.getModule = class UserTokenLoginKeysModule extends LinePromptMenu {
    initSequence() {
        this._run().then(
            () => this.isGone() || this.prevMenu(() => {}),
            err => {
                this.client.log.error({ error: err.message }, 'Remembered terminals');
                return this.isGone() || this.prevMenu(() => {});
            }
        );
    }

    async _run() {
        const { client } = this;
        const { userId } = client.user;
        for (;;) {
            const keys = WalletSshKey.list(userId);
            client.term.rawWrite(ansi.resetScreen());
            this.say('|15Remembered terminals|07');
            this.say();
            if (0 === keys.length) {
                this.say('There are none.');
                this.say();
                await this.readLine('ENTER to go back: ', 0);
                return;
            }

            const day = when => (when ? moment(when).format('YYYY-MM-DD') : 'never');
            keys.forEach((key, i) => {
                this.say(`|11${i + 1}|07. ${key.fingerprint}`);
                this.say(
                    `   ${key.type}, added ${day(key.createdAt)}, ` +
                        `last used ${day(key.lastUsedAt)}, until ${day(key.expiresAt)}`
                );
            });
            this.say();
            const answer = await this.readLine(
                'Number to forget, A for all, ENTER to go back: ',
                4,
                /^[0-9Aa]$/
            );
            if (!answer || this.isGone()) {
                return;
            }
            const key = keys[Number(answer) - 1];
            if (/^a$/i.test(answer) || key) {
                const forgotten = WalletSshKey.forget(userId, key && key.fingerprint);
                client.log.info(
                    { username: client.user.username, forgotten },
                    'Remembered terminals forgotten'
                );
            }
        }
    }
};
