/* jslint node: true */
'use strict';

const { MenuModule } = require('./menu_module');
const { WorldIdWaitScreen } = require('./world_id_wait_screen');

exports.moduleInfo = {
    name: 'World ID Verification Wait',
    desc: 'Waits for World ID device authorization',
    author: 'NuSkooler',
};

exports.getModule = class UserWorldIdWaitModule extends MenuModule {
    constructor(options) {
        super(options);
        this.setConfigWithExtraArgs(options);
        this.worldIdClient = options.extraArgs.worldIdClient;
        this.flow = options.extraArgs.flow;
        this.onComplete = options.extraArgs.onComplete;
    }

    mciReady(mciData, cb) {
        super.mciReady(mciData, err => {
            if (err) {
                return cb(err);
            }
            this.waitScreen = new WorldIdWaitScreen({
                client: this.client,
                worldIdClient: this.worldIdClient,
                flow: this.flow,
                startRow: this.afterArtPosition?.row || 1,
            });
            this.waitScreen.start((waitErr, identity) => {
                if (this.leaving || this.hasLeftMenu()) {
                    return;
                }
                return this.prevMenu(() => {
                    if (this.onComplete) {
                        return this.onComplete(waitErr, identity);
                    }
                });
            });
            return cb(null);
        });
    }

    autoNextMenu() {
        //  The wait screen owns the transition back to the settings menu.
    }

    leave() {
        this.leaving = true;
        if (this.waitScreen && !this.waitScreen.finished) {
            this.waitScreen.cancel();
        }
        return super.leave();
    }
};
